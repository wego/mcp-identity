import { beforeEach, describe, expect, it } from "vitest";
import {
  IdentityVerifyError,
  _resetJwksCache,
  verifyGatewayIdentity,
  verifyGatewayToken,
} from "../src/index";

const enc = new TextEncoder();
const b64url = (b: ArrayBuffer | Uint8Array) =>
  Buffer.from(b instanceof Uint8Array ? b : new Uint8Array(b)).toString("base64url");

type Key = { kid: string; alg: "ES256" | "ES384"; priv: CryptoKey; pub: JsonWebKey };
const makeKey = async (kid: string, alg: "ES256" | "ES384" = "ES256"): Promise<Key> => {
  const namedCurve = alg === "ES256" ? "P-256" : "P-384";
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve }, true, ["sign", "verify"]);
  const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { kid, alg, priv: pair.privateKey, pub: { kty, crv, x, y, kid, alg, use: "sig" } as JsonWebKey };
};

const now = () => Math.floor(Date.now() / 1000);
const claims = (over: object = {}) => ({
  iss: "https://gw",
  sub: "x@wego.com",
  aud: "mcp:t",
  iat: now(),
  exp: now() + 60,
  jti: "j",
  email: "x@wego.com",
  groups: ["devs"],
  mcp: "t",
  auth_method: "session",
  ...over,
});

const sign = async (k: Key, body: object = claims(), header: object = { alg: k.alg, typ: "JWT", kid: k.kid }) => {
  const input = `${b64url(enc.encode(JSON.stringify(header)))}.${b64url(enc.encode(JSON.stringify(body)))}`;
  const hash = k.alg === "ES256" ? "SHA-256" : "SHA-384";
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash }, k.priv, enc.encode(input));
  return `${input}.${b64url(sig)}`;
};

let jwks: { keys: object[] } = { keys: [] };
let fetches = 0;
const opts = (extra: object = {}) => ({
  jwksUrl: "https://gw/.well-known/jwks.json",
  expectedIssuer: "https://gw",
  expectedAudience: "mcp:t",
  fetchImpl: (async () => {
    fetches++;
    return Response.json(jwks);
  }) as typeof fetch,
  ...extra,
});
const code = (p: Promise<unknown>) =>
  p.then(
    () => "ok",
    (e) => (e instanceof IdentityVerifyError ? e.code : String(e)),
  );

beforeEach(() => {
  _resetJwksCache();
  fetches = 0;
});

describe("verifyGatewayToken", () => {
  it("verifies a valid ES256 token and returns its claims", async () => {
    const a = await makeKey("a");
    jwks = { keys: [a.pub] };
    const id = await verifyGatewayToken(await sign(a), opts());
    expect(id.email).toBe("x@wego.com");
  });

  it("caches by URL, so a fresh options object per request does not refetch", async () => {
    const a = await makeKey("a");
    jwks = { keys: [a.pub] };
    const t = await sign(a);
    await verifyGatewayToken(t, opts());
    await verifyGatewayToken(t, opts());
    expect(fetches).toBe(1);
  });

  it("picks up a rotated key at once: an unknown kid refetches the JWKS", async () => {
    const a = await makeKey("a");
    const b = await makeKey("b");
    jwks = { keys: [a.pub] };
    await verifyGatewayToken(await sign(a), opts());
    jwks = { keys: [b.pub, a.pub] };
    // Refetch is rate-limited to once per 30s; pretend the cache is older.
    const realNow = Date.now;
    Date.now = () => realNow() + 31_000;
    try {
      expect(await code(verifyGatewayToken(await sign(b), opts()))).toBe("ok");
    } finally {
      Date.now = realNow;
    }
    expect(fetches).toBe(2);
  });

  it("rate-limits unknown-kid refetches", async () => {
    const a = await makeKey("a");
    jwks = { keys: [a.pub] };
    await verifyGatewayToken(await sign(a), opts());
    const ghost = await makeKey("ghost");
    expect(await code(verifyGatewayToken(await sign(ghost), opts()))).toBe("unknown_kid");
    expect(fetches).toBe(1);
  });

  it("allowlist: ES384 refused by default, accepted when allowed", async () => {
    const p = await makeKey("p", "ES384");
    jwks = { keys: [p.pub] };
    const t = await sign(p);
    expect(await code(verifyGatewayToken(t, opts()))).toBe("bad_alg");
    expect(await code(verifyGatewayToken(t, opts({ allowedAlgs: ["ES256", "ES384"] })))).toBe("ok");
  });

  it("rejects alg confusion, none and HS256", async () => {
    const a = await makeKey("a");
    jwks = { keys: [a.pub] };
    const all = opts({ allowedAlgs: ["ES256", "ES384"] });
    for (const alg of ["ES384", "none", "HS256"]) {
      expect(await code(verifyGatewayToken(await sign(a, claims(), { alg, kid: "a" }), all))).toBe("bad_alg");
    }
  });

  it("skips JWKS entries it cannot use", async () => {
    const a = await makeKey("a");
    jwks = { keys: [{ kty: "AKP", alg: "ML-DSA-65", kid: "pq", pub: "AAAA" }, a.pub] };
    expect(await code(verifyGatewayToken(await sign(a), opts()))).toBe("ok");
  });

  it("checks exp, iat, iss, aud and the signature", async () => {
    const a = await makeKey("a");
    const b = await makeKey("a");
    jwks = { keys: [a.pub] };
    expect(await code(verifyGatewayToken(await sign(a, claims({ exp: now() - 100 })), opts()))).toBe("expired");
    expect(await code(verifyGatewayToken(await sign(a, claims({ iat: now() + 100 })), opts()))).toBe(
      "not_yet_valid",
    );
    expect(await code(verifyGatewayToken(await sign(a, claims({ iss: "x" })), opts()))).toBe("bad_issuer");
    expect(await code(verifyGatewayToken(await sign(a, claims({ aud: "x" })), opts()))).toBe("bad_audience");
    expect(await code(verifyGatewayToken(await sign(b), opts()))).toBe("bad_signature");
  });

  it("sends a User-Agent on the JWKS fetch", async () => {
    const a = await makeKey("a");
    let ua = "";
    await verifyGatewayToken(await sign(a), {
      ...opts(),
      fetchImpl: (async (_u: string, init?: RequestInit) => {
        ua = new Headers(init?.headers).get("user-agent") ?? "";
        return Response.json({ keys: [a.pub] });
      }) as typeof fetch,
    });
    expect(ua).toMatch(/^wego-mcp-identity\//);
  });
});

describe("verifyGatewayIdentity", () => {
  it("reads X-Wego-Identity first, then Authorization: Bearer", async () => {
    const a = await makeKey("a");
    jwks = { keys: [a.pub] };
    const t = await sign(a);
    const viaX = new Request("https://b", { headers: { "x-wego-identity": t, authorization: "AWS4-HMAC-SHA256 x" } });
    const viaAuth = new Request("https://b", { headers: { authorization: `Bearer ${t}` } });
    expect((await verifyGatewayIdentity(viaX, opts())).email).toBe("x@wego.com");
    expect((await verifyGatewayIdentity(viaAuth, opts())).email).toBe("x@wego.com");
    expect(await code(verifyGatewayIdentity(new Request("https://b"), opts()))).toBe("missing_bearer");
  });
});
