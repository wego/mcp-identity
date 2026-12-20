import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  IdentityMacConfigError,
  IdentityVerifyError,
  _resetJwksCache,
  computeIdentityMac,
  validateIdentityMac,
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

// ---- Identity MAC (PET-710) ----

// Shared vector: the gateway and the Python and Go packages test the same one.
const VEC_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"; // bytes 0..31
const VEC_JWT = "eyJhbGciOiJFUzI1NiIsImtpZCI6InRlc3QifQ.eyJzdWIiOiJ0ZXN0QHdlZ28uY29tIn0.c2lnbmF0dXJl";
const VEC_HEADER = "v1.test-1.z75l34UQyw5Ca8DmFrGJfnIrCDHN8DU43f6yrTt4dfA";

const KEY_A = VEC_KEY;
const KEY_B = b64url(new Uint8Array(32).fill(7));
const macOpts = (mode: "enforce" | "report" = "enforce", keys: Record<string, string> = { "2026-12": KEY_A }) =>
  opts({ identityMac: { keys, mode } });

describe("identity MAC", () => {
  let warn: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  });
  afterEach(() => warn.mockRestore());

  const setup = async () => {
    const a = await makeKey("a");
    jwks = { keys: [a.pub] };
    return sign(a);
  };

  it("computeIdentityMac matches the shared test vector", async () => {
    expect(await computeIdentityMac(VEC_JWT, "test-1", VEC_KEY)).toBe(VEC_HEADER);
    expect(await computeIdentityMac(VEC_JWT, "test-1", `${VEC_KEY}=`)).toBe(VEC_HEADER); // padding optional
  });

  it("accepts a valid MAC", async () => {
    const t = await setup();
    const mac = await computeIdentityMac(t, "2026-12", KEY_A);
    expect((await verifyGatewayToken(t, macOpts(), mac)).email).toBe("x@wego.com");
  });

  it("verifyGatewayIdentity reads the header case-insensitively, from X-Wego-Identity or Bearer", async () => {
    const t = await setup();
    const mac = await computeIdentityMac(t, "2026-12", KEY_A);
    const viaAuth = new Request("https://b", { headers: { authorization: `Bearer ${t}`, "X-Wego-Identity-MAC": mac } });
    const viaX = new Request("https://b", {
      headers: { "x-wego-identity": t, authorization: "AWS4-HMAC-SHA256 x", "x-wego-identity-mac": mac },
    });
    expect(await code(verifyGatewayIdentity(viaAuth, macOpts()))).toBe("ok");
    expect(await code(verifyGatewayIdentity(viaX, macOpts()))).toBe("ok");
  });

  it("RFC case: a JWKS-valid token without a MAC is bad_mac in enforce", async () => {
    const t = await setup();
    expect(await code(verifyGatewayToken(t, opts()))).toBe("ok"); // valid on signature alone
    expect(await code(verifyGatewayToken(t, macOpts()))).toBe("bad_mac");
    const req = new Request("https://b", { headers: { authorization: `Bearer ${t}` } });
    expect(await code(verifyGatewayIdentity(req, macOpts()))).toBe("bad_mac");
  });

  it("a tampered JWT or MAC is bad_mac", async () => {
    const a = await makeKey("a");
    jwks = { keys: [a.pub] };
    const t1 = await sign(a, claims({ jti: "one" }));
    const t2 = await sign(a, claims({ jti: "two" }));
    const mac1 = await computeIdentityMac(t1, "2026-12", KEY_A);
    expect(await code(verifyGatewayToken(t2, macOpts(), mac1))).toBe("bad_mac"); // MAC of another token
    const last = mac1.slice(-1) === "A" ? "B" : "A";
    expect(await code(verifyGatewayToken(t1, macOpts(), mac1.slice(0, -1) + last))).toMatch(/^(bad_mac|malformed)$/);
    const flipped = mac1.slice(0, -5) + (mac1.slice(-5, -4) === "A" ? "B" : "A") + mac1.slice(-4);
    expect(await code(verifyGatewayToken(t1, macOpts(), flipped))).toBe("bad_mac");
  });

  it("unknown kid and a MAC from a different key are bad_mac", async () => {
    const t = await setup();
    expect(await code(verifyGatewayToken(t, macOpts(), await computeIdentityMac(t, "other", KEY_A)))).toBe("bad_mac");
    expect(await code(verifyGatewayToken(t, macOpts(), await computeIdentityMac(t, "2026-12", KEY_B)))).toBe("bad_mac");
  });

  it("key rotation: either of two configured kids is accepted", async () => {
    const t = await setup();
    const both = macOpts("enforce", { old: KEY_A, new: KEY_B });
    expect(await code(verifyGatewayToken(t, both, await computeIdentityMac(t, "old", KEY_A)))).toBe("ok");
    expect(await code(verifyGatewayToken(t, both, await computeIdentityMac(t, "new", KEY_B)))).toBe("ok");
    // the kid selects the key: right kid, wrong key still fails
    expect(await code(verifyGatewayToken(t, both, await computeIdentityMac(t, "old", KEY_B)))).toBe("bad_mac");
  });

  it("malformed header is malformed", async () => {
    const t = await setup();
    const good = await computeIdentityMac(t, "2026-12", KEY_A);
    const mac = good.split(".")[2]!;
    const bad = [
      "v1.2026-12", // too few parts
      `${good}.extra`, // too many
      `v2.2026-12.${mac}`, // not v1
      `v1.bad kid.${mac}`, // kid charset
      `v1..${mac}`, // empty kid
      `v1.${"k".repeat(33)}.${mac}`, // kid too long
      "v1.2026-12.!!!", // not base64url
      "v1.2026-12.AAAA", // wrong length
      `v1.2026-12.${mac}=`, // padding is not part of the wire format
    ];
    for (const h of bad) expect(await code(verifyGatewayToken(t, macOpts(), h)), h).toBe("malformed");
  });

  it("checks the MAC only after the signature and claims", async () => {
    const a = await makeKey("a");
    jwks = { keys: [a.pub] };
    const expired = await sign(a, claims({ exp: now() - 100 }));
    const good = await computeIdentityMac(expired, "2026-12", KEY_A);
    expect(await code(verifyGatewayToken(expired, macOpts(), good))).toBe("expired");
    expect(await code(verifyGatewayToken(expired, macOpts(), null))).toBe("expired");
  });

  describe("report mode", () => {
    it("accepts and warns once on a missing, unknown-kid or wrong MAC; the log has no secrets", async () => {
      const t = await setup();
      const wrong = await computeIdentityMac(t, "2026-12", KEY_B);
      const unknown = await computeIdentityMac(t, "other", KEY_A);
      for (const h of [null, undefined, "", wrong, unknown, "garbage"]) {
        warn.mockClear();
        expect(await code(verifyGatewayToken(t, macOpts("report"), h))).toBe("ok");
        expect(warn).toHaveBeenCalledTimes(1);
        const line = String(warn.mock.calls[0]![0]);
        expect(line).toMatch(/code=(bad_mac|malformed)/);
        expect(line).toContain("kid=");
        for (const secret of [t, KEY_A, KEY_B, wrong.split(".")[2]!, unknown.split(".")[2]!]) {
          expect(line).not.toContain(secret);
        }
      }
      warn.mockClear();
      await verifyGatewayToken(t, macOpts("report"), unknown);
      expect(String(warn.mock.calls[0]![0])).toContain("code=bad_mac kid=other");
    });

    it("stays quiet on a valid MAC", async () => {
      const t = await setup();
      expect(await code(verifyGatewayToken(t, macOpts("report"), await computeIdentityMac(t, "2026-12", KEY_A)))).toBe("ok");
      expect(warn).not.toHaveBeenCalled();
    });

    it("still rejects a token whose signature or claims fail", async () => {
      const a = await makeKey("a");
      jwks = { keys: [a.pub] };
      expect(await code(verifyGatewayToken(await sign(a, claims({ aud: "x" })), macOpts("report"), null))).toBe("bad_audience");
    });
  });

  it("a short, non-base64url or badly named key is a config error, not a per-token failure", async () => {
    const t = await setup();
    const short = b64url(new Uint8Array(31));
    await expect(computeIdentityMac(VEC_JWT, "k", short)).rejects.toBeInstanceOf(IdentityMacConfigError);
    await expect(validateIdentityMac({ keys: { k: short } })).rejects.toBeInstanceOf(IdentityMacConfigError);
    await expect(validateIdentityMac({ keys: { k: "***" } })).rejects.toBeInstanceOf(IdentityMacConfigError);
    await expect(validateIdentityMac({ keys: { "a.b": KEY_A } })).rejects.toBeInstanceOf(IdentityMacConfigError);
    await expect(validateIdentityMac({ keys: {} })).rejects.toBeInstanceOf(IdentityMacConfigError);
    await expect(validateIdentityMac({ keys: { k: KEY_A }, mode: "bogus" as never })).rejects.toBeInstanceOf(
      IdentityMacConfigError,
    );
    await expect(validateIdentityMac({ keys: { k: KEY_A, k2: KEY_B } })).resolves.toBeUndefined();
    // surfaces on use too, whatever the token, and is not an IdentityVerifyError
    const err = await verifyGatewayToken(t, macOpts("report", { k: short }), null).catch((e) => e);
    expect(err).toBeInstanceOf(IdentityMacConfigError);
    expect(err).not.toBeInstanceOf(IdentityVerifyError);
  });

  it("without identityMac, behavior is v1.0.1: no header needed, header ignored, no warning", async () => {
    const t = await setup();
    expect(await code(verifyGatewayToken(t, opts()))).toBe("ok");
    expect(await code(verifyGatewayToken(t, opts(), "garbage"))).toBe("ok");
    const req = new Request("https://b", { headers: { authorization: `Bearer ${t}`, "x-wego-identity-mac": "garbage" } });
    expect(await code(verifyGatewayIdentity(req, opts()))).toBe("ok");
    expect(warn).not.toHaveBeenCalled();
  });
});
