// @wego/mcp-identity: verify identity tokens issued by wego-mcp-gateway.
//
// Works on Cloudflare Workers, Deno, Node.js >= 20 and any runtime with Web
// Crypto and Fetch. No dependencies.
//
//   import { verifyGatewayIdentity, IdentityVerifyError } from "@wego/mcp-identity";
//
//   const id = await verifyGatewayIdentity(request, {
//     jwksUrl: "https://internal-mcp.wego.com/.well-known/jwks.json",
//     expectedIssuer: "https://internal-mcp.wego.com",
//     expectedAudience: "mcp:my-service",
//     // allowedAlgs: ["ES256"],  // default; add an alg when the gateway announces one
//   });
//   // id.email, id.groups, id.mcp, id.auth_method: trust these.

export const VERSION = "1.0.0";

export type GatewayIdentity = {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  email: string;
  groups: string[];
  mcp: string;
  auth_method: "session" | "bearer" | "oauth";
  /** Agent client acting for the user (OAuth DCR client_id or "token:<name>"). */
  client_id?: string;
  /** Display-only client name, self-asserted: never use it for policy. */
  client_name?: string;
};

export type VerifyOptions = {
  jwksUrl: string;
  expectedIssuer: string;
  expectedAudience: string;
  /** JWKS cache lifetime. Default 300. */
  cacheTtlSeconds?: number;
  /** Allowed clock skew for exp/iat. Default 30. */
  clockSkewSeconds?: number;
  fetchImpl?: typeof fetch;
  /** JWS algs this backend accepts. Default ["ES256"]. A new gateway key with
   *  an alg already listed needs no change; a new alg is a config change here. */
  allowedAlgs?: string[];
};

/** Algorithms this package can verify, keyed by JWS alg. */
const SUPPORTED_ALGS: Record<string, { namedCurve: string; hash: string }> = {
  ES256: { namedCurve: "P-256", hash: "SHA-256" },
  ES384: { namedCurve: "P-384", hash: "SHA-384" },
};

const DEFAULT_ALLOWED_ALGS = ["ES256"];
/** An unknown kid refetches the JWKS at most this often (rotation pickup). */
const UNKNOWN_KID_REFETCH_MS = 30_000;

type Jwk = { kty: string; crv: string; x: string; y: string; kid: string; alg?: string };
type VerifyKey = { alg: string; key: CryptoKey };
type CacheEntry = { keys: Map<string, VerifyKey>; fetchedAt: number; expiresAt: number };

export class IdentityVerifyError extends Error {
  constructor(
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "IdentityVerifyError";
  }
}

const enc = new TextEncoder();
const dec = new TextDecoder();

const b64urlDecode = (s: string): Uint8Array<ArrayBuffer> => {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};

/** Import a JWKS entry, or null for a key this package can't use (unknown alg
 *  or curve). Skipping lets the gateway publish newer key types early. */
const importJwk = async (jwk: Jwk): Promise<VerifyKey | null> => {
  if (jwk.kty !== "EC" || !jwk.kid) return null;
  const alg =
    jwk.alg ?? Object.keys(SUPPORTED_ALGS).find((a) => SUPPORTED_ALGS[a]?.namedCurve === jwk.crv);
  const params = alg ? SUPPORTED_ALGS[alg] : undefined;
  if (!alg || !params || params.namedCurve !== jwk.crv) return null;
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } as JsonWebKey,
    { name: "ECDSA", namedCurve: params.namedCurve },
    false,
    ["verify"],
  );
  return { alg, key };
};

// Keyed by JWKS URL, so callers may build a fresh options object per request.
const cache = new Map<string, CacheEntry>();

const fetchJwks = async (opts: VerifyOptions): Promise<CacheEntry> => {
  const res = await (opts.fetchImpl ?? fetch)(opts.jwksUrl, {
    headers: { accept: "application/json", "user-agent": `wego-mcp-identity/${VERSION}` },
  });
  if (!res.ok) throw new IdentityVerifyError("jwks_unavailable", `jwks fetch failed: ${res.status}`);
  const { keys } = (await res.json()) as { keys: Jwk[] };
  const map = new Map<string, VerifyKey>();
  for (const jwk of keys ?? []) {
    const k = await importJwk(jwk);
    if (k) map.set(jwk.kid, k);
  }
  const now = Date.now();
  const entry = { keys: map, fetchedAt: now, expiresAt: now + (opts.cacheTtlSeconds ?? 300) * 1000 };
  cache.set(opts.jwksUrl, entry);
  return entry;
};

const keyFor = async (opts: VerifyOptions, kid: string): Promise<VerifyKey | undefined> => {
  const now = Date.now();
  let entry = cache.get(opts.jwksUrl);
  if (!entry || entry.expiresAt <= now) entry = await fetchJwks(opts);
  const hit = entry.keys.get(kid);
  if (hit) return hit;
  // A new kid shows up during a gateway key rotation: refetch, rate-limited.
  if (now - entry.fetchedAt >= UNKNOWN_KID_REFETCH_MS) return (await fetchJwks(opts)).keys.get(kid);
  return undefined;
};

/** Pull the identity JWT from a request: X-Wego-Identity when the upstream
 *  owns Authorization (SigV4, static bearer), else Authorization: Bearer. */
export const identityTokenFrom = (headers: Headers): string | null => {
  const x = headers.get("x-wego-identity");
  if (x) return x;
  const auth = headers.get("authorization");
  return auth?.startsWith("Bearer ") ? auth.slice(7) : null;
};

export const verifyGatewayToken = async (
  token: string,
  opts: VerifyOptions,
): Promise<GatewayIdentity> => {
  const [headerB64, claimsB64, sigB64] = token.split(".");
  if (!headerB64 || !claimsB64 || !sigB64) throw new IdentityVerifyError("malformed", "malformed JWT");

  let header: { alg?: unknown; kid?: unknown };
  try {
    header = JSON.parse(dec.decode(b64urlDecode(headerB64)));
  } catch {
    throw new IdentityVerifyError("malformed", "malformed JWT header");
  }
  const alg = typeof header.alg === "string" ? header.alg : "";
  const params = SUPPORTED_ALGS[alg];
  if (!params || !(opts.allowedAlgs ?? DEFAULT_ALLOWED_ALGS).includes(alg)) {
    throw new IdentityVerifyError("bad_alg", `unsupported alg ${String(header.alg)}`);
  }
  if (typeof header.kid !== "string" || !header.kid) {
    throw new IdentityVerifyError("missing_kid", "missing kid");
  }

  const entry = await keyFor(opts, header.kid);
  if (!entry) throw new IdentityVerifyError("unknown_kid", `unknown kid ${header.kid}`);
  // The key decides the algorithm, not the token.
  if (entry.alg !== alg) {
    throw new IdentityVerifyError("bad_alg", `alg ${alg} does not match key ${header.kid}`);
  }

  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: params.hash },
    entry.key,
    b64urlDecode(sigB64),
    enc.encode(`${headerB64}.${claimsB64}`),
  );
  if (!ok) throw new IdentityVerifyError("bad_signature", "signature verification failed");

  let claims: GatewayIdentity;
  try {
    claims = JSON.parse(dec.decode(b64urlDecode(claimsB64))) as GatewayIdentity;
  } catch {
    throw new IdentityVerifyError("malformed", "malformed JWT claims");
  }
  const skew = opts.clockSkewSeconds ?? 30;
  const now = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== "number" || claims.exp + skew < now) {
    throw new IdentityVerifyError("expired", "identity token expired");
  }
  if (typeof claims.iat !== "number" || claims.iat - skew > now) {
    throw new IdentityVerifyError("not_yet_valid", "identity token issued in the future");
  }
  if (claims.iss !== opts.expectedIssuer) {
    throw new IdentityVerifyError("bad_issuer", `unexpected issuer ${claims.iss}`);
  }
  if (claims.aud !== opts.expectedAudience) {
    throw new IdentityVerifyError("bad_audience", `unexpected audience ${claims.aud}`);
  }
  return claims;
};

export const verifyGatewayIdentity = async (
  request: Request,
  opts: VerifyOptions,
): Promise<GatewayIdentity> => {
  const token = identityTokenFrom(request.headers);
  if (!token) throw new IdentityVerifyError("missing_bearer", "missing gateway identity token");
  return verifyGatewayToken(token, opts);
};

/** Test hook: forget cached key sets. */
export const _resetJwksCache = (): void => cache.clear();
