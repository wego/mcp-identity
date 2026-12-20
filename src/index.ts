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
//
// Optional (PET-710): pass identityMac: { keys: { "<kid>": "<base64url key>" }, mode: "report" | "enforce" }
// to also check the gateway's per-backend x-wego-identity-mac header.

export const VERSION = "1.1.0";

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
  /** Opt-in identity MAC check (PET-710). Off when omitted: v1.0.x behavior. */
  identityMac?: IdentityMacOptions;
};

export type IdentityMacOptions = {
  /** MAC keys by kid, base64url (padding optional), each >= 32 bytes decoded.
   *  Two entries during a rotation: either is accepted. */
  keys: Record<string, string>;
  /** "enforce" rejects a bad MAC with `bad_mac`; "report" logs a warning and
   *  accepts, for rollout. Default "enforce". */
  mode?: "enforce" | "report";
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

/** The identity MAC options are unusable (short key, bad kid or mode). A
 *  configuration bug, not a bad request: not an IdentityVerifyError. */
export class IdentityMacConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IdentityMacConfigError";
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

// ---- Identity MAC (PET-710) ------------------------------------------------

export const IDENTITY_MAC_HEADER = "x-wego-identity-mac";
const MAC_CONTEXT = "wego-mcp-identity-mac/v1\n";
const MAC_KID_RE = /^[A-Za-z0-9_-]{1,32}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const MIN_MAC_KEY_BYTES = 32;

/** Strict base64url decode (padding optional); null when not base64url. */
const strictB64urlDecode = (s: string): Uint8Array<ArrayBuffer> | null => {
  const bare = s.replace(/={1,2}$/, "");
  if (!B64URL_RE.test(bare) || bare.length % 4 === 1) return null;
  return b64urlDecode(bare);
};

const b64urlEncode = (b: Uint8Array): string => {
  let bin = "";
  for (const x of b) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const importMacKey = async (kid: string, keyB64url: string): Promise<CryptoKey> => {
  if (!MAC_KID_RE.test(kid)) throw new IdentityMacConfigError(`identity MAC kid ${JSON.stringify(kid)} must match ${MAC_KID_RE}`);
  const raw = strictB64urlDecode(keyB64url);
  if (!raw) throw new IdentityMacConfigError(`identity MAC key for kid ${kid} is not base64url`);
  if (raw.length < MIN_MAC_KEY_BYTES) {
    throw new IdentityMacConfigError(`identity MAC key for kid ${kid} must be at least ${MIN_MAC_KEY_BYTES} bytes`);
  }
  return crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
};

/** Compute the x-wego-identity-mac header value for a compact JWT:
 *  `v1.<kid>.<base64url(HMAC-SHA256(key, "wego-mcp-identity-mac/v1\n" + jwt))>`.
 *  The gateway signs with the same construction; backends rarely need this
 *  outside tests. */
export const computeIdentityMac = async (jwt: string, kid: string, keyB64url: string): Promise<string> => {
  const key = await importMacKey(kid, keyB64url);
  const mac = await crypto.subtle.sign("HMAC", key, enc.encode(MAC_CONTEXT + jwt));
  return `v1.${kid}.${b64urlEncode(new Uint8Array(mac))}`;
};

type MacConfig = { keys: Map<string, CryptoKey>; mode: "enforce" | "report" };

const loadMacConfig = async (o: IdentityMacOptions): Promise<MacConfig> => {
  const mode = o.mode ?? "enforce";
  if (mode !== "enforce" && mode !== "report") {
    throw new IdentityMacConfigError(`identityMac.mode must be "enforce" or "report", got ${String(mode)}`);
  }
  const entries = Object.entries(o.keys ?? {});
  if (entries.length === 0) throw new IdentityMacConfigError("identityMac.keys must have at least one kid");
  const keys = new Map<string, CryptoKey>();
  for (const [kid, k] of entries) keys.set(kid, await importMacKey(kid, k));
  return { keys, mode };
};

/** Check the keys and mode in `identityMac` now (e.g. at startup) instead of
 *  on the first request. Throws IdentityMacConfigError. */
export const validateIdentityMac = async (o: IdentityMacOptions): Promise<void> => {
  await loadMacConfig(o);
};

/** Constant-time check of the MAC header over the JWT that was just verified. */
const checkIdentityMac = async (token: string, header: string | null | undefined, cfg: MacConfig): Promise<void> => {
  let kid: string | null = null; // set only once the kid has passed the charset check, so logs stay clean
  try {
    if (!header) throw new IdentityVerifyError("bad_mac", "missing identity MAC header");
    const parts = header.split(".");
    if (parts.length !== 3 || parts[0] !== "v1") throw new IdentityVerifyError("malformed", "malformed identity MAC header");
    const [, k, macB64] = parts as [string, string, string];
    if (!MAC_KID_RE.test(k)) throw new IdentityVerifyError("malformed", "malformed identity MAC kid");
    kid = k;
    const mac = strictB64urlDecode(macB64);
    // 32 bytes, canonical encoding (no padding, no stray trailing bits).
    if (!mac || mac.length !== 32 || b64urlEncode(mac) !== macB64) {
      throw new IdentityVerifyError("malformed", "malformed identity MAC value");
    }
    const key = cfg.keys.get(k);
    if (!key) throw new IdentityVerifyError("bad_mac", "unknown identity MAC kid");
    const ok = await crypto.subtle.verify("HMAC", key, mac, enc.encode(MAC_CONTEXT + token));
    if (!ok) throw new IdentityVerifyError("bad_mac", "identity MAC mismatch");
  } catch (e) {
    if (!(e instanceof IdentityVerifyError) || cfg.mode === "enforce") throw e;
    // report mode: one line, never the token, key or MAC value.
    console.warn(`wego-mcp-identity: identity MAC check failed (report mode, accepted): code=${e.code} kid=${kid ?? "-"}`);
  }
};

/** Pull the identity JWT from a request: X-Wego-Identity when the upstream
 *  owns Authorization (SigV4, static bearer), else Authorization: Bearer. */
export const identityTokenFrom = (headers: Headers): string | null => {
  const x = headers.get("x-wego-identity");
  if (x) return x;
  const auth = headers.get("authorization");
  return auth?.startsWith("Bearer ") ? auth.slice(7) : null;
};

/** `macHeader` is the x-wego-identity-mac value; only read when
 *  `opts.identityMac` is set (verifyGatewayIdentity passes it for you). */
export const verifyGatewayToken = async (
  token: string,
  opts: VerifyOptions,
  macHeader?: string | null,
): Promise<GatewayIdentity> => {
  // Config problems surface on every call, before any token is looked at.
  const mac = opts.identityMac ? await loadMacConfig(opts.identityMac) : null;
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
  if (mac) await checkIdentityMac(token, macHeader, mac);
  return claims;
};

export const verifyGatewayIdentity = async (
  request: Request,
  opts: VerifyOptions,
): Promise<GatewayIdentity> => {
  const token = identityTokenFrom(request.headers);
  if (!token) throw new IdentityVerifyError("missing_bearer", "missing gateway identity token");
  return verifyGatewayToken(token, opts, request.headers.get(IDENTITY_MAC_HEADER));
};

/** Test hook: forget cached key sets. */
export const _resetJwksCache = (): void => cache.clear();
