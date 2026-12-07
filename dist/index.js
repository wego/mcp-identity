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
export const VERSION = "1.0.1";
/** Algorithms this package can verify, keyed by JWS alg. */
const SUPPORTED_ALGS = {
    ES256: { namedCurve: "P-256", hash: "SHA-256" },
    ES384: { namedCurve: "P-384", hash: "SHA-384" },
};
const DEFAULT_ALLOWED_ALGS = ["ES256"];
/** An unknown kid refetches the JWKS at most this often (rotation pickup). */
const UNKNOWN_KID_REFETCH_MS = 30_000;
export class IdentityVerifyError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.code = code;
        this.name = "IdentityVerifyError";
    }
}
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64urlDecode = (s) => {
    const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++)
        out[i] = bin.charCodeAt(i);
    return out;
};
/** Import a JWKS entry, or null for a key this package can't use (unknown alg
 *  or curve). Skipping lets the gateway publish newer key types early. */
const importJwk = async (jwk) => {
    if (jwk.kty !== "EC" || !jwk.kid)
        return null;
    const alg = jwk.alg ?? Object.keys(SUPPORTED_ALGS).find((a) => SUPPORTED_ALGS[a]?.namedCurve === jwk.crv);
    const params = alg ? SUPPORTED_ALGS[alg] : undefined;
    if (!alg || !params || params.namedCurve !== jwk.crv)
        return null;
    const key = await crypto.subtle.importKey("jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: "ECDSA", namedCurve: params.namedCurve }, false, ["verify"]);
    return { alg, key };
};
// Keyed by JWKS URL, so callers may build a fresh options object per request.
const cache = new Map();
const fetchJwks = async (opts) => {
    const res = await (opts.fetchImpl ?? fetch)(opts.jwksUrl, {
        headers: { accept: "application/json", "user-agent": `wego-mcp-identity/${VERSION}` },
    });
    if (!res.ok)
        throw new IdentityVerifyError("jwks_unavailable", `jwks fetch failed: ${res.status}`);
    const { keys } = (await res.json());
    const map = new Map();
    for (const jwk of keys ?? []) {
        const k = await importJwk(jwk);
        if (k)
            map.set(jwk.kid, k);
    }
    const now = Date.now();
    const entry = { keys: map, fetchedAt: now, expiresAt: now + (opts.cacheTtlSeconds ?? 300) * 1000 };
    cache.set(opts.jwksUrl, entry);
    return entry;
};
const keyFor = async (opts, kid) => {
    const now = Date.now();
    let entry = cache.get(opts.jwksUrl);
    if (!entry || entry.expiresAt <= now)
        entry = await fetchJwks(opts);
    const hit = entry.keys.get(kid);
    if (hit)
        return hit;
    // A new kid shows up during a gateway key rotation: refetch, rate-limited.
    if (now - entry.fetchedAt >= UNKNOWN_KID_REFETCH_MS)
        return (await fetchJwks(opts)).keys.get(kid);
    return undefined;
};
/** Pull the identity JWT from a request: X-Wego-Identity when the upstream
 *  owns Authorization (SigV4, static bearer), else Authorization: Bearer. */
export const identityTokenFrom = (headers) => {
    const x = headers.get("x-wego-identity");
    if (x)
        return x;
    const auth = headers.get("authorization");
    return auth?.startsWith("Bearer ") ? auth.slice(7) : null;
};
export const verifyGatewayToken = async (token, opts) => {
    const [headerB64, claimsB64, sigB64] = token.split(".");
    if (!headerB64 || !claimsB64 || !sigB64)
        throw new IdentityVerifyError("malformed", "malformed JWT");
    let header;
    try {
        header = JSON.parse(dec.decode(b64urlDecode(headerB64)));
    }
    catch {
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
    if (!entry)
        throw new IdentityVerifyError("unknown_kid", `unknown kid ${header.kid}`);
    // The key decides the algorithm, not the token.
    if (entry.alg !== alg) {
        throw new IdentityVerifyError("bad_alg", `alg ${alg} does not match key ${header.kid}`);
    }
    const ok = await crypto.subtle.verify({ name: "ECDSA", hash: params.hash }, entry.key, b64urlDecode(sigB64), enc.encode(`${headerB64}.${claimsB64}`));
    if (!ok)
        throw new IdentityVerifyError("bad_signature", "signature verification failed");
    let claims;
    try {
        claims = JSON.parse(dec.decode(b64urlDecode(claimsB64)));
    }
    catch {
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
export const verifyGatewayIdentity = async (request, opts) => {
    const token = identityTokenFrom(request.headers);
    if (!token)
        throw new IdentityVerifyError("missing_bearer", "missing gateway identity token");
    return verifyGatewayToken(token, opts);
};
/** Test hook: forget cached key sets. */
export const _resetJwksCache = () => cache.clear();
