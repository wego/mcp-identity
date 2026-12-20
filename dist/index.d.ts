export declare const VERSION = "1.1.0";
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
export declare class IdentityVerifyError extends Error {
    readonly code: string;
    constructor(code: string, message: string);
}
/** The identity MAC options are unusable (short key, bad kid or mode). A
 *  configuration bug, not a bad request: not an IdentityVerifyError. */
export declare class IdentityMacConfigError extends Error {
    constructor(message: string);
}
export declare const IDENTITY_MAC_HEADER = "x-wego-identity-mac";
/** Compute the x-wego-identity-mac header value for a compact JWT:
 *  `v1.<kid>.<base64url(HMAC-SHA256(key, "wego-mcp-identity-mac/v1\n" + jwt))>`.
 *  The gateway signs with the same construction; backends rarely need this
 *  outside tests. */
export declare const computeIdentityMac: (jwt: string, kid: string, keyB64url: string) => Promise<string>;
/** Check the keys and mode in `identityMac` now (e.g. at startup) instead of
 *  on the first request. Throws IdentityMacConfigError. */
export declare const validateIdentityMac: (o: IdentityMacOptions) => Promise<void>;
/** Pull the identity JWT from a request: X-Wego-Identity when the upstream
 *  owns Authorization (SigV4, static bearer), else Authorization: Bearer. */
export declare const identityTokenFrom: (headers: Headers) => string | null;
/** `macHeader` is the x-wego-identity-mac value; only read when
 *  `opts.identityMac` is set (verifyGatewayIdentity passes it for you). */
export declare const verifyGatewayToken: (token: string, opts: VerifyOptions, macHeader?: string | null) => Promise<GatewayIdentity>;
export declare const verifyGatewayIdentity: (request: Request, opts: VerifyOptions) => Promise<GatewayIdentity>;
/** Test hook: forget cached key sets. */
export declare const _resetJwksCache: () => void;
