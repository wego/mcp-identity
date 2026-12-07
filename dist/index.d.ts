export declare const VERSION = "1.0.1";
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
export declare class IdentityVerifyError extends Error {
    readonly code: string;
    constructor(code: string, message: string);
}
/** Pull the identity JWT from a request: X-Wego-Identity when the upstream
 *  owns Authorization (SigV4, static bearer), else Authorization: Bearer. */
export declare const identityTokenFrom: (headers: Headers) => string | null;
export declare const verifyGatewayToken: (token: string, opts: VerifyOptions) => Promise<GatewayIdentity>;
export declare const verifyGatewayIdentity: (request: Request, opts: VerifyOptions) => Promise<GatewayIdentity>;
/** Test hook: forget cached key sets. */
export declare const _resetJwksCache: () => void;
