# mcp-identity

Verify the identity token that [wego-mcp-gateway](https://github.com/wego/wego-mcp-gateway) sends to every backend MCP. One repo, one version, three languages: TypeScript, Python, Go.

Your backend MCP's only auth job is to call this and trust what it returns. Install by **git tag**; there is no registry.

## Install

| Stack | Install | Needs |
|---|---|---|
| TypeScript / JS (Workers, Node ≥ 20, Deno, Lambda) | `npm i github:wego/mcp-identity#v1.1.0` (or `pnpm add`, `yarn add`) | nothing: the repo is public |
| Python ≥ 3.10 | `pip install "wego-mcp-identity @ git+https://github.com/wego/mcp-identity@v1.1.0"` | nothing |
| Go ≥ 1.23 | `go get github.com/wego/mcp-identity@v1.1.0` | nothing (if your `GOPRIVATE` covers `github.com/wego/*`, Go fetches straight from GitHub, which also works) |

## Use

```ts
import { verifyGatewayIdentity, IdentityVerifyError } from "@wego/mcp-identity";

const id = await verifyGatewayIdentity(request, {
  jwksUrl: "https://internal-mcp.wego.com/.well-known/jwks.json",
  expectedIssuer: "https://internal-mcp.wego.com",
  expectedAudience: "mcp:my-service",
});
// id.email, id.groups, id.mcp, id.auth_method
```

```python
from wego_mcp_identity import GatewayVerifier, IdentityVerifyError

verifier = GatewayVerifier(
    jwks_url="https://internal-mcp.wego.com/.well-known/jwks.json",
    expected_issuer="https://internal-mcp.wego.com",
    expected_audience="mcp:my-service",
)
ident = verifier.verify_headers(request.headers)
```

```go
v, err := mcpidentity.New(ctx, mcpidentity.Options{
    JWKSURL:          "https://internal-mcp.wego.com/.well-known/jwks.json",
    ExpectedIssuer:   "https://internal-mcp.wego.com",
    ExpectedAudience: "mcp:my-service",
})
id, err := v.VerifyRequest(r)
```

All three read the token from `X-Wego-Identity` when present (upstreams whose `Authorization` carries SigV4 or a static bearer), else from `Authorization: Bearer`. Return 401 on any error; log the error's `code`.

## What gets checked

1. `alg` is in your allowlist (`allowedAlgs` / `allowed_algs` / `AllowedAlgs`, default `["ES256"]`). Anything else is `bad_alg`, including `none` and `HS256`.
2. The key named by `kid` comes from the gateway JWKS, and **its** alg must equal the header's alg (no alg confusion).
3. The signature, then `exp` and `iat` (30 s skew), `iss`, `aud`.

Error codes are the same in every language: `missing_bearer · malformed · bad_alg · missing_kid · unknown_kid · bad_signature · expired · not_yet_valid · bad_issuer · bad_audience · bad_mac · jwks_unavailable · invalid`. (`bad_mac` only occurs with the optional identity MAC below.)

## Identity MAC (optional, PET-710)

The ES256 signature proves the gateway minted a token. The identity MAC adds a second, per-backend proof that survives a stolen or quantum-broken signing key: the gateway sends `x-wego-identity-mac: v1.<kid>.<mac>`, where `mac = base64url(HMAC-SHA256(key, "wego-mcp-identity-mac/v1\n" + jwt))` over the exact compact JWT. Each backend holds its own 32-byte key (base64url) in its own secret store. Design: [RFC](https://github.com/wego/wego-mcp-gateway/pull/50).

**Off by default**: without the option, behavior is identical to v1.0.1. The MAC is checked only after the signature and claims pass, over the same JWT, in constant time.

```ts
// pnpm add github:wego/mcp-identity#v1.1.0
const id = await verifyGatewayIdentity(request, {
  jwksUrl: "https://internal-mcp.wego.com/.well-known/jwks.json",
  expectedIssuer: "https://internal-mcp.wego.com",
  expectedAudience: "mcp:my-service",
  identityMac: { keys: { "2026-12": env.MCP_GATEWAY_MAC_KEY }, mode: "report" }, // then "enforce"
});
// Bad key/kid/mode throws IdentityMacConfigError (not a 401). validateIdentityMac(opts) checks at startup.
```

```python
# pip install "wego-mcp-identity @ git+https://github.com/wego/mcp-identity@v1.1.0"
verifier = GatewayVerifier(
    jwks_url="https://internal-mcp.wego.com/.well-known/jwks.json",
    expected_issuer="https://internal-mcp.wego.com",
    expected_audience="mcp:my-service",
    identity_mac_keys={"2026-12": os.environ["MCP_GATEWAY_MAC_KEY"]},
    identity_mac_mode="report",  # then "enforce"
)
ident = verifier.verify_headers(request.headers)  # reads x-wego-identity-mac too
# A bad key/kid/mode raises ValueError in the constructor.
```

```go
// go get github.com/wego/mcp-identity@v1.1.0
v, err := mcpidentity.New(ctx, mcpidentity.Options{
    JWKSURL:          "https://internal-mcp.wego.com/.well-known/jwks.json",
    ExpectedIssuer:   "https://internal-mcp.wego.com",
    ExpectedAudience: "mcp:my-service",
    IdentityMAC: &mcpidentity.IdentityMACOptions{
        Keys: map[string]string{"2026-12": os.Getenv("MCP_GATEWAY_MAC_KEY")},
        Mode: mcpidentity.MACModeReport, // then MACModeEnforce
    },
}) // a bad key/kid/mode is an error from New
id, err := v.VerifyRequest(r) // reads X-Wego-Identity-Mac too
```

- **Errors:** a missing header, unknown `kid` or wrong MAC is `bad_mac`; a malformed header (not 3 dot-separated parts, first part not `v1`, `kid` outside `[A-Za-z0-9_-]{1,32}`, MAC not 32 bytes of unpadded base64url) is `malformed`. Return 401 on either, as for any error.
- **Modes:** `enforce` (default) rejects. `report` accepts and logs one warning line with the error `code` and `kid` (never the token, key or MAC). Python logs to the `wego_mcp_identity` logger, Go to `Logf` (default `log.Printf`), TypeScript to `console.warn`.
- **Keys:** base64url (padding optional), at least 32 bytes decoded, keyed by `kid`. **Rotation:** add the new key beside the old one on the backend, switch the gateway's `kid`, then remove the old key. Either is accepted meanwhile.
- **Header access:** `verifyGatewayIdentity`, `verify_headers` and `VerifyRequest` read the header (name is case-insensitive). The lower-level `verify` / `verify_token` / `Verify` / `VerifyToken` calls can't see headers: pass it (`mac_header=`, `VerifyWithMAC`, `VerifyTokenWithMAC`, third argument of `verifyGatewayToken`) or they fail closed with `bad_mac` once a MAC is configured.
- **Rollout:** 1) provision the key on the backend and the gateway; 2) deploy with `report` and watch a week of logs for zero warnings on gateway traffic; 3) switch to `enforce`; 4) drop any static gateway-secret header.
- **Test helper:** `computeIdentityMac(jwt, kid, key)` / `compute_identity_mac` / `ComputeIdentityMAC` return the header value; all three are tested against one shared vector.

## Key rotation and new algorithms

- **Key rotation needs nothing from you.** The JWKS is cached 5 min, and an unknown `kid` refetches it at once (at most every 30 s), so a new gateway key is picked up on its first token. A retired key stops verifying when the cache expires. The 30 s limit is shared, so a flood of random `kid`s can delay a genuinely new key by up to 30 s; the gateway runbook publishes the next key 10 min before signing with it, so the normal cache refresh has it first.
- **A new algorithm is a config change.** When the gateway announces one (e.g. ML-DSA once JOSE and Web Crypto support it), upgrade to the release that supports it and add it to your allowlist before the gateway switches. ES384 is supported for compliance; it is not post-quantum.
- The gateway's rotation runbook: [docs/identity-header.md#key-rotation](https://github.com/wego/wego-mcp-gateway/blob/main/docs/identity-header.md#key-rotation).

## Versioning

Semver tags `vX.Y.Z` cover all three languages together. The TypeScript build (`dist/`) is committed so git installs need no build step; CI fails if it is stale.

## Develop

```bash
pnpm install && pnpm test && pnpm build            # TypeScript
python3 -m unittest discover -s tests -t .          # Python (needs pyjwt[crypto])
go vet ./... && go test ./...                       # Go
```

Owner: Eng Foundations. Background: PQC tracker item R0052, tickets PET-701 and PET-702.
