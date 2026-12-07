# mcp-identity

Verify the identity token that [wego-mcp-gateway](https://github.com/wego/wego-mcp-gateway) sends to every backend MCP. One repo, one version, three languages: TypeScript, Python, Go.

Your backend MCP's only auth job is to call this and trust what it returns. Install by **git tag**; there is no registry.

## Install

| Stack | Install | Needs |
|---|---|---|
| TypeScript / JS (Workers, Node ≥ 20, Deno, Lambda) | `npm i github:wego/mcp-identity#v1.0.0` (or `pnpm add`, `yarn add`) | nothing: the repo is public |
| Python ≥ 3.10 | `pip install "wego-mcp-identity @ git+https://github.com/wego/mcp-identity@v1.0.0"` | nothing |
| Go ≥ 1.23 | `go get github.com/wego/mcp-identity@v1.0.0` | nothing (if your `GOPRIVATE` covers `github.com/wego/*`, Go fetches straight from GitHub, which also works) |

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

Error codes are the same in every language: `missing_bearer · malformed · bad_alg · missing_kid · unknown_kid · bad_signature · expired · not_yet_valid · bad_issuer · bad_audience · jwks_unavailable · invalid`.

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
