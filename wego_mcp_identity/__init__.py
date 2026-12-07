"""Verify identity tokens issued by wego-mcp-gateway.

    pip install "wego-mcp-identity @ git+https://github.com/wego/mcp-identity@v1.0.1"

    from wego_mcp_identity import GatewayVerifier, IdentityVerifyError

    verifier = GatewayVerifier(
        jwks_url="https://internal-mcp.wego.com/.well-known/jwks.json",
        expected_issuer="https://internal-mcp.wego.com",
        expected_audience="mcp:my-service",
        # allowed_algs=("ES256",),  # default; add an alg when the gateway announces one
    )

    ident = verifier.verify_headers(request.headers)   # or verifier.verify("Bearer <jwt>")
    # ident.email, ident.groups, ident.mcp, ident.auth_method: trust these.

One instance is safe to reuse across requests and threads.
"""

from __future__ import annotations

import dataclasses
import threading
import time
from typing import Any, Mapping, Optional, Sequence

import jwt  # PyJWT >= 2.8

__version__ = "1.0.1"

# JWS algs this package can verify. allowed_algs narrows this per backend.
SUPPORTED_ALGS = ("ES256", "ES384")
DEFAULT_ALLOWED_ALGS = ("ES256",)
# An unknown kid refetches the JWKS at most this often.
UNKNOWN_KID_REFETCH_SECONDS = 30.0


def _match(jwk_set: "jwt.PyJWKSet", kid: str) -> "Optional[jwt.PyJWK]":
    for key in jwk_set.keys:
        if key.key_id == kid and key.public_key_use in (None, "sig"):
            return key
    return None


@dataclasses.dataclass(frozen=True)
class GatewayIdentity:
    iss: str
    sub: str
    aud: str
    iat: int
    exp: int
    jti: str
    email: str
    groups: list[str]
    mcp: str
    auth_method: str  # "session" | "bearer" | "oauth"
    client_id: Optional[str] = None  # agent client acting for the user
    client_name: Optional[str] = None  # display only, self-asserted


class IdentityVerifyError(Exception):
    """A gateway identity token failed verification.

    ``code`` is a short stable string for logs and metrics: missing_bearer,
    malformed, bad_alg, missing_kid, unknown_kid, bad_signature, expired,
    not_yet_valid, bad_issuer, bad_audience, invalid.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class GatewayVerifier:
    def __init__(
        self,
        *,
        jwks_url: str,
        expected_issuer: str,
        expected_audience: str,
        cache_ttl_seconds: int = 300,
        clock_skew_seconds: int = 30,
        allowed_algs: Sequence[str] = DEFAULT_ALLOWED_ALGS,
    ) -> None:
        # cache_keys=False: a key the gateway retires stops being trusted once
        # the JWKS cache expires. The User-Agent matters: Cloudflare's WAF
        # blocks urllib's default one.
        self._jwks = jwt.PyJWKClient(
            jwks_url,
            cache_keys=False,
            cache_jwk_set=True,
            lifespan=cache_ttl_seconds,
            headers={"User-Agent": f"wego-mcp-identity/{__version__}"},
            timeout=10,
        )
        self._refresh_lock = threading.Lock()
        # -inf, not 0: monotonic() counts from boot, so 0 would block the
        # first refetch for 30 s after the host starts.
        self._last_refresh = float("-inf")
        self._issuer = expected_issuer
        self._audience = expected_audience
        self._skew = clock_skew_seconds
        self._algs = tuple(a for a in allowed_algs if a in SUPPORTED_ALGS)
        if not self._algs:
            raise ValueError(f"allowed_algs must include one of {SUPPORTED_ALGS}")

    def _key_for(self, kid: str) -> "jwt.PyJWK":
        """Find kid in the cached JWKS. On a miss, refetch at most once every
        UNKNOWN_KID_REFETCH_SECONDS: a gateway rotation is picked up at once,
        but random kids can't turn every request into a JWKS fetch."""
        try:
            found = _match(self._jwks.get_jwk_set(), kid)
            if found is not None:
                return found
            with self._refresh_lock:
                if time.monotonic() - self._last_refresh >= UNKNOWN_KID_REFETCH_SECONDS:
                    self._last_refresh = time.monotonic()
                    found = _match(self._jwks.get_jwk_set(refresh=True), kid)
        except jwt.PyJWKClientConnectionError as e:
            raise IdentityVerifyError("jwks_unavailable", str(e)) from e
        except jwt.PyJWTError as e:
            raise IdentityVerifyError("unknown_kid", str(e)) from e
        if found is None:
            raise IdentityVerifyError("unknown_kid", f"unknown kid {kid}")
        return found

    def verify_headers(self, headers: Mapping[str, Any]) -> GatewayIdentity:
        """Verify from request headers: X-Wego-Identity when the upstream owns
        Authorization (SigV4, static bearer), else Authorization: Bearer."""
        lowered = {str(k).lower(): v for k, v in headers.items()}
        token = lowered.get("x-wego-identity")
        if token:
            return self.verify_token(str(token))
        return self.verify(lowered.get("authorization"))

    def verify(self, authorization_header: Optional[str]) -> GatewayIdentity:
        if not authorization_header or not authorization_header.startswith("Bearer "):
            raise IdentityVerifyError("missing_bearer", "missing gateway identity bearer token")
        return self.verify_token(authorization_header[len("Bearer ") :])

    def verify_token(self, token: str) -> GatewayIdentity:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            raise IdentityVerifyError("malformed", str(e)) from e
        alg = header.get("alg")
        if alg not in self._algs:
            raise IdentityVerifyError("bad_alg", f"unsupported alg {alg}")
        if not header.get("kid"):
            raise IdentityVerifyError("missing_kid", "missing kid")

        signing_key = self._key_for(str(header["kid"]))
        # The key decides the alg, not the token.
        if signing_key.algorithm_name != alg:
            raise IdentityVerifyError(
                "bad_alg", f"alg {alg} does not match key alg {signing_key.algorithm_name}"
            )

        try:
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=[alg],
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._skew,
                options={"require": ["exp", "iat", "iss", "aud"]},
            )
        except jwt.ExpiredSignatureError as e:
            raise IdentityVerifyError("expired", str(e)) from e
        except jwt.ImmatureSignatureError as e:
            raise IdentityVerifyError("not_yet_valid", str(e)) from e
        except jwt.InvalidIssuerError as e:
            raise IdentityVerifyError("bad_issuer", str(e)) from e
        except jwt.InvalidAudienceError as e:
            raise IdentityVerifyError("bad_audience", str(e)) from e
        except jwt.InvalidSignatureError as e:
            raise IdentityVerifyError("bad_signature", str(e)) from e
        except jwt.InvalidAlgorithmError as e:
            raise IdentityVerifyError("bad_alg", str(e)) from e
        except jwt.PyJWTError as e:
            raise IdentityVerifyError("invalid", str(e)) from e

        try:
            return GatewayIdentity(
                iss=str(claims["iss"]),
                sub=str(claims["sub"]),
                aud=str(claims["aud"]),
                iat=int(claims["iat"]),
                exp=int(claims["exp"]),
                jti=str(claims["jti"]),
                email=str(claims["email"]),
                groups=[str(g) for g in claims.get("groups", [])],
                mcp=str(claims["mcp"]),
                auth_method=str(claims["auth_method"]),
                client_id=claims.get("client_id"),
                client_name=claims.get("client_name"),
            )
        except (KeyError, TypeError, ValueError) as e:
            raise IdentityVerifyError("malformed", f"missing or wrong-typed claim: {e}") from e
