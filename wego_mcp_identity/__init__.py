"""Verify identity tokens issued by wego-mcp-gateway.

    pip install "wego-mcp-identity @ git+https://github.com/wego/mcp-identity@v1.1.0"

    from wego_mcp_identity import GatewayVerifier, IdentityVerifyError

    verifier = GatewayVerifier(
        jwks_url="https://internal-mcp.wego.com/.well-known/jwks.json",
        expected_issuer="https://internal-mcp.wego.com",
        expected_audience="mcp:my-service",
        # allowed_algs=("ES256",),  # default; add an alg when the gateway announces one
    )

    ident = verifier.verify_headers(request.headers)   # or verifier.verify("Bearer <jwt>")
    # ident.email, ident.groups, ident.mcp, ident.auth_method: trust these.

Optional identity MAC (PET-710): pass identity_mac_keys={"<kid>": "<base64url key>"}
and identity_mac_mode="report" | "enforce" to also check the gateway's
x-wego-identity-mac header. Off by default.

One instance is safe to reuse across requests and threads.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import hmac
import logging
import re
import threading
import time
from typing import Any, Mapping, Optional, Sequence

import jwt  # PyJWT >= 2.8

__version__ = "1.1.0"

# JWS algs this package can verify. allowed_algs narrows this per backend.
SUPPORTED_ALGS = ("ES256", "ES384")
DEFAULT_ALLOWED_ALGS = ("ES256",)
IDENTITY_MAC_HEADER = "x-wego-identity-mac"
_MAC_CONTEXT = b"wego-mcp-identity-mac/v1\n"
_MAC_KID_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")
_MIN_MAC_KEY_BYTES = 32
_MAC_MODES = ("enforce", "report")

_log = logging.getLogger(__name__)

# An unknown kid refetches the JWKS at most this often.
UNKNOWN_KID_REFETCH_SECONDS = 30.0


def _match(jwk_set: "jwt.PyJWKSet", kid: str) -> "Optional[jwt.PyJWK]":
    for key in jwk_set.keys:
        if key.key_id == kid and key.public_key_use in (None, "sig"):
            return key
    return None


def _b64url_decode(s: str) -> Optional[bytes]:
    """Strict base64url decode (padding optional); None when not base64url."""
    bare = s.rstrip("=") if s.count("=") <= 2 else s
    if not _B64URL_RE.fullmatch(bare) or len(bare) % 4 == 1:
        return None
    try:
        return base64.urlsafe_b64decode(bare + "=" * (-len(bare) % 4))
    except (binascii.Error, ValueError):
        return None


def _b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _mac_key(kid: str, key_b64url: str) -> bytes:
    """Validate a MAC kid + key and return the raw key. ValueError if unusable."""
    if not _MAC_KID_RE.fullmatch(kid):
        raise ValueError(f"identity MAC kid {kid!r} must match {_MAC_KID_RE.pattern}")
    raw = _b64url_decode(key_b64url) if isinstance(key_b64url, str) else None
    if raw is None:
        raise ValueError(f"identity MAC key for kid {kid} is not base64url")
    if len(raw) < _MIN_MAC_KEY_BYTES:
        raise ValueError(f"identity MAC key for kid {kid} must be at least {_MIN_MAC_KEY_BYTES} bytes")
    return raw


def compute_identity_mac(jwt_token: str, kid: str, key_b64url: str) -> str:
    """The x-wego-identity-mac header value for a compact JWT:
    ``v1.<kid>.<base64url(HMAC-SHA256(key, "wego-mcp-identity-mac/v1\\n" + jwt))>``.
    The gateway signs with the same construction; backends rarely need this
    outside tests."""
    key = _mac_key(kid, key_b64url)
    mac = hmac.new(key, _MAC_CONTEXT + jwt_token.encode("utf-8"), hashlib.sha256).digest()
    return f"v1.{kid}.{_b64url_encode(mac)}"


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
    not_yet_valid, bad_issuer, bad_audience, bad_mac, invalid.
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
        identity_mac_keys: Optional[Mapping[str, str]] = None,
        identity_mac_mode: str = "enforce",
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
        # Identity MAC (PET-710): off unless keys are given. A bad key, kid or
        # mode fails here, at construction, not on a request.
        self._mac_keys: Optional[dict[str, bytes]] = None
        self._mac_mode = identity_mac_mode
        if identity_mac_keys is not None:
            if identity_mac_mode not in _MAC_MODES:
                raise ValueError(f"identity_mac_mode must be one of {_MAC_MODES}")
            if not identity_mac_keys:
                raise ValueError("identity_mac_keys must have at least one kid")
            self._mac_keys = {kid: _mac_key(kid, k) for kid, k in identity_mac_keys.items()}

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
        mac = lowered.get(IDENTITY_MAC_HEADER)
        mac = str(mac) if mac else None
        token = lowered.get("x-wego-identity")
        if token:
            return self.verify_token(str(token), mac_header=mac)
        return self.verify(lowered.get("authorization"), mac_header=mac)

    def verify(
        self, authorization_header: Optional[str], mac_header: Optional[str] = None
    ) -> GatewayIdentity:
        if not authorization_header or not authorization_header.startswith("Bearer "):
            raise IdentityVerifyError("missing_bearer", "missing gateway identity bearer token")
        return self.verify_token(authorization_header[len("Bearer ") :], mac_header)

    def verify_token(self, token: str, mac_header: Optional[str] = None) -> GatewayIdentity:
        """Verify a bare JWT. ``mac_header`` is the x-wego-identity-mac value;
        it is only read when identity_mac_keys is set (verify_headers passes
        it for you). With a MAC configured and no header, the result is
        bad_mac, so a call path that can't see the header fails closed."""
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

        ident = self._identity_from_claims(claims)
        if self._mac_keys is not None:
            self._check_identity_mac(token, mac_header)
        return ident

    @staticmethod
    def _identity_from_claims(claims: Mapping[str, Any]) -> GatewayIdentity:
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

    def _check_identity_mac(self, token: str, header: Optional[str]) -> None:
        """Constant-time check of the MAC header over the JWT just verified."""
        assert self._mac_keys is not None
        kid: Optional[str] = None  # set once it passes the charset check, so logs stay clean
        try:
            if not header:
                raise IdentityVerifyError("bad_mac", "missing identity MAC header")
            parts = header.split(".")
            if len(parts) != 3 or parts[0] != "v1":
                raise IdentityVerifyError("malformed", "malformed identity MAC header")
            if not _MAC_KID_RE.fullmatch(parts[1]):
                raise IdentityVerifyError("malformed", "malformed identity MAC kid")
            kid = parts[1]
            got = _b64url_decode(parts[2])
            # 32 bytes, canonical encoding (no padding, no stray trailing bits).
            if got is None or len(got) != 32 or _b64url_encode(got) != parts[2]:
                raise IdentityVerifyError("malformed", "malformed identity MAC value")
            key = self._mac_keys.get(kid)
            if key is None:
                raise IdentityVerifyError("bad_mac", "unknown identity MAC kid")
            want = hmac.new(key, _MAC_CONTEXT + token.encode("utf-8"), hashlib.sha256).digest()
            if not hmac.compare_digest(want, got):
                raise IdentityVerifyError("bad_mac", "identity MAC mismatch")
        except IdentityVerifyError as e:
            if self._mac_mode == "enforce":
                raise
            # report mode: one line, never the token, key or MAC value.
            _log.warning(
                "identity MAC check failed (report mode, accepted): code=%s kid=%s", e.code, kid or "-"
            )
