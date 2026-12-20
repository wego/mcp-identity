import base64
import http.server
import json
import threading
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from wego_mcp_identity import GatewayVerifier, IdentityVerifyError, compute_identity_mac

STATE = {"keys": [], "ua": ""}


class _H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        STATE["ua"] = self.headers.get("User-Agent", "")
        STATE["fetches"] = STATE.get("fetches", 0) + 1
        body = json.dumps({"keys": STATE["keys"]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _key(curve=ec.SECP256R1, kid="a", alg="ES256"):
    k = ec.generate_private_key(curve())
    pub = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(k.public_key()))
    pub.update(kid=kid, alg=alg, use="sig")
    return k, pub


def _claims(**over):
    now = int(time.time())
    c = dict(iss="https://gw", sub="x@wego.com", aud="mcp:t", iat=now, exp=now + 60, jti="j",
             email="x@wego.com", groups=["devs"], mcp="t", auth_method="session")
    c.update(over)
    return c


class VerifierTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_port}/jwks.json"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def v(self, **kw):
        return GatewayVerifier(jwks_url=self.url, expected_issuer="https://gw", expected_audience="mcp:t", **kw)

    def code(self, fn):
        try:
            fn()
            return "ok"
        except IdentityVerifyError as e:
            return e.code

    def test_valid_and_user_agent(self):
        k, pub = _key()
        STATE["keys"] = [pub]
        ident = self.v().verify("Bearer " + jwt.encode(_claims(), k, "ES256", headers={"kid": "a"}))
        self.assertEqual(ident.email, "x@wego.com")
        self.assertTrue(STATE["ua"].startswith("wego-mcp-identity/"))

    def test_rotation_unknown_kid_refetches(self):
        a, pa = _key(kid="a")
        b, pb = _key(kid="b")
        STATE["keys"] = [pa]
        v = self.v()
        v.verify("Bearer " + jwt.encode(_claims(), a, "ES256", headers={"kid": "a"}))
        STATE["keys"] = [pb, pa]
        self.assertEqual(self.code(lambda: v.verify("Bearer " + jwt.encode(_claims(), b, "ES256", headers={"kid": "b"}))), "ok")

    def test_rotation_right_after_host_boot(self):
        # time.monotonic() counts from boot; a just-started host must still refetch.
        import unittest.mock
        with unittest.mock.patch("wego_mcp_identity.time.monotonic", return_value=5.0):
            self.test_rotation_unknown_kid_refetches()

    def test_random_kids_cannot_force_a_fetch_per_request(self):
        a, pa = _key(kid="a")
        STATE["keys"] = [pa]
        STATE["fetches"] = 0
        v = self.v()
        v.verify("Bearer " + jwt.encode(_claims(), a, "ES256", headers={"kid": "a"}))
        for i in range(20):
            t = jwt.encode(_claims(), a, "ES256", headers={"kid": f"random-{i}"})
            self.assertEqual(self.code(lambda: v.verify("Bearer " + t)), "unknown_kid")
        # One initial fetch plus at most one rate-limited refetch.
        self.assertLessEqual(STATE["fetches"], 2)

    def test_retired_key_stops_verifying_after_cache_ttl(self):
        a, pa = _key(kid="a")
        b, pb = _key(kid="b")
        STATE["keys"] = [pa]
        v = self.v(cache_ttl_seconds=1)
        ta = jwt.encode(_claims(), a, "ES256", headers={"kid": "a"})
        v.verify("Bearer " + ta)
        STATE["keys"] = [pb]
        time.sleep(1.2)
        self.assertEqual(self.code(lambda: v.verify("Bearer " + ta)), "unknown_kid")

    def test_allowlist_and_alg_confusion(self):
        a, pa = _key(kid="a")
        p, pp = _key(ec.SECP384R1, kid="p", alg="ES384")
        STATE["keys"] = [pa, pp, {"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": "AAAA"}]
        t384 = jwt.encode(_claims(), p, "ES384", headers={"kid": "p"})
        self.assertEqual(self.code(lambda: self.v().verify("Bearer " + t384)), "bad_alg")
        both = self.v(allowed_algs=("ES256", "ES384"))
        self.assertEqual(self.code(lambda: both.verify("Bearer " + t384)), "ok")
        t256 = jwt.encode(_claims(), a, "ES256", headers={"kid": "a"})
        h = base64.urlsafe_b64encode(json.dumps({"alg": "ES384", "kid": "a"}).encode()).rstrip(b"=").decode()
        self.assertEqual(self.code(lambda: both.verify("Bearer " + h + "." + t256.split(".", 1)[1])), "bad_alg")

    def test_headers_x_wego_identity_first(self):
        k, pub = _key()
        STATE["keys"] = [pub]
        t = jwt.encode(_claims(), k, "ES256", headers={"kid": "a"})
        ident = self.v().verify_headers({"X-Wego-Identity": t, "Authorization": "AWS4-HMAC-SHA256 x"})
        self.assertEqual(ident.mcp, "t")
        self.assertEqual(self.code(lambda: self.v().verify_headers({})), "missing_bearer")

    def test_claim_checks(self):
        k, pub = _key()
        STATE["keys"] = [pub]
        enc = lambda **o: "Bearer " + jwt.encode(_claims(**o), k, "ES256", headers={"kid": "a"})
        self.assertEqual(self.code(lambda: self.v().verify(enc(exp=int(time.time()) - 100))), "expired")
        self.assertEqual(self.code(lambda: self.v().verify(enc(iss="x"))), "bad_issuer")
        self.assertEqual(self.code(lambda: self.v().verify(enc(aud="x"))), "bad_audience")


# Shared vector: the gateway and the TS and Go packages test the same one.
VEC_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"  # bytes 0..31
VEC_JWT = "eyJhbGciOiJFUzI1NiIsImtpZCI6InRlc3QifQ.eyJzdWIiOiJ0ZXN0QHdlZ28uY29tIn0.c2lnbmF0dXJl"
VEC_HEADER = "v1.test-1.z75l34UQyw5Ca8DmFrGJfnIrCDHN8DU43f6yrTt4dfA"

KEY_A = VEC_KEY
KEY_B = base64.urlsafe_b64encode(bytes([7]) * 32).rstrip(b"=").decode()
H = "x-wego-identity-mac"


class IdentityMacTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_port}/jwks.json"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        k, pub = _key()
        STATE["keys"] = [pub]
        self.k = k

    def tok(self, **over):
        return jwt.encode(_claims(**over), self.k, "ES256", headers={"kid": "a"})

    def v(self, keys=None, mode="enforce", **kw):
        keys = {"2026-12": KEY_A} if keys is None else keys
        return GatewayVerifier(
            jwks_url=self.url, expected_issuer="https://gw", expected_audience="mcp:t",
            identity_mac_keys=keys, identity_mac_mode=mode, **kw,
        )

    def plain(self):
        return GatewayVerifier(jwks_url=self.url, expected_issuer="https://gw", expected_audience="mcp:t")

    def code(self, fn):
        try:
            fn()
            return "ok"
        except IdentityVerifyError as e:
            return e.code

    def hdrs(self, t, mac=None, via="authorization"):
        h = {"Authorization": "Bearer " + t} if via == "authorization" else {"X-Wego-Identity": t, "Authorization": "AWS4-HMAC-SHA256 x"}
        if mac is not None:
            h["X-Wego-Identity-MAC"] = mac
        return h

    def test_vector(self):
        self.assertEqual(compute_identity_mac(VEC_JWT, "test-1", VEC_KEY), VEC_HEADER)
        self.assertEqual(compute_identity_mac(VEC_JWT, "test-1", VEC_KEY + "="), VEC_HEADER)  # padding optional

    def test_valid_mac_from_either_header_case_insensitive(self):
        t = self.tok()
        mac = compute_identity_mac(t, "2026-12", KEY_A)
        v = self.v()
        self.assertEqual(v.verify_headers(self.hdrs(t, mac)).email, "x@wego.com")
        self.assertEqual(v.verify_headers(self.hdrs(t, mac, via="x")).email, "x@wego.com")
        self.assertEqual(v.verify("Bearer " + t, mac_header=mac).email, "x@wego.com")
        self.assertEqual(v.verify_token(t, mac_header=mac).email, "x@wego.com")

    def test_rfc_case_jwks_valid_token_without_mac_is_bad_mac(self):
        t = self.tok()
        self.assertEqual(self.code(lambda: self.plain().verify_headers(self.hdrs(t))), "ok")
        self.assertEqual(self.code(lambda: self.v().verify_headers(self.hdrs(t))), "bad_mac")
        # a call path that cannot see the header fails closed
        self.assertEqual(self.code(lambda: self.v().verify("Bearer " + t)), "bad_mac")
        self.assertEqual(self.code(lambda: self.v().verify_token(t)), "bad_mac")

    def test_tampered_jwt_or_mac(self):
        t1, t2 = self.tok(jti="one"), self.tok(jti="two")
        mac1 = compute_identity_mac(t1, "2026-12", KEY_A)
        self.assertEqual(self.code(lambda: self.v().verify_headers(self.hdrs(t2, mac1))), "bad_mac")
        flipped = mac1[:-5] + ("B" if mac1[-5] == "A" else "A") + mac1[-4:]
        self.assertEqual(self.code(lambda: self.v().verify_headers(self.hdrs(t1, flipped))), "bad_mac")

    def test_unknown_kid_and_other_key(self):
        t = self.tok()
        for mac in (compute_identity_mac(t, "other", KEY_A), compute_identity_mac(t, "2026-12", KEY_B)):
            self.assertEqual(self.code(lambda: self.v().verify_headers(self.hdrs(t, mac))), "bad_mac")

    def test_key_rotation_either_kid(self):
        t = self.tok()
        v = self.v(keys={"old": KEY_A, "new": KEY_B})
        for kid, key in (("old", KEY_A), ("new", KEY_B)):
            self.assertEqual(self.code(lambda: v.verify_headers(self.hdrs(t, compute_identity_mac(t, kid, key)))), "ok")
        self.assertEqual(self.code(lambda: v.verify_headers(self.hdrs(t, compute_identity_mac(t, "old", KEY_B)))), "bad_mac")

    def test_malformed_header(self):
        t = self.tok()
        mac = compute_identity_mac(t, "2026-12", KEY_A).split(".")[2]
        for bad in ("v1.2026-12", f"v1.2026-12.{mac}.extra", f"v2.2026-12.{mac}", f"v1.bad kid.{mac}", f"v1..{mac}",
                    f"v1.{'k' * 33}.{mac}", "v1.2026-12.!!!", "v1.2026-12.AAAA", f"v1.2026-12.{mac}="):
            self.assertEqual(self.code(lambda: self.v().verify_headers(self.hdrs(t, bad))), "malformed", bad)

    def test_mac_checked_after_signature_and_claims(self):
        t = self.tok(exp=int(time.time()) - 100)
        mac = compute_identity_mac(t, "2026-12", KEY_A)
        self.assertEqual(self.code(lambda: self.v().verify_headers(self.hdrs(t, mac))), "expired")
        self.assertEqual(self.code(lambda: self.v().verify_headers(self.hdrs(t))), "expired")

    def test_report_mode_accepts_and_warns_without_secrets(self):
        t = self.tok()
        wrong = compute_identity_mac(t, "2026-12", KEY_B)
        unknown = compute_identity_mac(t, "other", KEY_A)
        v = self.v(mode="report")
        for mac in (None, "", wrong, unknown, "garbage"):
            with self.assertLogs("wego_mcp_identity", "WARNING") as cm:
                self.assertEqual(self.code(lambda: v.verify_headers(self.hdrs(t, mac))), "ok")
            self.assertEqual(len(cm.records), 1)
            line = cm.records[0].getMessage()
            self.assertRegex(line, r"code=(bad_mac|malformed)")
            for secret in (t, KEY_A, KEY_B, wrong.split(".")[2], unknown.split(".")[2]):
                self.assertNotIn(secret, line)
        with self.assertLogs("wego_mcp_identity", "WARNING") as cm:
            v.verify_headers(self.hdrs(t, unknown))
        self.assertIn("code=bad_mac kid=other", cm.records[0].getMessage())

    def test_report_mode_quiet_on_valid_and_still_rejects_bad_claims(self):
        t = self.tok()
        with self.assertNoLogs("wego_mcp_identity", "WARNING"):
            self.v(mode="report").verify_headers(self.hdrs(t, compute_identity_mac(t, "2026-12", KEY_A)))
        self.assertEqual(self.code(lambda: self.v(mode="report").verify_headers(self.hdrs(self.tok(aud="x")))), "bad_audience")

    def test_config_errors_at_construction(self):
        short = base64.urlsafe_b64encode(bytes(31)).decode()
        for keys in ({"k": short}, {"k": "***"}, {"a.b": KEY_A}, {}):
            with self.assertRaises(ValueError, msg=str(keys)):
                self.v(keys=keys)
        with self.assertRaises(ValueError):
            self.v(mode="bogus")
        with self.assertRaises(ValueError):
            compute_identity_mac(VEC_JWT, "k", short)

    def test_no_option_is_v101_behavior(self):
        t = self.tok()
        v = self.plain()
        self.assertEqual(self.code(lambda: v.verify_headers(self.hdrs(t))), "ok")
        self.assertEqual(self.code(lambda: v.verify_headers(self.hdrs(t, "garbage"))), "ok")
        with self.assertNoLogs("wego_mcp_identity", "WARNING"):
            v.verify("Bearer " + t)


if __name__ == "__main__":
    unittest.main()
