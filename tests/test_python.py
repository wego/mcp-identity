import base64
import http.server
import json
import threading
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from wego_mcp_identity import GatewayVerifier, IdentityVerifyError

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


if __name__ == "__main__":
    unittest.main()
