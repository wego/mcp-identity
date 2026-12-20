package mcpidentity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type jwksServer struct {
	mu   sync.Mutex
	keys []any
	ua   string
}

func (s *jwksServer) set(keys ...any) { s.mu.Lock(); s.keys = keys; s.mu.Unlock() }

func (s *jwksServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ua = r.Header.Get("User-Agent")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": s.keys})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func pubJWK(k *ecdsa.PrivateKey, kid, alg string) map[string]any {
	size := (k.Curve.Params().BitSize + 7) / 8
	x, y := make([]byte, size), make([]byte, size)
	k.PublicKey.X.FillBytes(x)
	k.PublicKey.Y.FillBytes(y)
	return map[string]any{"kty": "EC", "crv": k.Curve.Params().Name, "x": b64(x), "y": b64(y), "kid": kid, "alg": alg, "use": "sig"}
}

func claims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{"iss": "https://gw", "sub": "x", "aud": "mcp:t", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"jti": "j", "email": "x@wego.com", "groups": []any{"devs"}, "mcp": "t", "auth_method": "session"}
}

func sign(t *testing.T, m jwt.SigningMethod, k *ecdsa.PrivateKey, kid string) string {
	tk := jwt.NewWithClaims(m, claims())
	tk.Header["kid"] = kid
	s, err := tk.SignedString(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func code(err error) string {
	if err == nil {
		return "ok"
	}
	var ve *VerifyError
	if errors.As(err, &ve) {
		return ve.Code
	}
	return err.Error()
}

func newV(t *testing.T, url string, algs ...string) *Verifier {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	v, err := New(ctx, Options{JWKSURL: url, ExpectedIssuer: "https://gw", ExpectedAudience: "mcp:t", AllowedAlgs: algs})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerify(t *testing.T) {
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	s := &jwksServer{}
	s.set(pubJWK(a, "a", "ES256"), pubJWK(p, "p", "ES384"))
	srv := httptest.NewServer(s)
	defer srv.Close()

	def := newV(t, srv.URL)
	both := newV(t, srv.URL, "ES256", "ES384")
	t256 := sign(t, jwt.SigningMethodES256, a, "a")
	t384 := sign(t, jwt.SigningMethodES384, p, "p")
	hdr, _ := json.Marshal(map[string]string{"alg": "ES384", "kid": "a"})
	confusion := b64(hdr) + "." + strings.SplitN(t256, ".", 2)[1]

	cases := map[string][2]string{
		"es256 default":  {code(must(def.Verify("Bearer " + t256))), "ok"},
		"es384 default":  {code(must(def.Verify("Bearer " + t384))), "bad_alg"},
		"es384 allowed":  {code(must(both.Verify("Bearer " + t384))), "ok"},
		"alg confusion":  {code(must(both.Verify("Bearer " + confusion))), "bad_alg"},
		"missing bearer": {code(must(def.Verify(""))), "missing_bearer"},
	}
	for name, c := range cases {
		if c[0] != c[1] {
			t.Errorf("%s: got %s want %s", name, c[0], c[1])
		}
	}
	if !strings.HasPrefix(s.ua, "wego-mcp-identity/") {
		t.Errorf("user agent %q", s.ua)
	}

	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("X-Wego-Identity", t256)
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 x")
	if _, err := def.VerifyRequest(r); err != nil {
		t.Errorf("X-Wego-Identity: %v", err)
	}
	if _, err := New(context.Background(), Options{JWKSURL: srv.URL, ExpectedIssuer: "x", ExpectedAudience: "y", AllowedAlgs: []string{"HS256"}}); err == nil {
		t.Error("expected error for unsupported-only AllowedAlgs")
	}
}

func TestRotationPicksUpNewKid(t *testing.T) {
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s := &jwksServer{}
	s.set(pubJWK(a, "a", "ES256"))
	srv := httptest.NewServer(s)
	defer srv.Close()
	v := newV(t, srv.URL)
	if got := code(must(v.Verify("Bearer " + sign(t, jwt.SigningMethodES256, a, "a")))); got != "ok" {
		t.Fatalf("old key: %s", got)
	}
	s.set(pubJWK(b, "b", "ES256"), pubJWK(a, "a", "ES256"))
	if got := code(must(v.Verify("Bearer " + sign(t, jwt.SigningMethodES256, b, "b")))); got != "ok" {
		t.Fatalf("new kid after rotation: %s", got)
	}
}

func must(_ *Identity, err error) error { return err }

// Shared vector: the gateway and the TS and Python packages test the same one.
const (
	vecKey    = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" // bytes 0..31
	vecJWT    = "eyJhbGciOiJFUzI1NiIsImtpZCI6InRlc3QifQ.eyJzdWIiOiJ0ZXN0QHdlZ28uY29tIn0.c2lnbmF0dXJl"
	vecHeader = "v1.test-1.z75l34UQyw5Ca8DmFrGJfnIrCDHN8DU43f6yrTt4dfA"
)

var keyB = b64(bytes32(7))

func bytes32(n byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = n
	}
	return b
}

func mustMAC(t *testing.T, jwtStr, kid, key string) string {
	t.Helper()
	h, err := ComputeIdentityMAC(jwtStr, kid, key)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestComputeIdentityMACVector(t *testing.T) {
	if got := mustMAC(t, vecJWT, "test-1", vecKey); got != vecHeader {
		t.Errorf("got %s want %s", got, vecHeader)
	}
	if got := mustMAC(t, vecJWT, "test-1", vecKey+"="); got != vecHeader { // padding optional
		t.Errorf("padded key: got %s", got)
	}
}

func macVerifier(t *testing.T, url string, o *IdentityMACOptions) *Verifier {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	v, err := New(ctx, Options{JWKSURL: url, ExpectedIssuer: "https://gw", ExpectedAudience: "mcp:t", IdentityMAC: o})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestIdentityMAC(t *testing.T) {
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s := &jwksServer{}
	s.set(pubJWK(a, "a", "ES256"))
	srv := httptest.NewServer(s)
	defer srv.Close()

	tok := sign(t, jwt.SigningMethodES256, a, "a")
	other := tok + "x" // any different string: MAC of "another token"
	mac := mustMAC(t, tok, "2026-12", vecKey)
	macPart := strings.Split(mac, ".")[2]
	flipped := mac[:len(mac)-5] + map[bool]string{true: "B", false: "A"}[mac[len(mac)-5] == 'A'] + mac[len(mac)-4:]

	enforce := macVerifier(t, srv.URL, &IdentityMACOptions{Keys: map[string]string{"2026-12": vecKey}})
	rotating := macVerifier(t, srv.URL, &IdentityMACOptions{Keys: map[string]string{"old": vecKey, "new": keyB}, Mode: MACModeEnforce})
	plain := newV(t, srv.URL)

	req := func(authz, xid, macHdr string) *http.Request {
		r := httptest.NewRequest("POST", "/", nil)
		if authz != "" {
			r.Header.Set("Authorization", authz)
		}
		if xid != "" {
			r.Header.Set("X-Wego-Identity", xid)
		}
		if macHdr != "" {
			r.Header.Set("x-wego-identity-mac", macHdr) // canonicalized: lookup is case-insensitive
		}
		return r
	}
	got := func(v *Verifier, r *http.Request) string { return code(must(v.VerifyRequest(r))) }

	t.Run("valid, from Bearer or X-Wego-Identity", func(t *testing.T) {
		if g := got(enforce, req("Bearer "+tok, "", mac)); g != "ok" {
			t.Errorf("bearer: %s", g)
		}
		if g := got(enforce, req("AWS4-HMAC-SHA256 x", tok, mac)); g != "ok" {
			t.Errorf("x-wego-identity: %s", g)
		}
		if g := code(must(enforce.VerifyWithMAC("Bearer "+tok, mac))); g != "ok" {
			t.Errorf("VerifyWithMAC: %s", g)
		}
		if g := code(must(enforce.VerifyTokenWithMAC(tok, mac))); g != "ok" {
			t.Errorf("VerifyTokenWithMAC: %s", g)
		}
	})

	t.Run("RFC case: JWKS-valid token without a MAC is bad_mac", func(t *testing.T) {
		if g := got(plain, req("Bearer "+tok, "", "")); g != "ok" {
			t.Fatalf("plain: %s", g)
		}
		if g := got(enforce, req("Bearer "+tok, "", "")); g != "bad_mac" {
			t.Errorf("enforce: %s", g)
		}
		// call paths that cannot see the header fail closed
		if g := code(must(enforce.Verify("Bearer " + tok))); g != "bad_mac" {
			t.Errorf("Verify: %s", g)
		}
		if g := code(must(enforce.VerifyToken(tok))); g != "bad_mac" {
			t.Errorf("VerifyToken: %s", g)
		}
	})

	t.Run("tampered, unknown kid, other key", func(t *testing.T) {
		cases := map[string]string{
			"mac of another token": mustMAC(t, other, "2026-12", vecKey),
			"flipped mac":          flipped,
			"unknown kid":          mustMAC(t, tok, "other", vecKey),
			"other key":            mustMAC(t, tok, "2026-12", keyB),
		}
		for name, h := range cases {
			if g := got(enforce, req("Bearer "+tok, "", h)); g != "bad_mac" {
				t.Errorf("%s: %s", name, g)
			}
		}
	})

	t.Run("key rotation", func(t *testing.T) {
		for kid, key := range map[string]string{"old": vecKey, "new": keyB} {
			if g := got(rotating, req("Bearer "+tok, "", mustMAC(t, tok, kid, key))); g != "ok" {
				t.Errorf("%s: %s", kid, g)
			}
		}
		if g := got(rotating, req("Bearer "+tok, "", mustMAC(t, tok, "old", keyB))); g != "bad_mac" {
			t.Errorf("right kid, wrong key: %s", g)
		}
	})

	t.Run("malformed header", func(t *testing.T) {
		for _, h := range []string{
			"v1.2026-12", "v1.2026-12." + macPart + ".extra", "v2.2026-12." + macPart, "v1.bad kid." + macPart,
			"v1.." + macPart, "v1." + strings.Repeat("k", 33) + "." + macPart, "v1.2026-12.!!!", "v1.2026-12.AAAA",
			"v1.2026-12." + macPart + "=",
		} {
			if g := got(enforce, req("Bearer "+tok, "", h)); g != "malformed" {
				t.Errorf("%q: %s", h, g)
			}
		}
	})

	t.Run("MAC is checked after signature and claims", func(t *testing.T) {
		expired := jwt.NewWithClaims(jwt.SigningMethodES256, func() jwt.MapClaims {
			c := claims()
			c["exp"] = time.Now().Add(-time.Hour).Unix()
			return c
		}())
		expired.Header["kid"] = "a"
		et, _ := expired.SignedString(a)
		if g := code(must(enforce.VerifyTokenWithMAC(et, mustMAC(t, et, "2026-12", vecKey)))); g != "expired" {
			t.Errorf("with mac: %s", g)
		}
		if g := code(must(enforce.VerifyTokenWithMAC(et, ""))); g != "expired" {
			t.Errorf("without mac: %s", g)
		}
	})

	t.Run("report mode accepts and warns once, without secrets", func(t *testing.T) {
		var lines []string
		rv := macVerifier(t, srv.URL, &IdentityMACOptions{
			Keys: map[string]string{"2026-12": vecKey}, Mode: MACModeReport,
			Logf: func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) },
		})
		wrong := mustMAC(t, tok, "2026-12", keyB)
		unknown := mustMAC(t, tok, "other", vecKey)
		for _, h := range []string{"", wrong, unknown, "garbage"} {
			lines = nil
			if g := got(rv, req("Bearer "+tok, "", h)); g != "ok" {
				t.Errorf("%q: %s", h, g)
			}
			if len(lines) != 1 || !strings.Contains(lines[0], "code=") || !strings.Contains(lines[0], "kid=") {
				t.Errorf("%q: want one warning, got %q", h, lines)
				continue
			}
			for _, secret := range []string{tok, vecKey, keyB, strings.Split(wrong, ".")[2], strings.Split(unknown, ".")[2]} {
				if strings.Contains(lines[0], secret) {
					t.Errorf("log leaks a secret: %s", lines[0])
				}
			}
		}
		lines = nil
		_ = got(rv, req("Bearer "+tok, "", unknown))
		if len(lines) != 1 || !strings.Contains(lines[0], "code=bad_mac kid=other") {
			t.Errorf("got %q", lines)
		}
		lines = nil
		if g := got(rv, req("Bearer "+tok, "", mac)); g != "ok" || len(lines) != 0 {
			t.Errorf("valid MAC: %s %q", g, lines)
		}
	})

	t.Run("no option is v1.0.1 behavior", func(t *testing.T) {
		if g := got(plain, req("Bearer "+tok, "", "garbage")); g != "ok" {
			t.Errorf("header must be ignored: %s", g)
		}
	})
}

func TestIdentityMACConfigErrors(t *testing.T) {
	short := b64(make([]byte, 31))
	for name, o := range map[string]*IdentityMACOptions{
		"short key":    {Keys: map[string]string{"k": short}},
		"not base64":   {Keys: map[string]string{"k": "***"}},
		"bad kid":      {Keys: map[string]string{"a.b": vecKey}},
		"no keys":      {Keys: map[string]string{}},
		"bad mode":     {Keys: map[string]string{"k": vecKey}, Mode: "bogus"},
		"too much pad": {Keys: map[string]string{"k": vecKey + "==="}},
	} {
		if _, err := New(context.Background(), Options{JWKSURL: "http://127.0.0.1:1", ExpectedIssuer: "x", ExpectedAudience: "y", IdentityMAC: o}); err == nil {
			t.Errorf("%s: want a config error from New", name)
		}
	}
	if _, err := ComputeIdentityMAC(vecJWT, "k", short); err == nil {
		t.Error("ComputeIdentityMAC: want error for a short key")
	}
}
