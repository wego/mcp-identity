package mcpidentity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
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
