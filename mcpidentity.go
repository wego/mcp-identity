// Package mcpidentity verifies identity tokens issued by wego-mcp-gateway.
//
//	go get github.com/wego/mcp-identity@v1.1.0   // GOPRIVATE=github.com/wego/*
//
//	v, err := mcpidentity.New(mcpidentity.Options{
//	    JWKSURL:          "https://internal-mcp.wego.com/.well-known/jwks.json",
//	    ExpectedIssuer:   "https://internal-mcp.wego.com",
//	    ExpectedAudience: "mcp:my-service",
//	    // AllowedAlgs: []string{"ES256"}, // default; add an alg when the gateway announces one
//	})
//	id, err := v.VerifyRequest(r) // or v.Verify("Bearer <jwt>")
//	// id.Email, id.Groups, id.MCP, id.AuthMethod: trust these.
//
// Optional identity MAC (PET-710): set Options.IdentityMAC to also check the
// gateway's x-wego-identity-mac header (see IdentityMACOptions). Off by default.
//
// A Verifier is safe for concurrent use.
package mcpidentity

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/time/rate"
)

// Version of this package.
const Version = "1.1.0"

// supportedAlgs are the JWS algs this package can verify; AllowedAlgs narrows them.
var supportedAlgs = map[string]bool{"ES256": true, "ES384": true}

// Identity is the verified set of claims from a gateway identity token.
type Identity struct {
	Iss        string   `json:"iss"`
	Sub        string   `json:"sub"`
	Aud        string   `json:"aud"`
	Iat        int64    `json:"iat"`
	Exp        int64    `json:"exp"`
	JTI        string   `json:"jti"`
	Email      string   `json:"email"`
	Groups     []string `json:"groups"`
	MCP        string   `json:"mcp"`
	AuthMethod string   `json:"auth_method"`           // "session" | "bearer" | "oauth"
	ClientID   string   `json:"client_id,omitempty"`   // agent client acting for the user
	ClientName string   `json:"client_name,omitempty"` // display only, self-asserted
}

// Options configures a Verifier.
type Options struct {
	JWKSURL          string
	ExpectedIssuer   string
	ExpectedAudience string
	// ClockSkew defaults to 30s when zero.
	ClockSkew time.Duration
	// RefreshInterval is how often the JWKS is refetched in the background.
	// Defaults to 5 minutes. An unknown kid also triggers a refetch, at most
	// once every 30 seconds, so a gateway key rotation is picked up at once.
	RefreshInterval time.Duration
	// AllowedAlgs lists the JWS algs this backend accepts. Defaults to
	// []string{"ES256"}. A new gateway key with an alg already listed needs no
	// change; a new alg is a config change here.
	AllowedAlgs []string
	// HTTPClient fetches the JWKS. Defaults to a 10s-timeout client.
	HTTPClient *http.Client
	// IdentityMAC turns on the identity MAC check. Nil means off (v1.0.x behavior).
	IdentityMAC *IdentityMACOptions
}

// Identity MAC modes.
const (
	// MACModeEnforce rejects a missing or bad MAC with code bad_mac. The default.
	MACModeEnforce = "enforce"
	// MACModeReport logs a warning for a missing or bad MAC and accepts. For rollout.
	MACModeReport = "report"
)

// IdentityMACOptions configures the x-wego-identity-mac check (PET-710).
type IdentityMACOptions struct {
	// Keys are MAC keys by kid, base64url (padding optional), each >= 32 bytes
	// decoded. Hold two during a rotation: either is accepted.
	Keys map[string]string
	// Mode is MACModeEnforce (default when empty) or MACModeReport.
	Mode string
	// Logf receives the one-line report-mode warning. Defaults to log.Printf.
	Logf func(format string, args ...any)
}

// IdentityMACHeader is the header the gateway sets on every proxied request
// for a backend with a MAC key.
const IdentityMACHeader = "X-Wego-Identity-Mac"

const (
	macContext     = "wego-mcp-identity-mac/v1\n"
	minMACKeyBytes = 32
)

var macKIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// decodeB64URL is a strict base64url decode, padding optional.
func decodeB64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(s, "="))
}

func macKey(kid, keyB64URL string) ([]byte, error) {
	if !macKIDRe.MatchString(kid) {
		return nil, fmt.Errorf("identity MAC kid %q must match %s", kid, macKIDRe)
	}
	// Reject more than two '=' (TrimRight would swallow any number).
	if strings.HasSuffix(keyB64URL, "===") {
		return nil, fmt.Errorf("identity MAC key for kid %s is not base64url", kid)
	}
	raw, err := decodeB64URL(keyB64URL)
	if err != nil {
		return nil, fmt.Errorf("identity MAC key for kid %s is not base64url", kid)
	}
	if len(raw) < minMACKeyBytes {
		return nil, fmt.Errorf("identity MAC key for kid %s must be at least %d bytes", kid, minMACKeyBytes)
	}
	return raw, nil
}

func macSum(key []byte, jwtStr string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(macContext + jwtStr))
	return h.Sum(nil)
}

// ComputeIdentityMAC returns the x-wego-identity-mac header value for a
// compact JWT: "v1.<kid>.<base64url(HMAC-SHA256(key, "wego-mcp-identity-mac/v1\n"
// + jwt))>". The gateway signs with the same construction; backends rarely
// need this outside tests.
func ComputeIdentityMAC(jwtStr, kid, keyB64URL string) (string, error) {
	key, err := macKey(kid, keyB64URL)
	if err != nil {
		return "", err
	}
	return "v1." + kid + "." + base64.RawURLEncoding.EncodeToString(macSum(key, jwtStr)), nil
}

type macConfig struct {
	keys   map[string][]byte
	report bool
	logf   func(format string, args ...any)
}

func newMACConfig(o *IdentityMACOptions) (*macConfig, error) {
	if o == nil {
		return nil, nil
	}
	c := &macConfig{keys: map[string][]byte{}, logf: o.Logf}
	switch o.Mode {
	case "", MACModeEnforce:
	case MACModeReport:
		c.report = true
	default:
		return nil, fmt.Errorf("mcpidentity.New: IdentityMAC.Mode must be %q or %q", MACModeEnforce, MACModeReport)
	}
	if len(o.Keys) == 0 {
		return nil, errors.New("mcpidentity.New: IdentityMAC.Keys must have at least one kid")
	}
	for kid, k := range o.Keys {
		raw, err := macKey(kid, k)
		if err != nil {
			return nil, fmt.Errorf("mcpidentity.New: %w", err)
		}
		c.keys[kid] = raw
	}
	if c.logf == nil {
		c.logf = log.Printf
	}
	return c, nil
}

// check runs the MAC check over the JWT that was just verified.
func (c *macConfig) check(jwtStr, header string) *VerifyError {
	kid := ""
	verr := c.verify(jwtStr, header, &kid)
	if verr != nil && c.report {
		if kid == "" {
			kid = "-"
		}
		// One line; never the token, key or MAC value.
		c.logf("wego-mcp-identity: identity MAC check failed (report mode, accepted): code=%s kid=%s", verr.Code, kid)
		return nil
	}
	return verr
}

func (c *macConfig) verify(jwtStr, header string, kidOut *string) *VerifyError {
	if header == "" {
		return &VerifyError{Code: "bad_mac", Message: "missing identity MAC header"}
	}
	parts := strings.Split(header, ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return &VerifyError{Code: "malformed", Message: "malformed identity MAC header"}
	}
	if !macKIDRe.MatchString(parts[1]) {
		return &VerifyError{Code: "malformed", Message: "malformed identity MAC kid"}
	}
	*kidOut = parts[1]
	// 32 bytes, canonical encoding (no padding, no stray trailing bits).
	got, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(got) != sha256.Size {
		return &VerifyError{Code: "malformed", Message: "malformed identity MAC value"}
	}
	key, ok := c.keys[parts[1]]
	if !ok {
		return &VerifyError{Code: "bad_mac", Message: "unknown identity MAC kid"}
	}
	if !hmac.Equal(macSum(key, jwtStr), got) {
		return &VerifyError{Code: "bad_mac", Message: "identity MAC mismatch"}
	}
	return nil
}

// Verifier holds a refreshing JWKS and the issuer/audience to enforce.
type Verifier struct {
	kf               keyfunc.Keyfunc
	expectedIssuer   string
	expectedAudience string
	skew             time.Duration
	algs             []string
	mac              *macConfig
}

// VerifyError is returned when a token fails verification. Code is a short
// stable string for logs and metrics: missing_bearer, malformed, bad_alg,
// unknown_kid, bad_signature, expired, not_yet_valid, bad_issuer,
// bad_audience, bad_mac, invalid.
type VerifyError struct {
	Code    string
	Message string
}

func (e *VerifyError) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// userAgent sets a User-Agent on JWKS fetches: Cloudflare's WAF blocks Go's default.
type userAgent struct{ base http.RoundTripper }

func (u userAgent) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", "wego-mcp-identity/"+Version)
	return u.base.RoundTrip(r)
}

// New builds a Verifier and starts its background JWKS refresh. Cancel ctx to
// stop the refresh.
func New(ctx context.Context, opts Options) (*Verifier, error) {
	if opts.JWKSURL == "" || opts.ExpectedIssuer == "" || opts.ExpectedAudience == "" {
		return nil, errors.New("mcpidentity.New: JWKSURL, ExpectedIssuer, ExpectedAudience are required")
	}
	algs := []string{"ES256"}
	if len(opts.AllowedAlgs) > 0 {
		algs = nil
		for _, a := range opts.AllowedAlgs {
			if supportedAlgs[a] {
				algs = append(algs, a)
			}
		}
		if len(algs) == 0 {
			return nil, errors.New("mcpidentity.New: AllowedAlgs has no supported alg (ES256, ES384)")
		}
	}
	mac, err := newMACConfig(opts.IdentityMAC)
	if err != nil {
		return nil, err
	}
	skew := opts.ClockSkew
	if skew == 0 {
		skew = 30 * time.Second
	}
	refresh := opts.RefreshInterval
	if refresh == 0 {
		refresh = 5 * time.Minute
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	withUA := *client
	withUA.Transport = userAgent{base: base}
	kf, err := keyfunc.NewDefaultOverrideCtx(ctx, []string{opts.JWKSURL}, keyfunc.Override{
		Client:            &withUA,
		RefreshInterval:   refresh,
		RefreshUnknownKID: rate.NewLimiter(rate.Every(30*time.Second), 1),
		RateLimitWaitMax:  time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("mcpidentity.New: jwks setup: %w", err)
	}
	return &Verifier{kf: kf, expectedIssuer: opts.ExpectedIssuer, expectedAudience: opts.ExpectedAudience, skew: skew, algs: algs, mac: mac}, nil
}

// VerifyRequest reads the token from X-Wego-Identity when the upstream owns
// Authorization (SigV4, static bearer), else from Authorization: Bearer.
// With IdentityMAC set it also reads X-Wego-Identity-Mac.
func (v *Verifier) VerifyRequest(r *http.Request) (*Identity, error) {
	mac := r.Header.Get(IdentityMACHeader)
	if t := r.Header.Get("X-Wego-Identity"); t != "" {
		return v.VerifyTokenWithMAC(t, mac)
	}
	return v.VerifyWithMAC(r.Header.Get("Authorization"), mac)
}

// Verify checks an Authorization header of the form "Bearer <token>". It has
// no MAC header to read: with IdentityMAC set, use VerifyRequest or
// VerifyWithMAC (this one then fails closed with bad_mac).
func (v *Verifier) Verify(authorizationHeader string) (*Identity, error) {
	return v.VerifyWithMAC(authorizationHeader, "")
}

// VerifyWithMAC is Verify plus the X-Wego-Identity-Mac header value.
func (v *Verifier) VerifyWithMAC(authorizationHeader, macHeader string) (*Identity, error) {
	if !strings.HasPrefix(authorizationHeader, "Bearer ") {
		return nil, &VerifyError{Code: "missing_bearer", Message: "missing gateway identity bearer token"}
	}
	return v.VerifyTokenWithMAC(strings.TrimPrefix(authorizationHeader, "Bearer "), macHeader)
}

// VerifyToken checks a bare JWT. With IdentityMAC set, use VerifyTokenWithMAC
// (this one then fails closed with bad_mac).
func (v *Verifier) VerifyToken(tokenStr string) (*Identity, error) {
	return v.VerifyTokenWithMAC(tokenStr, "")
}

// VerifyTokenWithMAC checks a bare JWT, then (when IdentityMAC is set) the
// X-Wego-Identity-Mac header value over that same JWT.
func (v *Verifier) VerifyTokenWithMAC(tokenStr, macHeader string) (*Identity, error) {
	// Check the header alg first so a disallowed alg reports bad_alg
	// (golang-jwt reports it as a signature error).
	unverified, _, err := jwt.NewParser().ParseUnverified(tokenStr, jwt.MapClaims{})
	if err != nil {
		return nil, &VerifyError{Code: "malformed", Message: err.Error()}
	}
	if alg, _ := unverified.Header["alg"].(string); !slices.Contains(v.algs, alg) {
		return nil, &VerifyError{Code: "bad_alg", Message: fmt.Sprintf("unsupported alg %q", alg)}
	}
	if kid, _ := unverified.Header["kid"].(string); kid == "" {
		return nil, &VerifyError{Code: "missing_kid", Message: "missing kid"}
	}

	token, err := jwt.Parse(tokenStr, v.kf.Keyfunc,
		// keyfunc also rejects a token whose alg differs from its JWK's "alg".
		jwt.WithValidMethods(v.algs),
		jwt.WithIssuer(v.expectedIssuer),
		jwt.WithAudience(v.expectedAudience),
		jwt.WithLeeway(v.skew),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)
	if err != nil {
		return nil, mapJwtError(err)
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || !token.Valid {
		return nil, &VerifyError{Code: "invalid", Message: "token not valid"}
	}
	id, err := identityFromClaims(claims)
	if err != nil {
		return nil, &VerifyError{Code: "malformed", Message: err.Error()}
	}
	if v.mac != nil {
		if verr := v.mac.check(tokenStr, macHeader); verr != nil {
			return nil, verr
		}
	}
	return id, nil
}

func mapJwtError(err error) *VerifyError {
	switch {
	case errors.Is(err, keyfunc.ErrKeyfunc) && strings.Contains(err.Error(), `"alg"`):
		return &VerifyError{Code: "bad_alg", Message: err.Error()}
	case errors.Is(err, keyfunc.ErrKeyfunc):
		return &VerifyError{Code: "unknown_kid", Message: err.Error()}
	case errors.Is(err, jwt.ErrTokenExpired):
		return &VerifyError{Code: "expired", Message: err.Error()}
	case errors.Is(err, jwt.ErrTokenNotValidYet), errors.Is(err, jwt.ErrTokenUsedBeforeIssued):
		return &VerifyError{Code: "not_yet_valid", Message: err.Error()}
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return &VerifyError{Code: "bad_issuer", Message: err.Error()}
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return &VerifyError{Code: "bad_audience", Message: err.Error()}
	case errors.Is(err, jwt.ErrTokenSignatureInvalid), errors.Is(err, jwt.ErrTokenUnverifiable):
		return &VerifyError{Code: "bad_signature", Message: err.Error()}
	case errors.Is(err, jwt.ErrTokenMalformed):
		return &VerifyError{Code: "malformed", Message: err.Error()}
	default:
		return &VerifyError{Code: "invalid", Message: err.Error()}
	}
}

func identityFromClaims(c jwt.MapClaims) (*Identity, error) {
	groups := []string{}
	if g, ok := c["groups"].([]any); ok {
		for _, x := range g {
			if s, ok := x.(string); ok {
				groups = append(groups, s)
			}
		}
	}
	id := &Identity{
		Iss: getStr(c, "iss"), Sub: getStr(c, "sub"), Aud: getStr(c, "aud"),
		Iat: getInt(c, "iat"), Exp: getInt(c, "exp"), JTI: getStr(c, "jti"),
		Email: getStr(c, "email"), Groups: groups, MCP: getStr(c, "mcp"),
		AuthMethod: getStr(c, "auth_method"), ClientID: getStr(c, "client_id"), ClientName: getStr(c, "client_name"),
	}
	if id.Email == "" || id.MCP == "" || id.AuthMethod == "" {
		return nil, errors.New("missing required claim(s) email/mcp/auth_method")
	}
	return id, nil
}

func getStr(c jwt.MapClaims, k string) string {
	if v, ok := c[k].(string); ok {
		return v
	}
	return ""
}

func getInt(c jwt.MapClaims, k string) int64 {
	if v, ok := c[k].(float64); ok {
		return int64(v)
	}
	return 0
}
