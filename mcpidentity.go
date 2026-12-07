// Package mcpidentity verifies identity tokens issued by wego-mcp-gateway.
//
//	go get github.com/wego/mcp-identity@v1.0.0   // GOPRIVATE=github.com/wego/*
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
// A Verifier is safe for concurrent use.
package mcpidentity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/time/rate"
)

// Version of this package.
const Version = "1.0.0"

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
}

// Verifier holds a refreshing JWKS and the issuer/audience to enforce.
type Verifier struct {
	kf               keyfunc.Keyfunc
	expectedIssuer   string
	expectedAudience string
	skew             time.Duration
	algs             []string
}

// VerifyError is returned when a token fails verification. Code is a short
// stable string for logs and metrics: missing_bearer, malformed, bad_alg,
// unknown_kid, bad_signature, expired, not_yet_valid, bad_issuer,
// bad_audience, invalid.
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
	return &Verifier{kf: kf, expectedIssuer: opts.ExpectedIssuer, expectedAudience: opts.ExpectedAudience, skew: skew, algs: algs}, nil
}

// VerifyRequest reads the token from X-Wego-Identity when the upstream owns
// Authorization (SigV4, static bearer), else from Authorization: Bearer.
func (v *Verifier) VerifyRequest(r *http.Request) (*Identity, error) {
	if t := r.Header.Get("X-Wego-Identity"); t != "" {
		return v.VerifyToken(t)
	}
	return v.Verify(r.Header.Get("Authorization"))
}

// Verify checks an Authorization header of the form "Bearer <token>".
func (v *Verifier) Verify(authorizationHeader string) (*Identity, error) {
	if !strings.HasPrefix(authorizationHeader, "Bearer ") {
		return nil, &VerifyError{Code: "missing_bearer", Message: "missing gateway identity bearer token"}
	}
	return v.VerifyToken(strings.TrimPrefix(authorizationHeader, "Bearer "))
}

// VerifyToken checks a bare JWT.
func (v *Verifier) VerifyToken(tokenStr string) (*Identity, error) {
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
