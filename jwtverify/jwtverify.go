// Package jwtverify provides a JWKS-backed OAuth 2.1 bearer-token verifier
// for MCP servers.
//
// It implements the [auth.TokenVerifier] signature from the MCP Go SDK, so it
// plugs directly into auth.RequireBearerToken. Verification covers what the MCP
// authorization spec requires of a resource server: signature validation
// against a cached JWKS, an algorithm allowlist (RS256/ES256 by default, never
// "none" or HMAC), exact issuer matching, RFC 8707 audience checking (the token
// audience must contain the resource's canonical URI), and expiry/not-before
// validation with configurable leeway. Scopes are extracted from the "scope"
// and "scp" claims.
//
// The verifier is safe for concurrent use. An unknown key id triggers at most
// one rate-limited JWKS refresh before the token is rejected.
package jwtverify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

// Default configuration values.
const (
	defaultLeeway             = 30 * time.Second
	defaultRefreshMinInterval = time.Minute
	defaultFetchTimeout       = 30 * time.Second
	maxJWKSBytes              = 1 << 20 // 1 MiB
)

// defaultAlgorithms is the algorithm allowlist used when none is configured.
var defaultAlgorithms = []string{"RS256", "ES256"}

// Options configures a [Verifier].
type Options struct {
	// Issuer is the expected token issuer. The "iss" claim must match exactly.
	// Required.
	Issuer string
	// Audience is the resource server's canonical resource URI (RFC 8707). The
	// token "aud" claim must contain this value. Required.
	Audience string
	// JWKSURL is the URL of the issuer's JSON Web Key Set. Required.
	JWKSURL string
	// Algorithms is the allowlist of acceptable "alg" header values. Defaults
	// to RS256 and ES256. "none" and HMAC ("HS*") algorithms are always
	// rejected.
	Algorithms []string
	// Leeway tolerates small clock skew when checking exp and nbf. Defaults to
	// 30s.
	Leeway time.Duration
	// HTTPClient fetches the JWKS. Defaults to a client with a 30s timeout.
	HTTPClient *http.Client
	// RefreshMinInterval bounds how often an unknown key id may trigger a JWKS
	// refresh. Defaults to one minute.
	RefreshMinInterval time.Duration
}

// Verifier verifies JWT bearer tokens against a cached JWKS.
type Verifier struct {
	issuer     string
	audience   string
	jwksURL    string
	algorithms []string
	leeway     time.Duration
	client     *http.Client
	refreshMin time.Duration
	now        func() time.Time

	// refreshMu serializes JWKS refreshes so that a burst of unknown key ids
	// results in a single fetch.
	refreshMu sync.Mutex

	// mu guards the mutable cache below.
	mu          sync.RWMutex
	keys        keyStore
	lastRefresh time.Time
}

// New creates a Verifier and fetches the JWKS once, failing fast if the key set
// cannot be retrieved or parsed. The context bounds the initial fetch.
func New(ctx context.Context, opts Options) (*Verifier, error) {
	if opts.Issuer == "" {
		return nil, fmt.Errorf("jwtverify: Issuer is required")
	}
	if opts.Audience == "" {
		return nil, fmt.Errorf("jwtverify: Audience is required")
	}
	if opts.JWKSURL == "" {
		return nil, fmt.Errorf("jwtverify: JWKSURL is required")
	}

	algs := opts.Algorithms
	if len(algs) == 0 {
		algs = append(algs, defaultAlgorithms...)
	}
	for _, a := range algs {
		if u := strings.ToUpper(a); u == "NONE" || strings.HasPrefix(u, "HS") {
			return nil, fmt.Errorf("jwtverify: algorithm %q is not allowed", a)
		}
	}

	v := &Verifier{
		issuer:     opts.Issuer,
		audience:   opts.Audience,
		jwksURL:    opts.JWKSURL,
		algorithms: algs,
		leeway:     orDurationDefault(opts.Leeway, defaultLeeway),
		client:     opts.HTTPClient,
		refreshMin: orDurationDefault(opts.RefreshMinInterval, defaultRefreshMinInterval),
		now:        time.Now,
	}
	if v.client == nil {
		v.client = &http.Client{Timeout: defaultFetchTimeout}
	}
	if err := v.refresh(ctx); err != nil {
		return nil, fmt.Errorf("jwtverify: initial JWKS fetch: %w", err)
	}
	return v, nil
}

// Verify implements [auth.TokenVerifier]. It returns a TokenInfo on success, or
// an error that unwraps to [auth.ErrInvalidToken] when the token itself is
// rejected, so that auth.RequireBearerToken maps it to HTTP 401.
//
// A failure of the verifier's own infrastructure — the JWKS could not be
// refreshed to resolve the token's key — is deliberately NOT marked
// ErrInvalidToken: the token may be perfectly valid, and telling the client
// "invalid token" would send it off to re-authenticate for nothing. Such
// errors surface as HTTP 500 from RequireBearerToken instead, which a client
// treats as retryable.
func (v *Verifier) Verify(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	parser := jwt.NewParser(
		jwt.WithValidMethods(v.algorithms),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(v.leeway),
		jwt.WithTimeFunc(v.now),
	)

	claims := jwt.MapClaims{}
	if _, err := parser.ParseWithClaims(token, claims, v.keyFunc(ctx)); err != nil {
		var te *transientError
		if errors.As(err, &te) {
			return nil, fmt.Errorf("jwtverify: cannot verify token right now: %w", te.err)
		}
		return nil, fmt.Errorf("%w: %w", auth.ErrInvalidToken, err)
	}

	info := &auth.TokenInfo{
		Scopes: extractScopes(claims),
		Extra:  map[string]any(claims),
	}
	if sub, ok := claims["sub"].(string); ok {
		info.UserID = sub
	}
	if exp, err := claims.GetExpirationTime(); err == nil && exp != nil {
		info.Expiration = exp.Time
	}
	return info, nil
}

// transientError marks a verification failure caused by the verifier's own
// infrastructure rather than by the token. Verify keeps such errors out of the
// ErrInvalidToken chain so they do not surface to the client as a 401.
type transientError struct{ err error }

func (e *transientError) Error() string { return e.err.Error() }
func (e *transientError) Unwrap() error { return e.err }

// keyFunc resolves the verification key for a parsed token, refreshing the JWKS
// at most once (subject to the rate limit) when the key id is unknown.
func (v *Verifier) keyFunc(ctx context.Context) jwt.Keyfunc {
	return func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)

		if key, ok := v.currentKeys().lookup(kid); ok {
			return key, nil
		}

		refreshErr := v.maybeRefresh(ctx)
		if key, ok := v.currentKeys().lookup(kid); ok {
			return key, nil
		}
		if refreshErr != nil {
			// The key might exist upstream; we just could not fetch it. This is
			// the server's problem, not the token's.
			return nil, &transientError{fmt.Errorf("JWKS refresh failed: %w", refreshErr)}
		}
		if kid == "" {
			return nil, fmt.Errorf("token has no key id and the signing key is ambiguous")
		}
		return nil, fmt.Errorf("unknown key id %q", kid)
	}
}

func (v *Verifier) currentKeys() keyStore {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.keys
}

// maybeRefresh refreshes the JWKS unless a refresh happened within the last
// RefreshMinInterval. Refreshes are serialized so a burst causes a single
// fetch. A rate-limited skip is not an error.
func (v *Verifier) maybeRefresh(ctx context.Context) error {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	v.mu.RLock()
	since := v.now().Sub(v.lastRefresh)
	v.mu.RUnlock()
	if since < v.refreshMin {
		return nil
	}
	return v.refresh(ctx)
}

// refresh fetches and parses the JWKS, then swaps in the new key set. The
// network call is made without holding the cache lock.
func (v *Verifier) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return err
	}
	store, err := parseJWKS(body)
	if err != nil {
		return err
	}

	v.mu.Lock()
	v.keys = store
	v.lastRefresh = v.now()
	v.mu.Unlock()
	return nil
}

// extractScopes unions the space-delimited "scope" claim and the "scp" claim
// (array or space-delimited string), de-duplicating while preserving order.
func extractScopes(claims jwt.MapClaims) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}

	if s, ok := claims["scope"].(string); ok {
		for _, f := range strings.Fields(s) {
			add(f)
		}
	}
	switch scp := claims["scp"].(type) {
	case string:
		for _, f := range strings.Fields(scp) {
			add(f)
		}
	case []any:
		for _, e := range scp {
			if s, ok := e.(string); ok {
				add(s)
			}
		}
	}
	return out
}

func orDurationDefault(v, d time.Duration) time.Duration {
	if v <= 0 {
		return d
	}
	return v
}
