package mcpoauth

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Assylzhan-a/mcp-oauth-go/jwtverify"
	"github.com/Assylzhan-a/mcp-oauth-go/ratelimit"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// ProtectedResourceMetadataPath is the well-known path (RFC 9728) at which the
// resource server publishes its metadata.
const ProtectedResourceMetadataPath = "/.well-known/oauth-protected-resource"

// authServerMetadataPath is the well-known path (RFC 8414) used to discover an
// authorization server's JWKS URL when one is not configured explicitly.
const authServerMetadataPath = "/.well-known/oauth-authorization-server"

// DefaultMaxBodyBytes caps request bodies when Config.MaxBodyBytes is zero.
// Rate limiting bounds request count, not size; without a body cap one
// authenticated caller could drive memory pressure with a single huge JSON-RPC
// body. 1 MiB is ample for MCP tool calls.
const DefaultMaxBodyBytes int64 = 1 << 20

// Config describes the OAuth resource server built by [Handler].
type Config struct {
	// Issuer is the authorization server that issues tokens for this resource.
	// It is advertised in the protected-resource metadata and is the expected
	// "iss" claim. Required.
	Issuer string
	// ResourceURL is this resource server's canonical resource URI (RFC 8707).
	// It is the value clients request in the "resource" parameter and the value
	// the token "aud" claim must contain. Required.
	ResourceURL string
	// JWKSURL is the issuer's JSON Web Key Set URL. If empty, it is discovered
	// from the issuer's RFC 8414 metadata.
	JWKSURL string
	// ScopesSupported is advertised in the protected-resource metadata so
	// clients know which scopes this resource understands. Optional.
	ScopesSupported []string
	// Algorithms overrides the JWT signature algorithm allowlist. Optional; see
	// jwtverify.Options.Algorithms for the default.
	Algorithms []string
	// Leeway tolerates clock skew when checking token expiry. Optional.
	Leeway time.Duration
	// HTTPClient is used for JWKS and metadata discovery. Optional.
	HTTPClient *http.Client
	// Verifier overrides token verification entirely. When set, the JWT
	// verifier is not built and JWKSURL/Algorithms/Leeway are ignored. Use it
	// for token introspection or tests.
	Verifier auth.TokenVerifier
	// RateLimit, when non-nil, throttles authenticated requests per token
	// subject. It runs inside the bearer gate, so the bucket key is the
	// verified "sub" claim, not anything the client can spoof. Throttled
	// requests get 429 with a Retry-After header. Optional.
	RateLimit *ratelimit.Limiter
	// MaxBodyBytes caps the request body. Zero applies DefaultMaxBodyBytes;
	// a negative value disables the cap. Bodies with a larger declared
	// Content-Length are rejected with 413 before token verification, and the
	// actual read is capped for chunked bodies that understate their size.
	MaxBodyBytes int64
}

// Handler wraps an MCP HTTP handler as an OAuth 2.1 resource server.
//
// The returned handler serves the RFC 9728 protected-resource metadata document
// at ProtectedResourceMetadataPath and requires a valid bearer token for every
// other path, delegating verified requests to mcpHandler. A 401 response
// carries a WWW-Authenticate header pointing at the metadata document.
//
// The context bounds startup work (JWKS fetch and, if needed, metadata
// discovery), which fails fast so a misconfigured server does not start.
func Handler(ctx context.Context, mcpHandler http.Handler, cfg Config) (http.Handler, error) {
	if cfg.Issuer == "" {
		return nil, fmt.Errorf("mcpoauth: Issuer is required")
	}
	if cfg.ResourceURL == "" {
		return nil, fmt.Errorf("mcpoauth: ResourceURL is required")
	}
	if mcpHandler == nil {
		return nil, fmt.Errorf("mcpoauth: mcpHandler is required")
	}

	verifier := cfg.Verifier
	if verifier == nil {
		jwksURL := cfg.JWKSURL
		if jwksURL == "" {
			discovered, err := discoverJWKSURL(ctx, cfg.Issuer, cfg.HTTPClient)
			if err != nil {
				return nil, fmt.Errorf("mcpoauth: discover JWKS URL: %w", err)
			}
			jwksURL = discovered
		}
		v, err := jwtverify.New(ctx, jwtverify.Options{
			Issuer:     cfg.Issuer,
			Audience:   cfg.ResourceURL,
			JWKSURL:    jwksURL,
			Algorithms: cfg.Algorithms,
			Leeway:     cfg.Leeway,
			HTTPClient: cfg.HTTPClient,
		})
		if err != nil {
			return nil, fmt.Errorf("mcpoauth: build verifier: %w", err)
		}
		verifier = v.Verify
	}

	metadata := &oauthex.ProtectedResourceMetadata{
		Resource:               cfg.ResourceURL,
		AuthorizationServers:   []string{cfg.Issuer},
		ScopesSupported:        cfg.ScopesSupported,
		BearerMethodsSupported: []string{"header"},
	}

	require := auth.RequireBearerToken(verifier, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: strings.TrimRight(cfg.ResourceURL, "/") + ProtectedResourceMetadataPath,
	})

	// Chain, outermost first: body cap (cheap reject before any JWT work),
	// bearer verification, then the per-subject rate limit, which needs the
	// verified TokenInfo the bearer gate put on the context.
	protected := mcpHandler
	if cfg.RateLimit != nil {
		protected = cfg.RateLimit.Middleware()(protected)
	}
	protected = require(protected)
	if maxBody := effectiveMaxBody(cfg.MaxBodyBytes); maxBody > 0 {
		protected = limitBody(maxBody, protected)
	}

	mux := http.NewServeMux()
	mux.Handle(ProtectedResourceMetadataPath, auth.ProtectedResourceMetadataHandler(metadata))
	mux.Handle("/", protected)
	return mux, nil
}

// effectiveMaxBody resolves the MaxBodyBytes convention: zero means the
// default, negative disables.
func effectiveMaxBody(configured int64) int64 {
	if configured == 0 {
		return DefaultMaxBodyBytes
	}
	if configured < 0 {
		return 0
	}
	return configured
}

// limitBody rejects requests whose declared Content-Length exceeds the cap and
// bounds the actual read for bodies that understate or omit their length, so
// the MCP handler can never buffer more than the cap.
func limitBody(maxBytes int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		next.ServeHTTP(w, r)
	})
}

// discoverJWKSURL fetches the issuer's RFC 8414 authorization server metadata
// and returns its jwks_uri.
func discoverJWKSURL(ctx context.Context, issuer string, client *http.Client) (string, error) {
	metadataURL := strings.TrimRight(issuer, "/") + authServerMetadataPath
	meta, err := oauthex.GetAuthServerMeta(ctx, metadataURL, issuer, client)
	if err != nil {
		return "", err
	}
	if meta == nil {
		return "", fmt.Errorf("issuer %q returned no authorization server metadata", issuer)
	}
	if meta.JWKSURI == "" {
		return "", fmt.Errorf("issuer %q metadata has no jwks_uri", issuer)
	}
	return meta.JWKSURI, nil
}
