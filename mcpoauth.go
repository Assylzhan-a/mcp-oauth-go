package mcpoauth

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Assylzhan-a/mcp-oauth-go/jwtverify"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// ProtectedResourceMetadataPath is the well-known path (RFC 9728) at which the
// resource server publishes its metadata.
const ProtectedResourceMetadataPath = "/.well-known/oauth-protected-resource"

// authServerMetadataPath is the well-known path (RFC 8414) used to discover an
// authorization server's JWKS URL when one is not configured explicitly.
const authServerMetadataPath = "/.well-known/oauth-authorization-server"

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

	mux := http.NewServeMux()
	mux.Handle(ProtectedResourceMetadataPath, auth.ProtectedResourceMetadataHandler(metadata))
	mux.Handle("/", require(mcpHandler))
	return mux, nil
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
