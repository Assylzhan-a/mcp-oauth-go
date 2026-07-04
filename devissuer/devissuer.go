// Package devissuer is a minimal OAuth authorization server for local
// development, so examples and tests can run without a real identity provider.
//
// It issues RS256 JWTs via the client-credentials grant, honoring the RFC 8707
// "resource" parameter by placing it in the token audience, and publishes the
// RFC 8414 authorization server metadata and a JWKS endpoint so a resource
// server can discover and verify its tokens.
//
// It performs no client authentication: any client_id is accepted. That is
// acceptable for local development and nothing else. Do not deploy it, and do
// not point production traffic at it.
package devissuer

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

const (
	defaultTTL  = time.Hour
	rsaKeyBits  = 2048
	tokenPath   = "/token"
	jwksPath    = "/jwks.json"
	metaPath    = "/.well-known/oauth-authorization-server"
	authzPath   = "/authorize"
	signingKind = "RS256"
)

// b64 is base64url without padding, as used by JWK.
var b64 = base64.RawURLEncoding

// Options configures an [Issuer].
type Options struct {
	// Key is the RSA signing key. If nil, a fresh 2048-bit key is generated.
	Key *rsa.PrivateKey
	// TTL is the lifetime of issued tokens. Defaults to one hour.
	TTL time.Duration
	// ScopesSupported is advertised in the authorization server metadata.
	// Optional.
	ScopesSupported []string
	// Issuer, if non-empty, is used as the issuer identifier and base for all
	// advertised URLs. If empty, the base URL is derived from each request's
	// Host header, which is what lets the issuer run under an httptest server
	// whose address is not known in advance.
	Issuer string
	// Now overrides the clock. Defaults to time.Now.
	Now func() time.Time
}

// Issuer is a development OAuth authorization server.
type Issuer struct {
	key    *rsa.PrivateKey
	kid    string
	ttl    time.Duration
	scopes []string
	issuer string
	now    func() time.Time
}

// New creates an Issuer, generating a signing key if one is not supplied.
func New(opts Options) (*Issuer, error) {
	key := opts.Key
	if key == nil {
		var err error
		key, err = rsa.GenerateKey(rand.Reader, rsaKeyBits)
		if err != nil {
			return nil, fmt.Errorf("devissuer: generate key: %w", err)
		}
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Issuer{
		key:    key,
		kid:    keyID(&key.PublicKey),
		ttl:    ttl,
		scopes: opts.ScopesSupported,
		issuer: opts.Issuer,
		now:    now,
	}, nil
}

// Handler returns the HTTP handler serving the token, JWKS, and metadata
// endpoints.
func (i *Issuer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(tokenPath, i.handleToken)
	mux.HandleFunc(jwksPath, i.handleJWKS)
	mux.HandleFunc(metaPath, i.handleMetadata)
	return mux
}

// baseURL is the issuer identifier and URL prefix for a request.
func (i *Issuer) baseURL(r *http.Request) string {
	if i.issuer != "" {
		return i.issuer
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (i *Issuer) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	if gt := r.PostForm.Get("grant_type"); gt != "client_credentials" {
		writeError(w, http.StatusBadRequest, "unsupported_grant_type",
			fmt.Sprintf("only client_credentials is supported, got %q", gt))
		return
	}

	clientID := r.PostForm.Get("client_id")
	if clientID == "" {
		clientID = "dev-client"
	}
	scope := r.PostForm.Get("scope")
	resource := r.PostForm.Get("resource")
	base := i.baseURL(r)
	now := i.now()

	claims := jwt.MapClaims{
		"iss": base,
		"sub": clientID,
		"iat": now.Unix(),
		"exp": now.Add(i.ttl).Unix(),
	}
	if scope != "" {
		claims["scope"] = scope
	}
	// RFC 8707: bind the token to the requested resource via the audience.
	if resource != "" {
		claims["aud"] = resource
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = i.kid
	signed, err := token.SignedString(i.key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to sign token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": signed,
		"token_type":   "Bearer",
		"expires_in":   int(i.ttl.Seconds()),
		"scope":        scope,
	})
}

func (i *Issuer) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "GET required")
		return
	}
	pub := &i.key.PublicKey
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": []any{
			map[string]any{
				"kty": "RSA",
				"use": "sig",
				"alg": signingKind,
				"kid": i.kid,
				"n":   b64.EncodeToString(pub.N.Bytes()),
				"e":   b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			},
		},
	})
}

func (i *Issuer) handleMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "GET required")
		return
	}
	base := i.baseURL(r)
	meta := oauthex.AuthServerMeta{
		Issuer:                            base,
		AuthorizationEndpoint:             base + authzPath,
		TokenEndpoint:                     base + tokenPath,
		JWKSURI:                           base + jwksPath,
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"client_credentials"},
		TokenEndpointAuthMethodsSupported: []string{"none"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		ScopesSupported:                   i.scopes,
	}
	writeJSON(w, http.StatusOK, meta)
}

// keyID derives a stable key id from an RSA public key, so restarts that reuse
// the same key advertise the same "kid".
func keyID(pub *rsa.PublicKey) string {
	sum := sha256.Sum256(pub.N.Bytes())
	return hex.EncodeToString(sum[:8])
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
