package jwtverify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

const (
	testIssuer   = "https://issuer.example"
	testAudience = "https://rs.example"
)

// jwksHandler serves a mutable JWKS document and counts requests.
type jwksHandler struct {
	mu   sync.Mutex
	body []byte
	hits int
}

func (h *jwksHandler) set(body []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.body = body
}

func (h *jwksHandler) requests() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hits
}

func (h *jwksHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h.mu.Lock()
	body, hits := h.body, h.hits
	h.hits = hits + 1
	h.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func rsaJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   b64.EncodeToString(pub.N.Bytes()),
		"e":   b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func ecJWK(kid string, pub *ecdsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "EC",
		"use": "sig",
		"alg": "ES256",
		"kid": kid,
		"crv": "P-256",
		"x":   b64.EncodeToString(pub.X.Bytes()),
		"y":   b64.EncodeToString(pub.Y.Bytes()),
	}
}

func jwksJSON(t *testing.T, keys ...map[string]any) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	return body
}

func signRS256(t *testing.T, key *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}
	return s
}

func baseClaims(now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": testIssuer,
		"aud": testAudience,
		"sub": "user-1",
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	}
}

// newRSAVerifier builds a verifier backed by a single RSA key served at a
// httptest JWKS endpoint.
func newRSAVerifier(t *testing.T) (*Verifier, *rsa.PrivateKey, *jwksHandler) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	h := &jwksHandler{body: jwksJSON(t, rsaJWK("rsa-1", &key.PublicKey))}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	v, err := New(context.Background(), Options{
		Issuer:   testIssuer,
		Audience: testAudience,
		JWKSURL:  srv.URL,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return v, key, h
}

func TestVerifyValid(t *testing.T) {
	v, key, _ := newRSAVerifier(t)
	now := time.Now()
	token := signRS256(t, key, "rsa-1", baseClaims(now))

	info, err := v.Verify(context.Background(), token, nil)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if info.UserID != "user-1" {
		t.Errorf("UserID = %q, want user-1", info.UserID)
	}
	if info.Expiration.IsZero() {
		t.Errorf("Expiration is zero")
	}
}

func TestVerifyRejects(t *testing.T) {
	v, key, _ := newRSAVerifier(t)
	now := time.Now()

	// A separate HMAC-signed token for the algorithm-confusion case.
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, baseClaims(now))
	hsToken, err := hs.SignedString([]byte("shared-secret"))
	if err != nil {
		t.Fatalf("sign HS256: %v", err)
	}

	tests := []struct {
		name  string
		token string
	}{
		{
			name: "expired",
			token: signRS256(t, key, "rsa-1", func() jwt.MapClaims {
				c := baseClaims(now)
				c["exp"] = now.Add(-time.Hour).Unix()
				return c
			}()),
		},
		{
			name: "not yet valid",
			token: signRS256(t, key, "rsa-1", func() jwt.MapClaims {
				c := baseClaims(now)
				c["nbf"] = now.Add(time.Hour).Unix()
				return c
			}()),
		},
		{
			name: "missing exp",
			token: signRS256(t, key, "rsa-1", func() jwt.MapClaims {
				c := baseClaims(now)
				delete(c, "exp")
				return c
			}()),
		},
		{
			name: "wrong issuer",
			token: signRS256(t, key, "rsa-1", func() jwt.MapClaims {
				c := baseClaims(now)
				c["iss"] = "https://evil.example"
				return c
			}()),
		},
		{
			name: "wrong audience",
			token: signRS256(t, key, "rsa-1", func() jwt.MapClaims {
				c := baseClaims(now)
				c["aud"] = "https://other.example"
				return c
			}()),
		},
		{
			name: "audience array without match",
			token: signRS256(t, key, "rsa-1", func() jwt.MapClaims {
				c := baseClaims(now)
				c["aud"] = []string{"https://a.example", "https://b.example"}
				return c
			}()),
		},
		{
			name:  "algorithm confusion (HS256)",
			token: hsToken,
		},
		{
			name:  "garbage",
			token: "not-a-jwt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), tt.token, nil)
			if err == nil {
				t.Fatalf("Verify succeeded, want error")
			}
			if !isInvalidToken(err) {
				t.Errorf("error %v does not unwrap to auth.ErrInvalidToken", err)
			}
		})
	}
}

func isInvalidToken(err error) bool {
	return errors.Is(err, auth.ErrInvalidToken)
}

func TestVerifyAudienceForms(t *testing.T) {
	v, key, _ := newRSAVerifier(t)
	now := time.Now()

	tests := []struct {
		name string
		aud  any
	}{
		{"string", testAudience},
		{"array", []string{"https://other.example", testAudience}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := baseClaims(now)
			c["aud"] = tt.aud
			token := signRS256(t, key, "rsa-1", c)
			if _, err := v.Verify(context.Background(), token, nil); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

func TestVerifyScopes(t *testing.T) {
	v, key, _ := newRSAVerifier(t)
	now := time.Now()

	tests := []struct {
		name string
		muta func(jwt.MapClaims)
		want []string
	}{
		{
			name: "scope string",
			muta: func(c jwt.MapClaims) { c["scope"] = "notes:read notes:write" },
			want: []string{"notes:read", "notes:write"},
		},
		{
			name: "scp array",
			muta: func(c jwt.MapClaims) { c["scp"] = []string{"a", "b"} },
			want: []string{"a", "b"},
		},
		{
			name: "scope and scp unioned",
			muta: func(c jwt.MapClaims) {
				c["scope"] = "a b"
				c["scp"] = []string{"b", "c"}
			},
			want: []string{"a", "b", "c"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := baseClaims(now)
			tt.muta(c)
			token := signRS256(t, key, "rsa-1", c)
			info, err := v.Verify(context.Background(), token, nil)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if !equalStrings(info.Scopes, tt.want) {
				t.Errorf("scopes = %v, want %v", info.Scopes, tt.want)
			}
		})
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestVerifyEC(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	h := &jwksHandler{body: jwksJSON(t, ecJWK("ec-1", &key.PublicKey))}
	srv := httptest.NewServer(h)
	defer srv.Close()

	v, err := New(context.Background(), Options{Issuer: testIssuer, Audience: testAudience, JWKSURL: srv.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, baseClaims(now))
	tok.Header["kid"] = "ec-1"
	token, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign ES256: %v", err)
	}

	if _, err := v.Verify(context.Background(), token, nil); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyLeewayBoundary(t *testing.T) {
	v, key, _ := newRSAVerifier(t)
	fixed := time.Now()
	v.now = func() time.Time { return fixed } // default leeway is 30s

	within := baseClaims(fixed)
	within["exp"] = fixed.Add(-20 * time.Second).Unix() // expired 20s ago, inside leeway
	if _, err := v.Verify(context.Background(), signRS256(t, key, "rsa-1", within), nil); err != nil {
		t.Errorf("token within leeway rejected: %v", err)
	}

	beyond := baseClaims(fixed)
	beyond["exp"] = fixed.Add(-40 * time.Second).Unix() // expired 40s ago, outside leeway
	if _, err := v.Verify(context.Background(), signRS256(t, key, "rsa-1", beyond), nil); err == nil {
		t.Errorf("token beyond leeway accepted")
	}
}

func TestVerifyUnknownKidRefresh(t *testing.T) {
	v, key1, h := newRSAVerifier(t)
	now := time.Now()

	// A second key the verifier does not yet know about.
	key2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key2: %v", err)
	}
	token2 := signRS256(t, key2, "rsa-2", baseClaims(now))

	// The JWKS now advertises both keys, but with the default 1m refresh
	// interval the verifier must not refetch yet, so rsa-2 stays unknown.
	h.set(jwksJSON(t, rsaJWK("rsa-1", &key1.PublicKey), rsaJWK("rsa-2", &key2.PublicKey)))
	if _, err := v.Verify(context.Background(), token2, nil); err == nil {
		t.Fatalf("rate-limited verifier accepted a not-yet-refreshed key")
	}
	fetchesBefore := h.requests()

	// Allow refresh; the verifier refetches and learns rsa-2.
	v.refreshMin = 0
	if _, err := v.Verify(context.Background(), token2, nil); err != nil {
		t.Fatalf("Verify after refresh: %v", err)
	}
	if h.requests() <= fetchesBefore {
		t.Errorf("expected a JWKS refetch, hits went %d -> %d", fetchesBefore, h.requests())
	}

	// A key that never appears still fails after refresh.
	key3, _ := rsa.GenerateKey(rand.Reader, 2048)
	token3 := signRS256(t, key3, "rsa-3", baseClaims(now))
	if _, err := v.Verify(context.Background(), token3, nil); err == nil {
		t.Fatalf("unknown key accepted")
	}
}

func TestVerifyConcurrent(t *testing.T) {
	v, key, _ := newRSAVerifier(t)
	v.refreshMin = 0 // allow the unknown-kid path to refresh on every call
	now := time.Now()
	good := signRS256(t, key, "rsa-1", baseClaims(now))
	ghost := signRS256(t, key, "ghost", baseClaims(now)) // unknown kid, triggers refresh

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				if _, err := v.Verify(context.Background(), good, nil); err != nil {
					t.Errorf("valid token rejected under concurrency: %v", err)
				}
			} else {
				// Expected to fail; we only care that it is race-free.
				_, _ = v.Verify(context.Background(), ghost, nil)
			}
		}(i)
	}
	wg.Wait()
}

func TestNewFailFast(t *testing.T) {
	// Unreachable JWKS endpoint: New must fail rather than start.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	if _, err := New(context.Background(), Options{Issuer: testIssuer, Audience: testAudience, JWKSURL: srv.URL}); err == nil {
		t.Fatalf("New succeeded with a failing JWKS endpoint")
	}
}

func TestNewRejectsBadOptions(t *testing.T) {
	tests := []struct {
		name string
		opts Options
	}{
		{"no issuer", Options{Audience: testAudience, JWKSURL: "http://x"}},
		{"no audience", Options{Issuer: testIssuer, JWKSURL: "http://x"}},
		{"no jwks", Options{Issuer: testIssuer, Audience: testAudience}},
		{"hmac algorithm", Options{Issuer: testIssuer, Audience: testAudience, JWKSURL: "http://x", Algorithms: []string{"HS256"}}},
		{"none algorithm", Options{Issuer: testIssuer, Audience: testAudience, JWKSURL: "http://x", Algorithms: []string{"none"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(context.Background(), tt.opts); err == nil {
				t.Errorf("New succeeded, want error")
			}
		})
	}
}

func TestNewContextCancelled(t *testing.T) {
	h := &jwksHandler{body: []byte(`{"keys":[]}`)}
	srv := httptest.NewServer(h)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New(ctx, Options{Issuer: testIssuer, Audience: testAudience, JWKSURL: srv.URL}); err == nil {
		t.Fatalf("New succeeded with a cancelled context")
	}
}

// TestVerifyTransientJWKSFailureIsNot401 covers the 401-vs-500 distinction: a
// token whose key cannot be resolved because the JWKS refresh itself failed is
// a server-side problem, so the error must NOT unwrap to auth.ErrInvalidToken
// (which RequireBearerToken maps to 401). A plain unknown kid with a healthy
// JWKS endpoint remains an invalid-token 401.
func TestVerifyTransientJWKSFailureIsNot401(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	h := &jwksHandler{body: jwksJSON(t, rsaJWK("rsa-1", &key.PublicKey))}
	srv := httptest.NewServer(h)

	v, err := New(context.Background(), Options{
		Issuer:             testIssuer,
		Audience:           testAudience,
		JWKSURL:            srv.URL,
		RefreshMinInterval: time.Nanosecond, // let the unknown-kid refresh run
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Token signed by the known key but under an unknown kid, forcing a refresh.
	token := signRS256(t, key, "rsa-rotated", baseClaims(time.Now()))

	// JWKS endpoint down: the refresh fails, so the verifier cannot know
	// whether the token is valid.
	srv.Close()
	_, err = v.Verify(context.Background(), token, nil)
	if err == nil {
		t.Fatal("Verify succeeded with an unresolvable key")
	}
	if isInvalidToken(err) {
		t.Fatalf("transient JWKS failure classified as invalid token (401): %v", err)
	}

	// Control: with a healthy endpoint the same unknown kid IS an invalid token.
	h2 := &jwksHandler{body: jwksJSON(t, rsaJWK("rsa-1", &key.PublicKey))}
	srv2 := httptest.NewServer(h2)
	defer srv2.Close()
	v2, err := New(context.Background(), Options{
		Issuer:             testIssuer,
		Audience:           testAudience,
		JWKSURL:            srv2.URL,
		RefreshMinInterval: time.Nanosecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = v2.Verify(context.Background(), token, nil)
	if err == nil {
		t.Fatal("Verify succeeded with an unknown kid")
	}
	if !isInvalidToken(err) {
		t.Fatalf("unknown kid with healthy JWKS should be an invalid token, got: %v", err)
	}
}
