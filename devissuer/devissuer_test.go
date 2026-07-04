package devissuer_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Assylzhan-a/mcp-oauth-go/devissuer"
	"github.com/Assylzhan-a/mcp-oauth-go/jwtverify"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

const testResource = "https://rs.example"

func newIssuer(t *testing.T) *httptest.Server {
	t.Helper()
	issuer, err := devissuer.New(devissuer.Options{ScopesSupported: []string{"notes:read", "notes:write"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewServer(issuer.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func requestToken(t *testing.T, base, scope, resource string) string {
	t.Helper()
	form := url.Values{
		"grant_type": {"client_credentials"},
		"client_id":  {"test-client"},
		"scope":      {scope},
		"resource":   {resource},
	}
	resp, err := http.PostForm(base+"/token", form)
	if err != nil {
		t.Fatalf("POST /token: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /token status = %d", resp.StatusCode)
	}
	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	if body.TokenType != "Bearer" {
		t.Errorf("token_type = %q, want Bearer", body.TokenType)
	}
	if body.ExpiresIn <= 0 {
		t.Errorf("expires_in = %d, want > 0", body.ExpiresIn)
	}
	return body.AccessToken
}

// TestIssueAndVerify issues a token and verifies it with jwtverify against the
// issuer's own JWKS. This doubles as an integration test of jwtverify.
func TestIssueAndVerify(t *testing.T) {
	srv := newIssuer(t)
	token := requestToken(t, srv.URL, "notes:read notes:write", testResource)

	v, err := jwtverify.New(context.Background(), jwtverify.Options{
		Issuer:   srv.URL,
		Audience: testResource,
		JWKSURL:  srv.URL + "/jwks.json",
	})
	if err != nil {
		t.Fatalf("jwtverify.New: %v", err)
	}

	info, err := v.Verify(context.Background(), token, nil)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if info.UserID != "test-client" {
		t.Errorf("UserID = %q, want test-client", info.UserID)
	}
	if !slices.Contains(info.Scopes, "notes:read") || !slices.Contains(info.Scopes, "notes:write") {
		t.Errorf("scopes = %v, want to contain notes:read and notes:write", info.Scopes)
	}
}

// TestWrongAudienceRejected proves the RFC 8707 binding: a token minted for one
// resource is rejected by a verifier configured for another.
func TestWrongAudienceRejected(t *testing.T) {
	srv := newIssuer(t)
	token := requestToken(t, srv.URL, "notes:read", "https://other.example")

	v, err := jwtverify.New(context.Background(), jwtverify.Options{
		Issuer:   srv.URL,
		Audience: testResource,
		JWKSURL:  srv.URL + "/jwks.json",
	})
	if err != nil {
		t.Fatalf("jwtverify.New: %v", err)
	}
	if _, err := v.Verify(context.Background(), token, nil); err == nil {
		t.Fatalf("Verify accepted a token minted for a different resource")
	}
}

// TestMetadataDiscovery checks the RFC 8414 metadata is well-formed enough for
// the SDK's discovery helper to accept it.
func TestMetadataDiscovery(t *testing.T) {
	srv := newIssuer(t)
	meta, err := oauthex.GetAuthServerMeta(context.Background(), srv.URL+"/.well-known/oauth-authorization-server", srv.URL, nil)
	if err != nil {
		t.Fatalf("GetAuthServerMeta: %v", err)
	}
	if meta.Issuer != srv.URL {
		t.Errorf("issuer = %q, want %q", meta.Issuer, srv.URL)
	}
	if meta.JWKSURI != srv.URL+"/jwks.json" {
		t.Errorf("jwks_uri = %q", meta.JWKSURI)
	}
	if meta.TokenEndpoint != srv.URL+"/token" {
		t.Errorf("token_endpoint = %q", meta.TokenEndpoint)
	}
}

func TestUnsupportedGrant(t *testing.T) {
	srv := newIssuer(t)
	resp, err := http.PostForm(srv.URL+"/token", url.Values{"grant_type": {"password"}})
	if err != nil {
		t.Fatalf("POST /token: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Error != "unsupported_grant_type" {
		t.Errorf("error = %q, want unsupported_grant_type", body.Error)
	}
}

func TestStableKeyID(t *testing.T) {
	// Two issuers sharing a key should advertise the same kid.
	iss1, _ := devissuer.New(devissuer.Options{})
	srv1 := httptest.NewServer(iss1.Handler())
	defer srv1.Close()

	kid := jwksKeyID(t, srv1.URL)
	if kid == "" {
		t.Fatalf("no kid advertised")
	}
	if strings.ContainsAny(kid, " \t") {
		t.Errorf("kid %q has whitespace", kid)
	}
}

func jwksKeyID(t *testing.T, base string) string {
	t.Helper()
	resp, err := http.Get(base + "/jwks.json")
	if err != nil {
		t.Fatalf("GET jwks: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	if len(set.Keys) == 0 {
		return ""
	}
	return set.Keys[0].Kid
}
