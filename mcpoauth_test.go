package mcpoauth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcpoauth "github.com/Assylzhan-a/mcp-oauth-go"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

const (
	issuer   = "https://issuer.example"
	resource = "https://rs.example"
)

func newHandler(t *testing.T) http.Handler {
	t.Helper()
	verifier := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		if token != "good" {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{Scopes: []string{"notes:read"}, Expiration: time.Now().Add(time.Hour)}, nil
	}
	protected := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("passed"))
	})

	h, err := mcpoauth.Handler(context.Background(), protected, mcpoauth.Config{
		Issuer:          issuer,
		ResourceURL:     resource,
		ScopesSupported: []string{"notes:read", "notes:write"},
		Verifier:        verifier,
	})
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}
	return h
}

func TestMetadataEndpoint(t *testing.T) {
	srv := httptest.NewServer(newHandler(t))
	defer srv.Close()

	resp, err := http.Get(srv.URL + mcpoauth.ProtectedResourceMetadataPath)
	if err != nil {
		t.Fatalf("GET metadata: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	var meta struct {
		Resource               string   `json:"resource"`
		AuthorizationServers   []string `json:"authorization_servers"`
		ScopesSupported        []string `json:"scopes_supported"`
		BearerMethodsSupported []string `json:"bearer_methods_supported"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if meta.Resource != resource {
		t.Errorf("resource = %q, want %q", meta.Resource, resource)
	}
	if len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != issuer {
		t.Errorf("authorization_servers = %v, want [%q]", meta.AuthorizationServers, issuer)
	}
	if len(meta.BearerMethodsSupported) != 1 || meta.BearerMethodsSupported[0] != "header" {
		t.Errorf("bearer_methods_supported = %v, want [header]", meta.BearerMethodsSupported)
	}
	if len(meta.ScopesSupported) != 2 {
		t.Errorf("scopes_supported = %v", meta.ScopesSupported)
	}
}

func TestChallengeOnMissingToken(t *testing.T) {
	srv := httptest.NewServer(newHandler(t))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	if !strings.HasPrefix(challenge, "Bearer ") {
		t.Errorf("WWW-Authenticate = %q, want a Bearer challenge", challenge)
	}
	wantURL := resource + mcpoauth.ProtectedResourceMetadataPath
	if !strings.Contains(challenge, "resource_metadata="+`"`+wantURL+`"`) {
		t.Errorf("WWW-Authenticate = %q, want it to point at %q", challenge, wantURL)
	}
}

func TestValidTokenPassesThrough(t *testing.T) {
	srv := httptest.NewServer(newHandler(t))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	req.Header.Set("Authorization", "Bearer good")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestInvalidTokenRejected(t *testing.T) {
	srv := httptest.NewServer(newHandler(t))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	req.Header.Set("Authorization", "Bearer nope")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("missing WWW-Authenticate on 401")
	}
}

func TestHandlerValidatesConfig(t *testing.T) {
	protected := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	tests := []struct {
		name string
		cfg  mcpoauth.Config
	}{
		{"no issuer", mcpoauth.Config{ResourceURL: resource, Verifier: stubVerifier}},
		{"no resource", mcpoauth.Config{Issuer: issuer, Verifier: stubVerifier}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := mcpoauth.Handler(context.Background(), protected, tt.cfg); err == nil {
				t.Errorf("Handler succeeded, want error")
			}
		})
	}
}

func stubVerifier(context.Context, string, *http.Request) (*auth.TokenInfo, error) {
	return &auth.TokenInfo{Expiration: time.Now().Add(time.Hour)}, nil
}

func TestBodyCap(t *testing.T) {
	big := strings.Repeat("x", int(mcpoauth.DefaultMaxBodyBytes)+1)

	t.Run("oversized declared body rejected before auth", func(t *testing.T) {
		srv := httptest.NewServer(newHandler(t))
		defer srv.Close()

		// No Authorization header on purpose: the cap is the outermost layer
		// and must reject without doing any token work.
		resp, err := http.Post(srv.URL+"/", "application/json", strings.NewReader(big))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", resp.StatusCode)
		}
	})

	t.Run("negative MaxBodyBytes disables the cap", func(t *testing.T) {
		protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		h, err := mcpoauth.Handler(context.Background(), protected, mcpoauth.Config{
			Issuer:       issuer,
			ResourceURL:  resource,
			Verifier:     stubVerifier,
			MaxBodyBytes: -1,
		})
		if err != nil {
			t.Fatalf("Handler: %v", err)
		}
		srv := httptest.NewServer(h)
		defer srv.Close()

		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/", strings.NewReader(big))
		req.Header.Set("Authorization", "Bearer anything")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 with the cap disabled", resp.StatusCode)
		}
	})
}
