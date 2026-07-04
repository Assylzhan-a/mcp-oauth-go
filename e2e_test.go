package mcpoauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"log/slog"

	"github.com/Assylzhan-a/mcp-oauth-go/devissuer"
	"github.com/Assylzhan-a/mcp-oauth-go/internal/notesserver"
	"github.com/Assylzhan-a/mcp-oauth-go/ratelimit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestEndToEnd exercises the whole request path in a single process: a dev
// issuer mints RS256 tokens, the example notes server verifies them and enforces
// per-tool scopes, and the official SDK MCP client drives it over streamable
// HTTP. It asserts the four behaviors the toolkit exists to provide.
func TestEndToEnd(t *testing.T) {
	ctx := context.Background()

	iss, err := devissuer.New(devissuer.Options{
		ScopesSupported: []string{notesserver.ScopeRead, notesserver.ScopeWrite},
	})
	if err != nil {
		t.Fatalf("devissuer.New: %v", err)
	}
	ds := httptest.NewServer(iss.Handler())
	defer ds.Close()

	auditBuf := &lockedBuffer{}
	logger := slog.New(slog.NewJSONHandler(auditBuf, nil))

	// The notes server needs its own external URL as the resource, which is only
	// known after the httptest server starts. Serve through an atomically-set
	// delegate to break the cycle.
	var delegate atomic.Pointer[http.Handler]
	nts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := delegate.Load()
		if h == nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		(*h).ServeHTTP(w, r)
	}))
	defer nts.Close()
	resource := nts.URL

	handler, err := notesserver.NewHandler(ctx, notesserver.Options{
		Issuer:   ds.URL,
		Resource: resource,
		Logger:   logger,
	})
	if err != nil {
		t.Fatalf("notesserver.NewHandler: %v", err)
	}
	delegate.Store(&handler)

	writeToken := mintToken(t, ds.URL, "writer", "notes:read notes:write", resource)
	readToken := mintToken(t, ds.URL, "reader", "notes:read", resource)

	// A writer adds a note.
	writer := connect(ctx, t, resource, writeToken)
	defer func() { _ = writer.Close() }()
	added, err := writer.CallTool(ctx, &mcp.CallToolParams{
		Name:      "add_note",
		Arguments: map[string]any{"title": "hello", "text": "world"},
	})
	if err != nil {
		t.Fatalf("add_note call: %v", err)
	}
	if added.IsError {
		t.Fatalf("add_note with write token failed: %s", resultText(added))
	}

	// A reader can list notes and sees the writer's note.
	reader := connect(ctx, t, resource, readToken)
	defer func() { _ = reader.Close() }()
	listed, err := reader.CallTool(ctx, &mcp.CallToolParams{Name: "list_notes"})
	if err != nil {
		t.Fatalf("list_notes call: %v", err)
	}
	if listed.IsError {
		t.Fatalf("list_notes with read token failed: %s", resultText(listed))
	}
	if !strings.Contains(resultText(listed), "1 note") {
		t.Errorf("list_notes text = %q, want it to report 1 note", resultText(listed))
	}

	// tools/list is filtered to what the reader may call.
	tools, err := reader.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	if len(names) != 1 || names[0] != "list_notes" {
		t.Errorf("reader sees tools %v, want [list_notes]", names)
	}

	// The reader is denied add_note for lack of notes:write.
	denied, err := reader.CallTool(ctx, &mcp.CallToolParams{
		Name:      "add_note",
		Arguments: map[string]any{"title": "x", "text": "y"},
	})
	if err != nil {
		t.Fatalf("denied add_note call returned transport error: %v", err)
	}
	if !denied.IsError {
		t.Fatalf("add_note with read token was allowed, want denial")
	}
	if !strings.Contains(resultText(denied), "notes:write") {
		t.Errorf("denial text = %q, want it to name notes:write", resultText(denied))
	}

	// A garbage or missing token yields HTTP 401 with a WWW-Authenticate
	// challenge pointing at the protected resource metadata.
	assertChallenge(t, resource, "garbage-token")
	assertChallenge(t, resource, "")

	// The protected resource metadata is well-formed.
	assertMetadata(t, resource, ds.URL)

	// The audit log captured the allowed and denied tool calls.
	records := auditRecords(t, auditBuf)
	if !hasRecord(records, "add_note", "ok", "writer") {
		t.Errorf("no audit record for the allowed add_note by writer; records: %v", records)
	}
	if !hasRecord(records, "add_note", "denied", "reader") {
		t.Errorf("no audit record for the denied add_note by reader; records: %v", records)
	}
}

func mintToken(t *testing.T, issuerURL, clientID, scope, resource string) string {
	t.Helper()
	form := url.Values{
		"grant_type": {"client_credentials"},
		"client_id":  {clientID},
		"scope":      {scope},
		"resource":   {resource},
	}
	resp, err := http.PostForm(issuerURL+"/token", form)
	if err != nil {
		t.Fatalf("token request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token request status = %d", resp.StatusCode)
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	return body.AccessToken
}

func connect(ctx context.Context, t *testing.T, endpoint, token string) *mcp.ClientSession {
	t.Helper()
	transport := &mcp.StreamableClientTransport{
		Endpoint:   endpoint,
		HTTPClient: &http.Client{Transport: bearerRoundTripper{token: token, next: http.DefaultTransport}},
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-client", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("connect with token: %v", err)
	}
	return session
}

func assertChallenge(t *testing.T, endpoint, token string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (token=%q)", resp.StatusCode, token)
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	if !strings.Contains(challenge, "resource_metadata=") {
		t.Errorf("WWW-Authenticate = %q, want a resource_metadata challenge", challenge)
	}
}

func assertMetadata(t *testing.T, resource, issuerURL string) {
	t.Helper()
	resp, err := http.Get(resource + "/.well-known/oauth-protected-resource")
	if err != nil {
		t.Fatalf("metadata request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metadata status = %d", resp.StatusCode)
	}
	var meta struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatalf("decode metadata: %v", err)
	}
	if meta.Resource != resource {
		t.Errorf("metadata resource = %q, want %q", meta.Resource, resource)
	}
	if len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != issuerURL {
		t.Errorf("metadata authorization_servers = %v, want [%q]", meta.AuthorizationServers, issuerURL)
	}
}

type auditRecord struct {
	Tool    string
	Outcome string
	Subject string
}

func auditRecords(t *testing.T, buf *lockedBuffer) []auditRecord {
	t.Helper()
	var records []auditRecord
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec struct {
			Msg     string `json:"msg"`
			Tool    string `json:"tool"`
			Outcome string `json:"outcome"`
			Subject string `json:"subject"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("parse audit line %q: %v", line, err)
		}
		if rec.Msg == "mcp tool call" {
			records = append(records, auditRecord{Tool: rec.Tool, Outcome: rec.Outcome, Subject: rec.Subject})
		}
	}
	return records
}

func hasRecord(records []auditRecord, tool, outcome, subject string) bool {
	for _, r := range records {
		if r.Tool == tool && r.Outcome == outcome && r.Subject == subject {
			return true
		}
	}
	return false
}

func resultText(res *mcp.CallToolResult) string {
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, " ")
}

type bearerRoundTripper struct {
	token string
	next  http.RoundTripper
}

func (b bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if b.token != "" {
		clone.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.next.RoundTrip(clone)
}

// lockedBuffer is a bytes.Buffer safe for concurrent writes from server
// goroutines while the test reads it after the calls complete.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestEndToEndRateLimit proves the per-subject limiter sits inside the bearer
// gate: a valid token is throttled once it exhausts its burst, and the 429
// carries a Retry-After hint.
func TestEndToEndRateLimit(t *testing.T) {
	ctx := context.Background()

	iss, err := devissuer.New(devissuer.Options{})
	if err != nil {
		t.Fatalf("devissuer.New: %v", err)
	}
	ds := httptest.NewServer(iss.Handler())
	defer ds.Close()

	limiter, err := ratelimit.New(ratelimit.Options{RPS: 1, Burst: 2})
	if err != nil {
		t.Fatalf("ratelimit.New: %v", err)
	}

	var delegate atomic.Pointer[http.Handler]
	nts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := delegate.Load()
		if h == nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		(*h).ServeHTTP(w, r)
	}))
	defer nts.Close()

	handler, err := notesserver.NewHandler(ctx, notesserver.Options{
		Issuer:    ds.URL,
		Resource:  nts.URL,
		RateLimit: limiter,
	})
	if err != nil {
		t.Fatalf("notesserver.NewHandler: %v", err)
	}
	delegate.Store(&handler)

	token := mintToken(t, ds.URL, "throttled-client", "notes:read", nts.URL)

	post := func() *http.Response {
		body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"0"}}}`
		req, err := http.NewRequest(http.MethodPost, nts.URL, strings.NewReader(body))
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		return resp
	}

	for i := range 2 {
		resp := post()
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d within burst was throttled", i+1)
		}
	}
	resp := post()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d after burst, want 429", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("429 response has no Retry-After header")
	}
}
