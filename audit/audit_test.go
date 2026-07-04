package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"

	"github.com/Assylzhan-a/mcp-oauth-go/audit"
	"github.com/Assylzhan-a/mcp-oauth-go/internal/mw"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func callReq(tool, args string, info *auth.TokenInfo) mcp.Request {
	var extra *mcp.RequestExtra
	if info != nil {
		extra = &mcp.RequestExtra{TokenInfo: info}
	}
	return &mcp.ServerRequest[*mcp.CallToolParamsRaw]{
		Params: &mcp.CallToolParamsRaw{Name: tool, Arguments: json.RawMessage(args)},
		Extra:  extra,
	}
}

// run wraps next with the audit middleware and invokes it, returning the parsed
// log record.
func run(t *testing.T, logger *audit.Logger, buf *bytes.Buffer, req mcp.Request, next mcp.MethodHandler) map[string]any {
	t.Helper()
	handler := logger.Middleware()(next)
	if _, err := handler(context.Background(), mw.MethodCallTool, req); err != nil {
		// A returned error is still audited; the caller may assert on it.
		_ = err
	}
	if buf.Len() == 0 {
		t.Fatalf("no audit record emitted")
	}
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("parse record %q: %v", buf.String(), err)
	}
	return rec
}

func newLogger() (*audit.Logger, *bytes.Buffer) {
	buf := &bytes.Buffer{}
	logger := audit.New(slog.New(slog.NewJSONHandler(buf, nil)))
	return logger, buf
}

func TestAuditSuccess(t *testing.T) {
	logger, buf := newLogger()
	next := func(context.Context, string, mcp.Request) (mcp.Result, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil
	}
	rec := run(t, logger, buf, callReq("add_note", `{"title":"x"}`, &auth.TokenInfo{UserID: "u1", Scopes: []string{"notes:write"}}), next)

	if rec["msg"] != "mcp tool call" {
		t.Errorf("msg = %v", rec["msg"])
	}
	if rec["tool"] != "add_note" {
		t.Errorf("tool = %v", rec["tool"])
	}
	if rec["subject"] != "u1" {
		t.Errorf("subject = %v", rec["subject"])
	}
	if rec["outcome"] != "ok" {
		t.Errorf("outcome = %v, want ok", rec["outcome"])
	}
	if _, ok := rec["duration_ms"]; !ok {
		t.Errorf("duration_ms missing")
	}
	if _, ok := rec["arguments"]; ok {
		t.Errorf("arguments logged by default; should be omitted")
	}
}

func TestAuditToolError(t *testing.T) {
	logger, buf := newLogger()
	next := func(context.Context, string, mcp.Request) (mcp.Result, error) {
		return nil, errors.New("boom")
	}
	rec := run(t, logger, buf, callReq("add_note", "", nil), next)

	if rec["outcome"] != "error" {
		t.Errorf("outcome = %v, want error", rec["outcome"])
	}
	if rec["subject"] != "-" {
		t.Errorf("subject = %v, want - for anonymous", rec["subject"])
	}
	if rec["error"] != "boom" {
		t.Errorf("error = %v, want boom", rec["error"])
	}
}

func TestAuditErrorResult(t *testing.T) {
	logger, buf := newLogger()
	next := func(context.Context, string, mcp.Request) (mcp.Result, error) {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "bad input"}}}, nil
	}
	rec := run(t, logger, buf, callReq("add_note", "", nil), next)
	if rec["outcome"] != "error" {
		t.Errorf("outcome = %v, want error", rec["outcome"])
	}
	if rec["error"] != "bad input" {
		t.Errorf("error = %v, want bad input", rec["error"])
	}
}

func TestAuditDenied(t *testing.T) {
	logger, buf := newLogger()
	// Emulate the scope enforcer marking the shared call state as denied.
	next := func(ctx context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
		if c := mw.FromContext(ctx); c != nil {
			c.Denied = true
			c.Reason = "access denied: missing scope notes:write"
		}
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "access denied: missing scope notes:write"}}}, nil
	}
	rec := run(t, logger, buf, callReq("add_note", "", &auth.TokenInfo{UserID: "u2", Scopes: []string{"notes:read"}}), next)

	if rec["outcome"] != "denied" {
		t.Errorf("outcome = %v, want denied", rec["outcome"])
	}
	if got, _ := rec["error"].(string); got == "" {
		t.Errorf("denied record missing error text")
	}
}

func TestAuditWithArguments(t *testing.T) {
	logger, buf := newLogger()
	next := func(context.Context, string, mcp.Request) (mcp.Result, error) {
		return &mcp.CallToolResult{}, nil
	}
	rec := run(t, logger.WithArguments(true), buf, callReq("add_note", `{"title":"secret"}`, nil), next)
	if rec["arguments"] != `{"title":"secret"}` {
		t.Errorf("arguments = %v, want the raw JSON", rec["arguments"])
	}
}

func TestAuditSkipsNonToolCalls(t *testing.T) {
	logger, buf := newLogger()
	called := false
	next := func(context.Context, string, mcp.Request) (mcp.Result, error) {
		called = true
		return &mcp.ListToolsResult{}, nil
	}
	handler := logger.Middleware()(next)
	if _, err := handler(context.Background(), mw.MethodListTools, &mcp.ServerRequest[*mcp.ListToolsParams]{Params: &mcp.ListToolsParams{}}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Errorf("next not called for non-tool method")
	}
	if buf.Len() != 0 {
		t.Errorf("audit record emitted for non-tool method: %s", buf.String())
	}
}
