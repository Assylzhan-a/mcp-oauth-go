package toolscope_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Assylzhan-a/mcp-oauth-go/internal/mw"
	"github.com/Assylzhan-a/mcp-oauth-go/toolscope"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func callReq(tool string, info *auth.TokenInfo) mcp.Request {
	var extra *mcp.RequestExtra
	if info != nil {
		extra = &mcp.RequestExtra{TokenInfo: info}
	}
	return &mcp.ServerRequest[*mcp.CallToolParamsRaw]{
		Params: &mcp.CallToolParamsRaw{Name: tool},
		Extra:  extra,
	}
}

func okHandler(called *bool) mcp.MethodHandler {
	return func(context.Context, string, mcp.Request) (mcp.Result, error) {
		*called = true
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	}
}

func TestEnforce(t *testing.T) {
	tests := []struct {
		name       string
		policy     *toolscope.Policy
		tool       string
		info       *auth.TokenInfo
		wantCalled bool
		wantErrRes bool
		wantText   string
	}{
		{
			name:       "allowed",
			policy:     toolscope.New().Require("t", "s"),
			tool:       "t",
			info:       &auth.TokenInfo{Scopes: []string{"s"}},
			wantCalled: true,
		},
		{
			name:       "insufficient scope",
			policy:     toolscope.New().Require("t", "s"),
			tool:       "t",
			info:       &auth.TokenInfo{Scopes: []string{"other"}},
			wantErrRes: true,
			wantText:   "s",
		},
		{
			name:       "no token",
			policy:     toolscope.New().Require("t", "s"),
			tool:       "t",
			info:       nil,
			wantErrRes: true,
			wantText:   "no bearer token",
		},
		{
			name:       "unlisted with default",
			policy:     toolscope.New().RequireDefault("d"),
			tool:       "x",
			info:       &auth.TokenInfo{Scopes: []string{"d"}},
			wantCalled: true,
		},
		{
			name:       "unlisted with deny",
			policy:     toolscope.New().DenyUnlisted(),
			tool:       "x",
			info:       &auth.TokenInfo{Scopes: []string{"anything"}},
			wantErrRes: true,
			wantText:   "not permitted",
		},
		{
			name:       "ungoverned allowed with token",
			policy:     toolscope.New(),
			tool:       "x",
			info:       &auth.TokenInfo{Scopes: nil},
			wantCalled: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			handler := tt.policy.Middleware()(okHandler(&called))
			res, err := handler(context.Background(), mw.MethodCallTool, callReq(tt.tool, tt.info))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if called != tt.wantCalled {
				t.Errorf("handler called = %v, want %v", called, tt.wantCalled)
			}
			ctr, ok := res.(*mcp.CallToolResult)
			if !ok {
				t.Fatalf("result type = %T, want *mcp.CallToolResult", res)
			}
			if ctr.IsError != tt.wantErrRes {
				t.Errorf("IsError = %v, want %v", ctr.IsError, tt.wantErrRes)
			}
			if tt.wantText != "" && !strings.Contains(resultText(ctr), tt.wantText) {
				t.Errorf("result text %q does not contain %q", resultText(ctr), tt.wantText)
			}
		})
	}
}

func TestEnforceRecordsDenial(t *testing.T) {
	policy := toolscope.New().Require("t", "s")
	handler := policy.Middleware()(okHandler(new(bool)))

	ctx, call := mw.NewContext(context.Background())
	if _, err := handler(ctx, mw.MethodCallTool, callReq("t", &auth.TokenInfo{Scopes: []string{"other"}})); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !call.Denied {
		t.Errorf("denial was not recorded in the shared call state")
	}
	if !strings.Contains(call.Reason, "s") {
		t.Errorf("denial reason %q does not name the missing scope", call.Reason)
	}
}

func TestFilterList(t *testing.T) {
	tools := func() *mcp.ListToolsResult {
		return &mcp.ListToolsResult{Tools: []*mcp.Tool{
			{Name: "read_tool"},
			{Name: "write_tool"},
			{Name: "misc_tool"},
		}}
	}

	tests := []struct {
		name   string
		policy *toolscope.Policy
		scopes []string
		want   []string
	}{
		{
			name:   "read scope sees read and ungoverned",
			policy: toolscope.New().Require("read_tool", "r").Require("write_tool", "w"),
			scopes: []string{"r"},
			want:   []string{"read_tool", "misc_tool"},
		},
		{
			name:   "write scope sees write and read via both",
			policy: toolscope.New().Require("read_tool", "r").Require("write_tool", "w"),
			scopes: []string{"r", "w"},
			want:   []string{"read_tool", "write_tool", "misc_tool"},
		},
		{
			name:   "deny unlisted hides ungoverned",
			policy: toolscope.New().Require("read_tool", "r").Require("write_tool", "w").DenyUnlisted(),
			scopes: []string{"r"},
			want:   []string{"read_tool"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := func(context.Context, string, mcp.Request) (mcp.Result, error) {
				return tools(), nil
			}
			handler := tt.policy.Middleware()(next)

			req := &mcp.ServerRequest[*mcp.ListToolsParams]{
				Params: &mcp.ListToolsParams{},
				Extra:  &mcp.RequestExtra{TokenInfo: &auth.TokenInfo{Scopes: tt.scopes}},
			}
			res, err := handler(context.Background(), mw.MethodListTools, req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			list, ok := res.(*mcp.ListToolsResult)
			if !ok {
				t.Fatalf("result type = %T", res)
			}
			var got []string
			for _, tool := range list.Tools {
				got = append(got, tool.Name)
			}
			if !equalStrings(got, tt.want) {
				t.Errorf("filtered tools = %v, want %v", got, tt.want)
			}
		})
	}
}

func resultText(ctr *mcp.CallToolResult) string {
	var parts []string
	for _, c := range ctr.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, " ")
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
