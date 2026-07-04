// Package toolscope enforces per-tool OAuth scope requirements inside an MCP
// session.
//
// A bearer token grants a set of scopes, but the MCP SDK does not map "which
// scope does tool X require" or enforce it once a session is established. A
// Policy expresses that mapping and returns MCP middleware that, on every
// tools/call, compares the caller's token scopes against the tool's required
// scopes.
//
// A call that lacks a required scope, or that arrives with no token at all, is
// blocked and reported to the client as a tool result with IsError set and a
// message naming the missing scope. That is the form MCP clients (including LLM
// agents) render inline and can react to, rather than a transport-level JSON-RPC
// error. The same Policy also filters tools/list so callers only see the tools
// their scopes permit.
//
// Scope matching is exact: a token scope covers a requirement if and only if the
// strings are equal. There are no wildcards.
package toolscope

import (
	"context"
	"fmt"
	"slices"

	"github.com/Assylzhan-a/mcp-oauth-go/internal/mw"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Policy maps tool names to the scopes required to call them.
//
// A Policy is configured once at startup via Require, RequireDefault and
// DenyUnlisted, then used read-only through Middleware. It is not safe to modify
// a Policy concurrently with serving.
type Policy struct {
	required     map[string][]string
	def          []string
	hasDefault   bool
	denyUnlisted bool
}

// New returns an empty Policy. By default a tool with no explicit requirement
// and no configured default is allowed; call DenyUnlisted to invert that.
func New() *Policy {
	return &Policy{required: make(map[string][]string)}
}

// Require records that the named tool needs all of the given scopes. Calling it
// again for the same tool replaces the previous requirement. It returns the
// Policy for chaining.
func (p *Policy) Require(tool string, scopes ...string) *Policy {
	p.required[tool] = slices.Clone(scopes)
	return p
}

// RequireDefault sets the scopes required for any tool that has no explicit
// Require entry. It returns the Policy for chaining.
func (p *Policy) RequireDefault(scopes ...string) *Policy {
	p.def = slices.Clone(scopes)
	p.hasDefault = true
	return p
}

// DenyUnlisted makes the Policy reject any tool that has neither an explicit
// Require entry nor a default. It returns the Policy for chaining.
func (p *Policy) DenyUnlisted() *Policy {
	p.denyUnlisted = true
	return p
}

// requirement returns the scopes required for a tool and whether the tool is
// governed by the policy. An ungoverned tool (governed == false) is one with no
// entry and no default under DenyUnlisted, and must be rejected.
func (p *Policy) requirement(tool string) (scopes []string, governed bool) {
	if s, ok := p.required[tool]; ok {
		return s, true
	}
	if p.hasDefault {
		return p.def, true
	}
	if p.denyUnlisted {
		return nil, false
	}
	return nil, true
}

// Middleware returns MCP receiving middleware that enforces the policy on
// tools/call and filters tools/list. Other methods pass through untouched.
func (p *Policy) Middleware() mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch method {
			case mw.MethodCallTool:
				return p.enforce(ctx, method, req, next)
			case mw.MethodListTools:
				return p.filter(ctx, method, req, next)
			default:
				return next(ctx, method, req)
			}
		}
	}
}

func (p *Policy) enforce(ctx context.Context, method string, req mcp.Request, next mcp.MethodHandler) (mcp.Result, error) {
	tool := toolName(req)

	required, governed := p.requirement(tool)
	if !governed {
		return deny(ctx, fmt.Sprintf("access denied: tool %q is not permitted", tool))
	}

	info := mw.TokenInfo(ctx, req)
	if info == nil {
		return deny(ctx, "access denied: request carries no bearer token")
	}

	if missing := missingScopes(required, info.Scopes); len(missing) > 0 {
		return deny(ctx, fmt.Sprintf("access denied: tool %q requires scope %v; token is missing %v", tool, required, missing))
	}

	return next(ctx, method, req)
}

func (p *Policy) filter(ctx context.Context, method string, req mcp.Request, next mcp.MethodHandler) (mcp.Result, error) {
	res, err := next(ctx, method, req)
	if err != nil {
		return res, err
	}
	list, ok := res.(*mcp.ListToolsResult)
	if !ok {
		return res, nil
	}

	var have []string
	if info := mw.TokenInfo(ctx, req); info != nil {
		have = info.Scopes
	}

	allowed := make([]*mcp.Tool, 0, len(list.Tools))
	for _, t := range list.Tools {
		required, governed := p.requirement(t.Name)
		if !governed {
			continue
		}
		if len(missingScopes(required, have)) == 0 {
			allowed = append(allowed, t)
		}
	}
	list.Tools = allowed
	return list, nil
}

// deny records the denial for the audit middleware (if present) and returns an
// error tool result naming the reason.
func deny(ctx context.Context, reason string) (mcp.Result, error) {
	if c := mw.FromContext(ctx); c != nil {
		c.Denied = true
		c.Reason = reason
	}
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: reason}},
	}, nil
}

// missingScopes returns the required scopes not covered by have.
func missingScopes(required, have []string) []string {
	var missing []string
	for _, r := range required {
		if !slices.Contains(have, r) {
			missing = append(missing, r)
		}
	}
	return missing
}

func toolName(req mcp.Request) string {
	if req == nil {
		return ""
	}
	if p, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok && p != nil {
		return p.Name
	}
	return ""
}
