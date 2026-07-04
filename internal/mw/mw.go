// Package mw holds helpers shared between the toolscope and audit middleware.
//
// It is internal: the exported surface of the toolkit lives in the toolscope
// and audit packages. This package exists only so those two packages can agree
// on how to read bearer-token information from a request and how to communicate
// an authorization decision from the scope enforcer up to the audit logger,
// without either package importing the other.
package mw

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// MethodCallTool is the JSON-RPC method for invoking a tool.
const MethodCallTool = "tools/call"

// MethodListTools is the JSON-RPC method for listing tools.
const MethodListTools = "tools/list"

// TokenInfo returns the bearer-token information associated with a receiving
// request, or nil if none is present.
//
// For the streamable HTTP transport the token is attached to the request by the
// SDK as request "extra" data (populated from the auth middleware). As a
// fallback it also consults the request context, which covers callers that put
// the token there directly. The request value takes precedence because it is
// scoped to the individual call rather than to the session.
func TokenInfo(ctx context.Context, req mcp.Request) *auth.TokenInfo {
	if req != nil {
		if extra := req.GetExtra(); extra != nil && extra.TokenInfo != nil {
			return extra.TokenInfo
		}
	}
	return auth.TokenInfoFromContext(ctx)
}

// Call carries per-request state shared by the middleware in this toolkit.
//
// The audit middleware installs a Call into the context before it delegates to
// the rest of the chain; the scope-enforcement middleware, running inside that
// context, records a denial into it. This lets the audit logger report an
// authorization denial distinctly from an ordinary tool error, even though both
// surface to the client as a tool result.
type Call struct {
	// Denied reports that the scope enforcer blocked this call.
	Denied bool
	// Reason is a human-readable explanation for a denial.
	Reason string
}

type callKey struct{}

// NewContext returns a copy of ctx carrying a fresh Call, along with that Call.
func NewContext(ctx context.Context) (context.Context, *Call) {
	c := &Call{}
	return context.WithValue(ctx, callKey{}, c), c
}

// FromContext returns the Call stored in ctx, or nil if there is none.
func FromContext(ctx context.Context) *Call {
	c, _ := ctx.Value(callKey{}).(*Call)
	return c
}
