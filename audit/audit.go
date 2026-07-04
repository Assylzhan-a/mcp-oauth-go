// Package audit emits a structured log line for every MCP tool call.
//
// The Logger's middleware records one slog record per tools/call after the call
// completes, capturing the tool name, the authenticated subject, the token
// scopes, the wall-clock duration, and the outcome (ok, error, or denied). It
// never logs the raw bearer token, and it omits tool arguments unless
// WithArguments is enabled, since arguments frequently contain sensitive data.
//
// To distinguish an authorization denial from an ordinary tool error, install
// this middleware outside the toolscope middleware (add it first): the audit
// middleware sets up per-call state that the scope enforcer marks on a denial.
package audit

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/Assylzhan-a/mcp-oauth-go/internal/mw"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// maxErrTextLen bounds the length of the logged error text.
const maxErrTextLen = 256

// Logger writes audit records for tool calls.
type Logger struct {
	log     *slog.Logger
	logArgs bool
}

// New returns a Logger writing to l. If l is nil, slog.Default is used.
func New(l *slog.Logger) *Logger {
	if l == nil {
		l = slog.Default()
	}
	return &Logger{log: l}
}

// WithArguments controls whether tool arguments are included in the audit
// record. Arguments are omitted by default because they may contain sensitive
// data; enable this only when the argument values are known to be safe to log.
// It returns a new Logger and does not mutate the receiver.
func (l *Logger) WithArguments(on bool) *Logger {
	c := *l
	c.logArgs = on
	return &c
}

// Middleware returns MCP receiving middleware that audits tools/call. Other
// methods pass through without logging.
func (l *Logger) Middleware() mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != mw.MethodCallTool {
				return next(ctx, method, req)
			}

			ctx, call := mw.NewContext(ctx)
			start := time.Now()
			result, err := next(ctx, method, req)
			elapsed := time.Since(start)

			l.record(ctx, req, call, result, err, elapsed)
			return result, err
		}
	}
}

func (l *Logger) record(ctx context.Context, req mcp.Request, call *mw.Call, result mcp.Result, err error, elapsed time.Duration) {
	subject := "-"
	var scopes []string
	if info := mw.TokenInfo(ctx, req); info != nil {
		if info.UserID != "" {
			subject = info.UserID
		}
		scopes = info.Scopes
	}

	outcome, errText := classify(call, result, err)

	attrs := []slog.Attr{
		slog.String("tool", toolName(req)),
		slog.String("subject", subject),
		slog.Any("scopes", scopes),
		slog.Int64("duration_ms", elapsed.Milliseconds()),
		slog.String("outcome", outcome),
	}
	if errText != "" {
		attrs = append(attrs, slog.String("error", errText))
	}
	if l.logArgs {
		if args := toolArguments(req); args != "" {
			attrs = append(attrs, slog.String("arguments", args))
		}
	}

	l.log.LogAttrs(ctx, slog.LevelInfo, "mcp tool call", attrs...)
}

// classify derives the outcome and a short error text from the call result. A
// denial recorded by the scope enforcer takes precedence, followed by a
// transport error, followed by a tool-reported error.
func classify(call *mw.Call, result mcp.Result, err error) (outcome, errText string) {
	if call != nil && call.Denied {
		return "denied", trim(call.Reason)
	}
	if err != nil {
		return "error", trim(err.Error())
	}
	if ctr, ok := result.(*mcp.CallToolResult); ok && ctr.IsError {
		return "error", trim(errorContent(ctr))
	}
	return "ok", ""
}

// errorContent joins the text content of an error result.
func errorContent(ctr *mcp.CallToolResult) string {
	var parts []string
	for _, c := range ctr.Content {
		if tc, ok := c.(*mcp.TextContent); ok && tc.Text != "" {
			parts = append(parts, tc.Text)
		}
	}
	if len(parts) == 0 {
		return "tool reported an error"
	}
	return strings.Join(parts, "; ")
}

func toolName(req mcp.Request) string {
	if p := callParams(req); p != nil {
		return p.Name
	}
	return ""
}

func toolArguments(req mcp.Request) string {
	if p := callParams(req); p != nil {
		return string(p.Arguments)
	}
	return ""
}

func callParams(req mcp.Request) *mcp.CallToolParamsRaw {
	if req == nil {
		return nil
	}
	p, _ := req.GetParams().(*mcp.CallToolParamsRaw)
	return p
}

func trim(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxErrTextLen {
		return s[:maxErrTextLen]
	}
	return s
}
