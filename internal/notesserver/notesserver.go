// Package notesserver builds the example OAuth-protected MCP notes server.
//
// It is internal: the binary at cmd/notes-server and the end-to-end test both
// build the same handler through NewHandler, so the wiring under test is exactly
// the wiring that ships.
package notesserver

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	mcpoauth "github.com/Assylzhan-a/mcp-oauth-go"
	"github.com/Assylzhan-a/mcp-oauth-go/audit"
	"github.com/Assylzhan-a/mcp-oauth-go/ratelimit"
	"github.com/Assylzhan-a/mcp-oauth-go/toolscope"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Scopes required by the notes tools.
const (
	ScopeRead  = "notes:read"
	ScopeWrite = "notes:write"
)

// Options configures the notes server handler.
type Options struct {
	// Issuer is the authorization server that issues tokens. Required.
	Issuer string
	// Resource is this server's canonical resource URI (its own external URL).
	// Required.
	Resource string
	// Logger receives the audit records. If nil, slog.Default is used.
	Logger *slog.Logger
	// HTTPClient is used for JWKS/metadata discovery. Optional.
	HTTPClient *http.Client
	// RateLimit, when non-nil, throttles requests per token subject. Optional.
	RateLimit *ratelimit.Limiter
}

// NewHandler builds the full HTTP handler for the notes server: an MCP server
// exposing the notes tools, wrapped with per-tool scope enforcement and audit
// logging, behind OAuth bearer-token verification and RFC 9728 metadata.
func NewHandler(ctx context.Context, opts Options) (http.Handler, error) {
	if opts.Issuer == "" {
		return nil, fmt.Errorf("notesserver: Issuer is required")
	}
	if opts.Resource == "" {
		return nil, fmt.Errorf("notesserver: Resource is required")
	}

	store := newStore()

	server := mcp.NewServer(&mcp.Implementation{
		Name:    "notes-server",
		Version: "0.1.0",
	}, nil)

	policy := toolscope.New().
		Require("list_notes", ScopeRead).
		Require("add_note", ScopeWrite).
		Require("delete_note", ScopeWrite).
		DenyUnlisted()

	auditor := audit.New(opts.Logger)

	// Order matters: the audit middleware must sit outside the scope enforcer so
	// it observes (and can label) denied calls. AddReceivingMiddleware applies
	// the first argument outermost.
	server.AddReceivingMiddleware(auditor.Middleware(), policy.Middleware())

	store.registerTools(server)

	streamable := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return server
	}, nil)

	return mcpoauth.Handler(ctx, streamable, mcpoauth.Config{
		Issuer:          opts.Issuer,
		ResourceURL:     opts.Resource,
		ScopesSupported: []string{ScopeRead, ScopeWrite},
		HTTPClient:      opts.HTTPClient,
		RateLimit:       opts.RateLimit,
	})
}

// Note is a single stored note.
type Note struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

// store is an in-memory, race-safe note store with monotonic ids.
type store struct {
	mu     sync.RWMutex
	notes  map[string]Note
	nextID int64
}

func newStore() *store {
	return &store{notes: make(map[string]Note)}
}

func (s *store) registerTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_notes",
		Description: "List all notes. Requires the notes:read scope.",
	}, s.listNotes)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "add_note",
		Description: "Add a note. Requires the notes:write scope.",
	}, s.addNote)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "delete_note",
		Description: "Delete a note by id. Requires the notes:write scope.",
	}, s.deleteNote)
}

type listNotesInput struct{}

type listNotesOutput struct {
	Notes []Note `json:"notes"`
}

func (s *store) listNotes(_ context.Context, _ *mcp.CallToolRequest, _ listNotesInput) (*mcp.CallToolResult, listNotesOutput, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := listNotesOutput{Notes: make([]Note, 0, len(s.notes))}
	for _, n := range s.notes {
		out.Notes = append(out.Notes, n)
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("%d note(s)", len(out.Notes))}},
	}, out, nil
}

type addNoteInput struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

func (s *store) addNote(_ context.Context, _ *mcp.CallToolRequest, in addNoteInput) (*mcp.CallToolResult, Note, error) {
	s.mu.Lock()
	s.nextID++
	note := Note{
		ID:    fmt.Sprintf("%d", s.nextID),
		Title: in.Title,
		Text:  in.Text,
	}
	s.notes[note.ID] = note
	s.mu.Unlock()

	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: "created note " + note.ID}},
	}, note, nil
}

type deleteNoteInput struct {
	ID string `json:"id"`
}

type deleteNoteOutput struct {
	Deleted bool `json:"deleted"`
}

func (s *store) deleteNote(_ context.Context, _ *mcp.CallToolRequest, in deleteNoteInput) (*mcp.CallToolResult, deleteNoteOutput, error) {
	s.mu.Lock()
	_, existed := s.notes[in.ID]
	delete(s.notes, in.ID)
	s.mu.Unlock()

	msg := "deleted note " + in.ID
	if !existed {
		msg = "no note with id " + in.ID
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
	}, deleteNoteOutput{Deleted: existed}, nil
}
