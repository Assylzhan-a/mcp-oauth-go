// Command notes-server runs the example OAuth-protected MCP notes server.
//
// It exposes list_notes, add_note, and delete_note over streamable HTTP, guarded
// by per-tool OAuth scopes (notes:read, notes:write), audit logging, and bearer
// token verification against the configured issuer.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Assylzhan-a/mcp-oauth-go/internal/notesserver"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := notesserver.Run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "notes-server:", err)
		return 1
	}
	return 0
}
