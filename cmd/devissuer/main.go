// Command devissuer runs a development-only OAuth authorization server.
//
// It issues RS256 JWTs via the client-credentials grant and serves JWKS and
// authorization-server metadata, so the example notes server can be exercised
// without a real identity provider. It authenticates no clients; do not use it
// outside local development.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Assylzhan-a/mcp-oauth-go/devissuer"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := devissuer.Run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "devissuer:", err)
		return 1
	}
	return 0
}
