package notesserver

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/Assylzhan-a/mcp-oauth-go/ratelimit"
)

// Run parses arguments, builds the notes server handler, and serves until ctx
// is cancelled. It is the entry point used by the cmd/notes-server binary.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("notes-server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", ":8080", "address to listen on")
	issuer := fs.String("issuer", "http://localhost:9000", "OAuth issuer (authorization server) base URL")
	resource := fs.String("resource", "http://localhost:8080", "this server's canonical resource URL (RFC 8707 audience)")
	rps := fs.Float64("rps", 10, "sustained requests per second allowed per token subject (0 disables rate limiting)")
	burst := fs.Int("burst", 20, "request burst allowed per token subject")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var limiter *ratelimit.Limiter
	if *rps > 0 {
		var err error
		limiter, err = ratelimit.New(ratelimit.Options{RPS: *rps, Burst: *burst})
		if err != nil {
			return err
		}
	}

	handler, err := NewHandler(ctx, Options{
		Issuer:    *issuer,
		Resource:  *resource,
		Logger:    logger,
		RateLimit: limiter,
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		_, _ = fmt.Fprintf(stdout, "notes server listening on %s (issuer %s, resource %s)\n", *addr, *issuer, *resource)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
