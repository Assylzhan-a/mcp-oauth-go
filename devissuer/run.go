package devissuer

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// Run parses arguments, starts the dev issuer, and serves until ctx is
// cancelled. It is the entry point used by the cmd/devissuer binary.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("devissuer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", ":9000", "address to listen on")
	keyPath := fs.String("key", "", "path to a PEM RSA private key; generated and saved if the file does not exist")
	ttl := fs.Duration("ttl", defaultTTL, "lifetime of issued tokens")
	if err := fs.Parse(args); err != nil {
		return err
	}

	key, err := loadOrCreateKey(*keyPath, stderr)
	if err != nil {
		return err
	}

	issuer, err := New(Options{Key: key, TTL: *ttl})
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintln(stderr, "WARNING: devissuer is a development-only OAuth server.")
	_, _ = fmt.Fprintln(stderr, "WARNING: it performs NO client authentication and accepts any client_id.")
	_, _ = fmt.Fprintln(stderr, "WARNING: never expose it to a network or use it in production.")

	srv := &http.Server{
		Addr:              *addr,
		Handler:           issuer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		_, _ = fmt.Fprintf(stdout, "dev issuer listening on %s\n", *addr)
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

// loadOrCreateKey returns the RSA key to sign with. With no path it generates an
// ephemeral key. With a path it loads an existing key, or generates one and
// writes it so restarts are stable.
func loadOrCreateKey(path string, stderr io.Writer) (*rsa.PrivateKey, error) {
	if path == "" {
		_, _ = fmt.Fprintln(stderr, "no --key given: generating an ephemeral signing key (tokens will not survive a restart)")
		return rsa.GenerateKey(rand.Reader, rsaKeyBits)
	}

	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("devissuer: %s does not contain a PEM block", path)
		}
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("devissuer: parse key %s: %w", path, err)
		}
		return key, nil
	case errors.Is(err, os.ErrNotExist):
		key, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
		if err != nil {
			return nil, err
		}
		block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			return nil, fmt.Errorf("devissuer: write key %s: %w", path, err)
		}
		_, _ = fmt.Fprintf(stderr, "generated a new signing key and saved it to %s\n", path)
		return key, nil
	default:
		return nil, fmt.Errorf("devissuer: read key %s: %w", path, err)
	}
}
