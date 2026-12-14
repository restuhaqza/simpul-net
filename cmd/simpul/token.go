package main

import (
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/restuhaqza/simpul-net/internal/api"
)

// runTokenRotate writes a fresh digest and expiry into the serve config and
// prints the plaintext token once to stdout. The token is never logged or
// written to the file.
func runTokenRotate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("token-rotate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), `usage: simpul token-rotate --name NAME [--config PATH] [--expires DURATION]

  --config PATH      serve configuration (default simpul-serve.yaml, $SIMPUL_SERVE_CONFIG)
  --name NAME        token name to rotate
  --expires DURATION lifetime of the new token (default 720h, 0 means no expiry)`)
	}
	configPath := fs.String("config", envOr("SIMPUL_SERVE_CONFIG", "simpul-serve.yaml"), "serve configuration")
	name := fs.String("name", "", "token name to rotate")
	expires := fs.Duration("expires", 720*time.Hour, "lifetime of the new token")

	positional, err := parseArgs(fs, args, map[string]bool{"config": true, "name": true, "expires": true})
	if err != nil {
		return 2
	}
	if len(positional) != 0 || *name == "" {
		fs.Usage()
		return 2
	}
	if *expires < 0 {
		fmt.Fprintln(stderr, "simpul token-rotate: --expires must not be negative")
		return 2
	}

	cfg, err := api.LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "simpul token-rotate: %v\n", err)
		return 1
	}
	token, err := generateToken()
	if err != nil {
		fmt.Fprintf(stderr, "simpul token-rotate: generate token: %v\n", err)
		return 1
	}
	var expiresAt time.Time
	if *expires > 0 {
		expiresAt = time.Now().Add(*expires).UTC()
	}
	rotated, err := api.RotateToken(cfg, *name, token, expiresAt)
	if err != nil {
		fmt.Fprintf(stderr, "simpul token-rotate: %v\n", err)
		return 1
	}
	if err := api.WriteConfig(*configPath, rotated); err != nil {
		fmt.Fprintf(stderr, "simpul token-rotate: %v\n", err)
		return 1
	}

	// The only copy of the plaintext token. Diagnostics never include it.
	fmt.Fprintln(stdout, token)
	fmt.Fprintf(stderr, "simpul token-rotate: rotated token %q; the new token is printed once on stdout\n", *name)
	return 0
}

func generateToken() (string, error) {
	buffer := make([]byte, 32)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}
