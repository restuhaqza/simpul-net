package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/restuhaqza/simpul-net/internal/api"
)

func TestTokenRotatePrintsOnceAndWritesOnlyDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "serve.yaml")
	cfg := api.Config{
		Intent: "../../testdata/intent.yaml",
		Device: "hq-fw",
		DB:     filepath.Join(t.TempDir(), "simpul.db"),
		Tokens: []api.Token{{Name: "reader", Scope: api.ScopeRead, Hash: api.HashToken("old-token")}},
	}
	if err := api.WriteConfig(path, cfg); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}

	result := runCommand(t, "token-rotate", "--config", path, "--name", "reader", "--expires", "24h")
	if result.code != 0 {
		t.Fatalf("token-rotate exit = %d, stderr:\n%s", result.code, result.stderr)
	}
	token := strings.TrimSpace(result.stdout)
	if token == "" || strings.ContainsAny(token, " \t\n") {
		t.Fatalf("stdout should contain exactly one token, got %q", result.stdout)
	}
	if strings.Contains(result.stderr, token) {
		t.Fatalf("stderr must not repeat the token:\n%s", result.stderr)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if strings.Contains(string(data), token) {
		t.Fatal("config file contains the plaintext token")
	}
	loaded, err := api.LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if loaded.Tokens[0].Hash != api.HashToken(token) {
		t.Fatalf("stored hash does not match the printed token: %+v", loaded.Tokens[0])
	}
	if loaded.Tokens[0].ExpiresAt.Before(time.Now().Add(23*time.Hour)) ||
		loaded.Tokens[0].ExpiresAt.After(time.Now().Add(25*time.Hour)) {
		t.Fatalf("expires_at = %v, want about 24h from now", loaded.Tokens[0].ExpiresAt)
	}
}

func TestTokenRotateRejectsBadInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "serve.yaml")
	cfg := api.Config{
		Intent: "../../testdata/intent.yaml",
		Tokens: []api.Token{{Name: "reader", Scope: api.ScopeRead, Hash: api.HashToken("old-token")}},
	}
	if err := api.WriteConfig(path, cfg); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}
	if result := runCommand(t, "token-rotate", "--config", path, "--name", "missing"); result.code != 1 {
		t.Fatalf("unknown token exit = %d, stderr:\n%s", result.code, result.stderr)
	}
	if result := runCommand(t, "token-rotate", "--config", path, "--name", "reader", "--expires", "-1h"); result.code != 2 {
		t.Fatalf("negative expiry exit = %d, stderr:\n%s", result.code, result.stderr)
	}
}
