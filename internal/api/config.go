package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/restuhaqza/simpul-net/internal/driver/strongswan"
)

// Token scopes. An apply token may also call read endpoints; a read token may
// never call apply.
const (
	ScopeRead  = "read"
	ScopeApply = "apply"
)

// Config is the serve configuration. Bearer tokens are stored only as
// "sha256:<hex>" digests, never as plaintext.
type Config struct {
	Listen        string        `yaml:"listen"`
	Intent        string        `yaml:"intent"`
	Device        string        `yaml:"device"`
	SwanctlConfig string        `yaml:"swanctl_config"`
	SwanctlBin    string        `yaml:"swanctl_bin"`
	ViciSocket    string        `yaml:"vici_socket"`
	DB            string        `yaml:"db"`
	Tokens        []Token       `yaml:"tokens"`
	MTLS          MTLSConfig    `yaml:"mtls"`
	Webhook       WebhookConfig `yaml:"webhook"`
}

// Token is one bearer credential. Hash is the SHA-256 digest of the token text
// in the form "sha256:<hex>". ExpiresAt zero means the token does not expire.
type Token struct {
	Name      string    `yaml:"name"`
	Scope     string    `yaml:"scope"`
	Hash      string    `yaml:"hash"`
	ExpiresAt time.Time `yaml:"expires_at,omitempty"`
}

// MTLSConfig enables client-certificate verification for the apply route. The
// server still speaks TLS on every route when enabled.
type MTLSConfig struct {
	Enabled      bool   `yaml:"enabled"`
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	ClientCAFile string `yaml:"client_ca_file"`
}

// WebhookConfig accepts GitHub pull_request deliveries. Secret may be set
// directly or through SecretEnv. When configured, Repo and IntentInRepo tell
// Simpul where to read the intent at the PR commit.
type WebhookConfig struct {
	Secret       string `yaml:"secret"`
	SecretEnv    string `yaml:"secret_env"`
	Repo         string `yaml:"repo"`
	IntentInRepo string `yaml:"intent_in_repo"`
}

// LoadConfig reads a serve configuration, rejecting unknown fields.
func LoadConfig(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// HashToken returns the stored form of a bearer token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (c Config) withDefaults() Config {
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.Device == "" {
		c.Device = "localhost"
	}
	if c.SwanctlConfig == "" {
		c.SwanctlConfig = "/etc/swanctl/swanctl.conf"
	}
	if c.SwanctlBin == "" {
		c.SwanctlBin = "swanctl"
	}
	if c.ViciSocket == "" {
		c.ViciSocket = strongswan.DefaultViciSocket
	}
	if c.DB == "" {
		c.DB = "simpul.db"
	}
	return c
}

func (c Config) validate() error {
	if strings.TrimSpace(c.Intent) == "" {
		return fmt.Errorf("intent is required")
	}
	if len(c.Tokens) == 0 {
		return fmt.Errorf("at least one bearer token is required")
	}

	names := make(map[string]struct{}, len(c.Tokens))
	for _, token := range c.Tokens {
		if strings.TrimSpace(token.Name) == "" {
			return fmt.Errorf("every token needs a name")
		}
		if _, duplicate := names[token.Name]; duplicate {
			return fmt.Errorf("token name %q is used twice", token.Name)
		}
		names[token.Name] = struct{}{}
		if token.Scope != ScopeRead && token.Scope != ScopeApply {
			return fmt.Errorf("token %q has scope %q; want %q or %q", token.Name, token.Scope, ScopeRead, ScopeApply)
		}
		if _, ok := decodeTokenHash(token.Hash); !ok {
			return fmt.Errorf("token %q hash must be sha256:<64 hex characters>", token.Name)
		}
	}

	if c.MTLS.Enabled {
		if c.MTLS.CertFile == "" || c.MTLS.KeyFile == "" || c.MTLS.ClientCAFile == "" {
			return fmt.Errorf("mtls needs cert_file, key_file, and client_ca_file")
		}
	}

	if c.Webhook.Secret != "" && c.Webhook.SecretEnv != "" {
		return fmt.Errorf("webhook needs secret or secret_env, not both")
	}
	if c.Webhook.Secret != "" || c.Webhook.SecretEnv != "" {
		if strings.TrimSpace(c.Webhook.Repo) == "" {
			return fmt.Errorf("webhook.repo is required when a webhook secret is configured")
		}
		if err := validateRepoIntent(c.Webhook.IntentInRepo); err != nil {
			return err
		}
	}
	return nil
}

func validateRepoIntent(path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("webhook.intent_in_repo is required when a webhook secret is configured")
	}
	clean := filepath.Clean(path)
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return fmt.Errorf("webhook.intent_in_repo must be a relative path inside the repository")
	}
	return nil
}

func decodeTokenHash(hash string) ([sha256.Size]byte, bool) {
	var digest [sha256.Size]byte
	const prefix = "sha256:"
	if !strings.HasPrefix(hash, prefix) {
		return digest, false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(hash, prefix))
	if err != nil || len(decoded) != sha256.Size {
		return digest, false
	}
	copy(digest[:], decoded)
	return digest, true
}

// webhookSecret resolves the HMAC secret. A nil secret means the endpoint is
// disabled.
func (c Config) webhookSecret() ([]byte, error) {
	if c.Webhook.Secret != "" && c.Webhook.SecretEnv != "" {
		return nil, fmt.Errorf("webhook needs secret or secret_env, not both")
	}
	if c.Webhook.SecretEnv != "" {
		value := os.Getenv(c.Webhook.SecretEnv)
		if value == "" {
			return nil, fmt.Errorf("webhook secret environment %s is not set or empty", c.Webhook.SecretEnv)
		}
		return []byte(value), nil
	}
	if c.Webhook.Secret != "" {
		return []byte(c.Webhook.Secret), nil
	}
	return nil, nil
}
