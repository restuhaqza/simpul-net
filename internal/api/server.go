// Package api exposes Simpul over HTTP: intent, plan, apply, drift, group
// members, health, and a GitHub pull-request webhook. It wraps the same
// strongSwan driver and SQLite store the CLI uses, so an API apply records the
// same baseline and audit row.
package api

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/driver/strongswan"
	"github.com/restuhaqza/simpul-net/internal/metrics"
	"github.com/restuhaqza/simpul-net/internal/store"
)

// Server is the HTTP surface for Simpul.
type Server struct {
	cfg           Config
	device        driver.Driver
	store         *store.Store
	logger        *log.Logger
	now           func() time.Time
	runtime       atomic.Pointer[runtimeConfig]
	webhookSecret []byte
	plans         *planCache
	metrics       *metrics.Registry
	applyMu       sync.Mutex
	lastDriftMu   sync.Mutex
	lastDrift     map[string]time.Time
	sessionKey    []byte
	sessionTTL    time.Duration
	tlsConfig     *tls.Config
}

type tokenRecord struct {
	Name      string
	Scope     string
	Digest    [32]byte
	ExpiresAt time.Time
}

// runtimeConfig is the part of the serve configuration that SIGHUP can replace
// without restarting the process. Requests load one immutable snapshot, so a
// token and its rate-limit bucket cannot come from different reloads.
type runtimeConfig struct {
	tokens       []tokenRecord
	limiter      *rateLimiter
	cookieSecure bool
}

// New validates cfg, opens its database, and prepares the strongSwan driver.
func New(cfg Config) (*Server, error) {
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	secret, err := cfg.webhookSecret()
	if err != nil {
		return nil, err
	}

	runtime, err := buildRuntime(cfg)
	if err != nil {
		return nil, err
	}

	s, err := store.Open(context.Background(), cfg.DB)
	if err != nil {
		return nil, err
	}
	sessionKey := make([]byte, 32)
	if _, err := rand.Read(sessionKey); err != nil {
		s.Close()
		return nil, fmt.Errorf("generate panel session key: %w", err)
	}

	server := &Server{
		cfg:           cfg,
		store:         s,
		logger:        log.New(os.Stderr, "simpul serve: ", log.LstdFlags),
		now:           time.Now,
		webhookSecret: secret,
		plans:         newPlanCache(time.Now),
		metrics:       metrics.NewRegistry(),
		lastDrift:     make(map[string]time.Time),
		sessionKey:    sessionKey,
		sessionTTL:    8 * time.Hour,
	}
	server.runtime.Store(runtime)

	target := strongswan.New(cfg.SwanctlConfig)
	target.Bin = cfg.SwanctlBin
	target.ViciSocket = cfg.ViciSocket
	server.device = target

	if cfg.MTLS.Enabled {
		tlsConfig, err := loadTLSConfig(cfg.MTLS)
		if err != nil {
			s.Close()
			return nil, err
		}
		server.tlsConfig = tlsConfig
	}
	return server, nil
}

// Close releases the database handle.
func (s *Server) Close() error { return s.store.Close() }

func buildRuntime(cfg Config) (*runtimeConfig, error) {
	runtime := &runtimeConfig{cookieSecure: cfg.Panel.CookieSecure}
	for _, token := range cfg.Tokens {
		digest, ok := decodeTokenHash(token.Hash)
		if !ok {
			return nil, fmt.Errorf("token %q has an invalid hash", token.Name)
		}
		runtime.tokens = append(runtime.tokens, tokenRecord{
			Name:      token.Name,
			Scope:     token.Scope,
			Digest:    digest,
			ExpiresAt: token.ExpiresAt,
		})
	}
	if !cfg.RateLimit.Disabled {
		runtime.limiter = newRateLimiter(cfg.RateLimit.RequestsPerSecond, cfg.RateLimit.Burst)
	}
	return runtime, nil
}

// ReloadConfig reads the serve configuration and atomically swaps the token
// set, rate limiter, and panel cookie setting. A bad file leaves the old
// runtime in place; it never contains or logs a token value.
func (s *Server) ReloadConfig(path string) error {
	cfg, err := LoadConfig(path)
	if err != nil {
		s.logger.Printf("reload %s failed; keeping previous configuration: %v", path, err)
		return err
	}
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		s.logger.Printf("reload %s failed; keeping previous configuration: %v", path, err)
		return err
	}
	runtime, err := buildRuntime(cfg)
	if err != nil {
		s.logger.Printf("reload %s failed; keeping previous configuration: %v", path, err)
		return err
	}
	s.runtime.Store(runtime)
	s.logger.Printf("reloaded %d token(s) and rate limits from %s", len(cfg.Tokens), path)
	return nil
}

// route is one method and pattern registered on the router. routes is the
// single source for both Handler and the OpenAPI drift test.
type route struct {
	Method  string
	Pattern string
	Handler http.Handler
}

func (s *Server) routes() []route {
	return []route{
		{http.MethodGet, "/healthz", http.HandlerFunc(s.handleLiveness)},
		{http.MethodGet, "/readyz", http.HandlerFunc(s.handleReadiness)},
		{http.MethodGet, "/app/", http.HandlerFunc(s.handleSPA)},
		{http.MethodGet, "/v1/session", http.HandlerFunc(s.handleWebSession)},
		{http.MethodGet, "/v1/overview", http.HandlerFunc(s.handleWebOverview)},
		{http.MethodGet, "/metrics", s.requireRead(http.HandlerFunc(s.handleMetrics))},
		{http.MethodGet, "/v1/intent", s.requireRead(http.HandlerFunc(s.handleIntent))},
		{http.MethodPost, "/v1/plan", s.requireRead(http.HandlerFunc(s.handlePlan))},
		{http.MethodGet, "/v1/drift", s.requireRead(http.HandlerFunc(s.handleDrift))},
		{http.MethodGet, "/v1/groups/{name}/members", s.requireRead(http.HandlerFunc(s.handleGroupMembers))},
		{http.MethodPost, "/v1/apply", s.requireApply(http.HandlerFunc(s.handleApply))},
		{http.MethodPost, "/v1/webhooks/github", http.HandlerFunc(s.handleGitHubWebhook)},
		{http.MethodGet, "/", s.requirePanel(http.HandlerFunc(s.handlePanelOverview))},
		{http.MethodGet, "/tunnels", s.requirePanel(http.HandlerFunc(s.handlePanelTunnels))},
		{http.MethodGet, "/groups", s.requirePanel(http.HandlerFunc(s.handlePanelGroups))},
		{http.MethodGet, "/plan", s.requirePanel(http.HandlerFunc(s.handlePanelPlan))},
		{http.MethodGet, "/audit", s.requirePanel(http.HandlerFunc(s.handlePanelAudit))},
		{http.MethodGet, "/login", http.HandlerFunc(s.handlePanelLoginGet)},
		{http.MethodPost, "/login", http.HandlerFunc(s.handlePanelLoginPost)},
		{http.MethodPost, "/logout", s.requirePanel(http.HandlerFunc(s.handlePanelLogout))},
		{http.MethodPost, "/apply", s.requirePanel(http.HandlerFunc(s.handlePanelApply))},
		{http.MethodGet, "/static/{path}", http.HandlerFunc(s.handlePanelStatic)},
	}
}

// Handler builds the HTTP routes. It is exported so tests and embedders can
// serve it with httptest.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, route := range s.routes() {
		mux.Handle(route.Method+" "+route.Pattern, route.Handler)
	}
	return mux
}

// ListenAndServe runs until ctx is canceled. With mTLS enabled the server
// terminates TLS and asks for a client certificate; the apply route then
// requires a verified one.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if s.cfg.MTLS.Enabled {
		s.logger.Printf("listening on %s with mTLS; apply requires a verified client certificate", s.cfg.Listen)
	} else {
		s.logger.Printf("listening on %s; apply path uses bearer token only because mTLS is disabled", s.cfg.Listen)
	}

	server := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         s.tlsConfig,
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Shutdown(shutdownCtx) //nolint:errcheck // best effort during shutdown
	}()

	var err error
	if s.cfg.MTLS.Enabled {
		err = server.ListenAndServeTLS("", "")
	} else {
		err = server.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		<-shutdownDone
		return nil
	}
	return err
}

func loadTLSConfig(cfg MTLSConfig) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}
	data, err := os.ReadFile(cfg.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("client CA %s contains no certificates", cfg.ClientCAFile)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{certificate},
		ClientCAs:    pool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS12,
	}, nil
}
