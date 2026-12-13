// Package api exposes Simpul over HTTP: intent, plan, apply, drift, group
// members, health, and a GitHub pull-request webhook. It wraps the same
// strongSwan driver and SQLite store the CLI uses, so an API apply records the
// same baseline and audit row.
package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/driver/strongswan"
	"github.com/restuhaqza/simpul-net/internal/store"
)

// Server is the HTTP surface for Simpul.
type Server struct {
	cfg           Config
	device        driver.Driver
	store         *store.Store
	logger        *log.Logger
	now           func() time.Time
	tokens        []tokenRecord
	webhookSecret []byte
	plans         *planCache
	applyMu       sync.Mutex
	tlsConfig     *tls.Config
}

type tokenRecord struct {
	Name      string
	Scope     string
	Digest    [32]byte
	ExpiresAt time.Time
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

	s, err := store.Open(context.Background(), cfg.DB)
	if err != nil {
		return nil, err
	}

	server := &Server{
		cfg:           cfg,
		store:         s,
		logger:        log.New(os.Stderr, "simpul serve: ", log.LstdFlags),
		now:           time.Now,
		webhookSecret: secret,
		plans:         newPlanCache(time.Now),
	}
	for _, token := range cfg.Tokens {
		digest, ok := decodeTokenHash(token.Hash)
		if !ok {
			s.Close()
			return nil, fmt.Errorf("token %q has an invalid hash", token.Name)
		}
		server.tokens = append(server.tokens, tokenRecord{
			Name:      token.Name,
			Scope:     token.Scope,
			Digest:    digest,
			ExpiresAt: token.ExpiresAt,
		})
	}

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

// Handler builds the HTTP routes. It is exported so tests and embedders can
// serve it with httptest.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", s.handleLiveness)
	mux.HandleFunc("GET /readyz", s.handleReadiness)
	mux.Handle("GET /v1/intent", s.requireRead(http.HandlerFunc(s.handleIntent)))
	mux.Handle("POST /v1/plan", s.requireRead(http.HandlerFunc(s.handlePlan)))
	mux.Handle("GET /v1/drift", s.requireRead(http.HandlerFunc(s.handleDrift)))
	mux.Handle("GET /v1/groups/{name}/members", s.requireRead(http.HandlerFunc(s.handleGroupMembers)))
	mux.Handle("POST /v1/apply", s.requireApply(http.HandlerFunc(s.handleApply)))
	mux.HandleFunc("POST /v1/webhooks/github", s.handleGitHubWebhook)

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
