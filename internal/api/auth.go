package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"math"
	"net/http"
	"strconv"
	"strings"
)

type identityKey struct{}

type identity struct {
	Name      string
	Scope     string
	TokenHash string
}

func identityFrom(ctx context.Context) (identity, bool) {
	id, ok := ctx.Value(identityKey{}).(identity)
	return id, ok
}

// requireRead accepts read and apply tokens.
func (s *Server) requireRead(next http.Handler) http.Handler {
	return s.requireScope(ScopeRead, next)
}

const panelCSRFHeader = "X-CSRF-Token"

// requireApply accepts an apply-scope bearer token, or an apply-scope panel
// session carrying its per-session CSRF token. Both paths require a verified
// client certificate when mTLS is enabled.
func (s *Server) requireApply(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			s.requireScope(ScopeApply, s.requireApplyCertificate(next)).ServeHTTP(w, r)
			return
		}

		session, ok := s.readPanelSession(r)
		if !ok {
			s.clearPanelSession(w, r)
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if session.Scope != ScopeApply {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		provided := r.Header.Get(panelCSRFHeader)
		if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(session.CSRF)) != 1 {
			writeError(w, http.StatusForbidden, "CSRF token is missing or wrong")
			return
		}
		if !s.clientCertificateOK(r) {
			writeError(w, http.StatusForbidden, "client certificate required")
			return
		}
		id := identity{Name: session.Name, Scope: session.Scope, TokenHash: session.TokenHash}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
	})
}

func (s *Server) requireApplyCertificate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.clientCertificateOK(r) {
			writeError(w, http.StatusForbidden, "client certificate required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireScope(need string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		runtime := s.runtime.Load()
		if runtime == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		id, ok := s.authenticate(r, runtime.tokens)
		if !ok {
			// Missing, unknown, and expired tokens all look the same.
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if need == ScopeApply && id.Scope != ScopeApply {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		if runtime.limiter != nil {
			allowed, retry := runtime.limiter.allow(id.Name, s.now())
			if !allowed {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
				writeError(w, http.StatusTooManyRequests, "rate limited")
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
	})
}

func (s *Server) authenticate(r *http.Request, tokens []tokenRecord) (identity, bool) {
	header := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return identity{}, false
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return identity{}, false
	}
	return s.findTokenIn(token, tokens)
}

// findToken verifies a plaintext bearer token. Login uses it after receiving a
// token in a form, so the token is never placed in a URL or log.
func (s *Server) findToken(token string) (identity, bool) {
	runtime := s.runtime.Load()
	if runtime == nil {
		return identity{}, false
	}
	return s.findTokenIn(token, runtime.tokens)
}

func (s *Server) findTokenIn(token string, tokens []tokenRecord) (identity, bool) {
	sum := sha256.Sum256([]byte(token))
	var matched *tokenRecord
	for i := range tokens {
		candidate := &tokens[i]
		if subtle.ConstantTimeCompare(sum[:], candidate.Digest[:]) != 1 {
			continue
		}
		if !candidate.ExpiresAt.IsZero() && !s.now().Before(candidate.ExpiresAt) {
			continue
		}
		matched = candidate
	}
	if matched == nil {
		return identity{}, false
	}
	return identity{
		Name:      matched.Name,
		Scope:     matched.Scope,
		TokenHash: hex.EncodeToString(matched.Digest[:]),
	}, true
}
