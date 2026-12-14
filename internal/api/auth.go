package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"math"
	"net/http"
	"strconv"
	"strings"
)

type identityKey struct{}

type identity struct {
	Name  string
	Scope string
}

func identityFrom(ctx context.Context) (identity, bool) {
	id, ok := ctx.Value(identityKey{}).(identity)
	return id, ok
}

// requireRead accepts read and apply tokens.
func (s *Server) requireRead(next http.Handler) http.Handler {
	return s.requireScope(ScopeRead, next)
}

// requireApply accepts only apply tokens, and requires a verified client
// certificate when mTLS is enabled.
func (s *Server) requireApply(next http.Handler) http.Handler {
	return s.requireScope(ScopeApply, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.MTLS.Enabled {
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
				writeError(w, http.StatusForbidden, "client certificate required")
				return
			}
		}
		next.ServeHTTP(w, r)
	}))
}

func (s *Server) requireScope(need string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.authenticate(r)
		if !ok {
			// Missing, unknown, and expired tokens all look the same.
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if need == ScopeApply && id.Scope != ScopeApply {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		if s.limiter != nil {
			allowed, retry := s.limiter.allow(id.Name, s.now())
			if !allowed {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
				writeError(w, http.StatusTooManyRequests, "rate limited")
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
	})
}

func (s *Server) authenticate(r *http.Request) (identity, bool) {
	header := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return identity{}, false
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return identity{}, false
	}
	return s.findToken(token)
}

// findToken verifies a plaintext bearer token. Login uses it after receiving a
// token in a form, so the token is never placed in a URL or log.
func (s *Server) findToken(token string) (identity, bool) {
	sum := sha256.Sum256([]byte(token))
	var matched *tokenRecord
	for i := range s.tokens {
		candidate := &s.tokens[i]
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
	return identity{Name: matched.Name, Scope: matched.Scope}, true
}
