package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

const (
	panelSessionCookie   = "simpul_panel_session"
	panelLoginCSRFCookie = "simpul_panel_login_csrf"
	panelLoginCSRFTTL    = 10 * time.Minute
	panelApplyLimitBytes = 1 << 20
)

type panelSession struct {
	Name      string    `json:"name"`
	Scope     string    `json:"scope"`
	TokenHash string    `json:"token_hash"`
	CSRF      string    `json:"csrf"`
	Expires   time.Time `json:"expires"`
}

type panelSessionKey struct{}

func (s *Server) panelSessionFrom(ctx context.Context) (panelSession, bool) {
	session, ok := ctx.Value(panelSessionKey{}).(panelSession)
	return session, ok
}

func (s *Server) newPanelSession(id identity) (panelSession, error) {
	csrf, err := newRandomToken()
	if err != nil {
		return panelSession{}, err
	}
	return panelSession{
		Name:      id.Name,
		Scope:     id.Scope,
		TokenHash: id.TokenHash,
		CSRF:      csrf,
		Expires:   s.now().Add(s.sessionTTL),
	}, nil
}

func newRandomToken() (string, error) {
	buffer := make([]byte, 32)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

// signPanelValue is a compact signed envelope: base64(payload).base64(hmac).
func (s *Server) signPanelValue(payload []byte) string {
	mac := hmac.New(sha256.New, s.sessionKey)
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) openPanelValue(value string) ([]byte, bool) {
	encodedPayload, encodedMAC, ok := strings.Cut(value, ".")
	if !ok || encodedPayload == "" || encodedMAC == "" {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		return nil, false
	}
	signature, err := base64.RawURLEncoding.DecodeString(encodedMAC)
	if err != nil {
		return nil, false
	}
	mac := hmac.New(sha256.New, s.sessionKey)
	mac.Write(payload)
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return nil, false
	}
	return payload, true
}

func (s *Server) setPanelSession(w http.ResponseWriter, r *http.Request, session panelSession) error {
	payload, err := json.Marshal(session)
	if err != nil {
		return err
	}
	s.setPanelCookie(w, r, panelSessionCookie, s.signPanelValue(payload), int(time.Until(session.Expires).Seconds()))
	return nil
}

func (s *Server) readPanelSession(r *http.Request) (panelSession, bool) {
	cookie, err := r.Cookie(panelSessionCookie)
	if err != nil {
		return panelSession{}, false
	}
	payload, ok := s.openPanelValue(cookie.Value)
	if !ok {
		return panelSession{}, false
	}
	var session panelSession
	if err := json.Unmarshal(payload, &session); err != nil {
		return panelSession{}, false
	}
	if session.Name == "" || session.TokenHash == "" || session.CSRF == "" || !s.now().Before(session.Expires) {
		return panelSession{}, false
	}
	if !s.sessionTokenAlive(session) {
		return panelSession{}, false
	}
	return session, true
}

// sessionTokenAlive ties the signed cookie to a current token digest. Rotating
// or removing the token therefore ends the browser session immediately.
func (s *Server) sessionTokenAlive(session panelSession) bool {
	runtime := s.runtime.Load()
	if runtime == nil {
		return false
	}
	for _, token := range runtime.tokens {
		if token.Name != session.Name || token.Scope != session.Scope {
			continue
		}
		if hex.EncodeToString(token.Digest[:]) != session.TokenHash {
			continue
		}
		if !token.ExpiresAt.IsZero() && !s.now().Before(token.ExpiresAt) {
			continue
		}
		return true
	}
	return false
}

func (s *Server) clearPanelSession(w http.ResponseWriter, r *http.Request) {
	s.setPanelCookie(w, r, panelSessionCookie, "", -1)
}

func (s *Server) setPanelCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) {
	secure := r.TLS != nil
	if runtime := s.runtime.Load(); runtime != nil && runtime.cookieSecure {
		secure = true
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   maxAge,
	})
}

// requirePanel attaches the verified session to the request or sends the
// browser to the login page.
func (s *Server) requirePanel(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := s.readPanelSession(r)
		if !ok {
			s.clearPanelSession(w, r)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), panelSessionKey{}, session)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) panelCSRFValid(w http.ResponseWriter, r *http.Request, expected string) bool {
	r.Body = http.MaxBytesReader(w, r.Body, panelApplyLimitBytes)
	if err := r.ParseForm(); err != nil {
		return false
	}
	provided := r.PostFormValue("csrf")
	return provided != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func (s *Server) setLoginCSRF(w http.ResponseWriter, r *http.Request) (string, error) {
	token, err := newRandomToken()
	if err != nil {
		return "", err
	}
	s.setPanelCookie(w, r, panelLoginCSRFCookie, s.signPanelValue([]byte(token)), int(panelLoginCSRFTTL.Seconds()))
	return token, nil
}

func (s *Server) loginCSRFValid(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, panelApplyLimitBytes)
	if err := r.ParseForm(); err != nil {
		return false
	}
	cookie, err := r.Cookie(panelLoginCSRFCookie)
	if err != nil {
		return false
	}
	payload, ok := s.openPanelValue(cookie.Value)
	if !ok {
		return false
	}
	provided := r.PostFormValue("csrf")
	return provided != "" && subtle.ConstantTimeCompare([]byte(provided), payload) == 1
}

func (s *Server) clientCertificateOK(r *http.Request) bool {
	if !s.cfg.MTLS.Enabled {
		return true
	}
	return r.TLS != nil && len(r.TLS.VerifiedChains) > 0
}
