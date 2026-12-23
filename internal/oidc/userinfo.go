package oidc

import (
	"errors"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/wh0isroot/oidc-lark/internal/httputil"
)

// handleUserinfo returns the claims embedded in a valid access_token JWT.
// The access_token is a self-contained JWT signed by us, so no state lookup is needed.
func (s *Server) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	tok := extractBearer(r)
	if tok == "" {
		httputil.WriteBearerError(w, http.StatusUnauthorized, "invalid_token", "missing bearer token")
		return
	}
	var c idClaims
	parsed, err := jwt.ParseWithClaims(tok, &c, s.jwtKeyFunc,
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(s.cfg.Server.Issuer))
	if err != nil || !parsed.Valid {
		httputil.WriteBearerError(w, http.StatusUnauthorized, "invalid_token", "invalid or expired token")
		return
	}
	// OIDC Core §5.3.2: userinfo response must NOT include iss/aud/exp/iat/nbf.
	// Project the user-facing claims only.
	httputil.WriteJSON(w, http.StatusOK, userinfoResponse{
		Sub:               c.Sub,
		Name:              c.Name,
		PreferredUsername: c.PreferredUsername,
		Email:             c.Email,
		EmailVerified:     c.EmailVerified,
		Picture:           c.Picture,
		PhoneNumber:       c.PhoneNumber,
	})
}

type userinfoResponse struct {
	Sub               string `json:"sub"`
	Name              string `json:"name,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Email             string `json:"email,omitempty"`
	EmailVerified     bool   `json:"email_verified,omitempty"`
	Picture           string `json:"picture,omitempty"`
	PhoneNumber       string `json:"phone_number,omitempty"`
}

func (s *Server) jwtKeyFunc(t *jwt.Token) (any, error) {
	if kid, _ := t.Header["kid"].(string); kid != "" && kid != s.keys.KeyID {
		return nil, errors.New("unknown kid")
	}
	return &s.keys.Private.PublicKey, nil
}

func extractBearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if strings.HasPrefix(h, p) {
		return strings.TrimSpace(h[len(p):])
	}
	// Fallback: access_token as form parameter (RFC 6750 §2.2).
	if err := r.ParseForm(); err == nil {
		if t := r.Form.Get("access_token"); t != "" {
			return t
		}
	}
	return ""
}
