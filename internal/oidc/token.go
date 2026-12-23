package oidc

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/wh0isroot/oidc-lark/internal/constants"
	"github.com/wh0isroot/oidc-lark/internal/httputil"
)

// tokenResponse is the RFC 6749 §5.1 shape plus id_token.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	IDToken     string `json:"id_token"`
	Scope       string `json:"scope,omitempty"`
}

// handleToken accepts POST /token per RFC 6749 §4.1.3.
// Client auth: client_secret_post (body) OR client_secret_basic (Authorization header).
func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		httputil.WriteError(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code")
		return
	}

	clientID, clientSecret := s.readClientAuth(r)
	if clientID == "" {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_client", "missing client credentials")
		return
	}
	cli := s.cfg.FindClient(clientID)
	if cli == nil || subtle.ConstantTimeCompare([]byte(cli.Secret), []byte(clientSecret)) != 1 {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_client", "unknown or bad client credentials")
		return
	}

	code := r.PostForm.Get("code")
	redirectURI := r.PostForm.Get("redirect_uri")
	if code == "" || redirectURI == "" {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_request", "code and redirect_uri required")
		return
	}
	entry, ok := s.codes.consume(code)
	if !ok {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_grant", "code invalid or expired")
		return
	}
	if entry.ClientID != clientID || entry.RedirectURI != redirectURI {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_grant", "code does not match client/redirect_uri")
		return
	}

	now := time.Now()
	accessTok, err := s.signJWT(entry.Claims, clientID, now, constants.AccessTokenTTL, entry.Nonce)
	if err != nil {
		slog.Error("token: sign access", "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "server_error", "sign access_token")
		return
	}
	idTok, err := s.signJWT(entry.Claims, clientID, now, constants.IDTokenTTL, entry.Nonce)
	if err != nil {
		slog.Error("token: sign id", "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "server_error", "sign id_token")
		return
	}

	httputil.WriteJSON(w, http.StatusOK, tokenResponse{
		AccessToken: accessTok,
		TokenType:   "Bearer",
		ExpiresIn:   int(constants.AccessTokenTTL.Seconds()),
		IDToken:     idTok,
		Scope:       entry.Scope,
	})
}

func (s *Server) readClientAuth(r *http.Request) (id, secret string) {
	if u, p, ok := r.BasicAuth(); ok {
		return u, p
	}
	return r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
}

// signJWT builds a JWT id_token / access_token from user claims + per-token
// standard claims (iss, aud, iat, exp, nbf, nonce). Same shape for id_token
// and access_token so /userinfo can verify the bearer statelessly.
func (s *Server) signJWT(c idClaims, aud string, now time.Time, ttl time.Duration, nonce string) (string, error) {
	c.Iss = s.cfg.Server.Issuer
	c.Aud = []string{aud}
	c.Iat = now.Unix()
	c.Exp = now.Add(ttl).Unix()
	c.Nbf = now.Unix()
	c.Nonce = nonce
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, &c)
	tok.Header["kid"] = s.keys.KeyID
	return tok.SignedString(s.keys.Private)
}
