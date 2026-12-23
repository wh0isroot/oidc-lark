package oidc

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/wh0isroot/oidc-lark/internal/config"
	"github.com/wh0isroot/oidc-lark/internal/constants"
	"github.com/wh0isroot/oidc-lark/internal/httputil"
)

// handleAuthorize is the entry point for downstream OIDC clients (Headscale,
// Gitea, Tencent Cloud user SSO). It validates client_id + redirect_uri +
// the requested flow, encodes an HMAC-signed state that carries the downstream
// context through Feishu, then 302s to Feishu's authorize URL.
//
// Query params (per OIDC Core §3.1.2.1):
//
//	response_type   REQUIRED — "code", or "id_token" if the client opted in
//	response_mode   OPTIONAL — defaults per response type; see resolveResponseMode
//	client_id       REQUIRED
//	redirect_uri    REQUIRED (must match config exactly)
//	scope           REQUIRED (must contain "openid")
//	state           RECOMMENDED — opaque, echoed back verbatim
//	nonce           REQUIRED for response_type=id_token, else OPTIONAL
func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	respType := q.Get("response_type")
	scope := q.Get("scope")
	dsState := q.Get("state")
	nonce := q.Get("nonce")

	// Validate client BEFORE redirecting anywhere (per OIDC Core §3.1.2.6 —
	// invalid client_id / redirect_uri must NOT redirect back).
	cli := s.cfg.FindClient(clientID)
	if cli == nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_client", "unknown client_id")
		return
	}
	if !config.ClientAllowsRedirect(cli, redirectURI) {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_request", "redirect_uri not registered for this client")
		return
	}

	// From here on the redirect target is trusted, so protocol errors ARE
	// delivered back to the client — never a token, only an error.
	if !cli.AllowsResponseType(respType) {
		writeAuthorizeErr(w, r, constants.ResponseModeQuery, redirectURI, dsState,
			"unsupported_response_type", "response_type not enabled for this client")
		return
	}
	respMode, err := resolveResponseMode(cli, respType, q.Get("response_mode"))
	if err != nil {
		writeAuthorizeErr(w, r, constants.ResponseModeQuery, redirectURI, dsState,
			"invalid_request", err.Error())
		return
	}
	if scope == "" || !hasOpenIDScope(scope) {
		writeAuthorizeErr(w, r, respMode, redirectURI, dsState,
			"invalid_scope", "scope must contain 'openid'")
		return
	}
	// Without a nonce an implicit id_token cannot be bound to the login attempt
	// that asked for it, so a replayed token would be indistinguishable.
	if respType == constants.ResponseTypeIDToken && nonce == "" {
		writeAuthorizeErr(w, r, respMode, redirectURI, dsState,
			"invalid_request", "nonce is required for response_type="+constants.ResponseTypeIDToken)
		return
	}

	stateToken, err := s.state.encode(stateClaims{
		ClientID:     clientID,
		RedirectURI:  redirectURI,
		Downstream:   dsState,
		Nonce:        nonce,
		Scope:        scope,
		ResponseType: respType,
		ResponseMode: respMode,
	})
	if err != nil {
		slog.Error("authorize: encode state", "err", err)
		writeAuthorizeErr(w, r, respMode, redirectURI, dsState,
			"server_error", "failed to encode state")
		return
	}

	feishuURL := s.feishu.AuthorizeURL(s.cfg.Feishu.RedirectURI, stateToken, "")
	http.Redirect(w, r, feishuURL, http.StatusFound)
}

// resolveResponseMode picks the mode the response will be delivered in, and
// rejects any explicitly requested mode this service does not implement for
// that response type. `fragment` is intentionally absent: a fragment is never
// sent to the relying party's server, so it cannot complete a login here.
func resolveResponseMode(cli *config.Client, respType, requested string) (string, error) {
	want := constants.ResponseModeQuery
	if respType == constants.ResponseTypeIDToken {
		want = cli.ResponseMode
	}
	if requested != "" && requested != want {
		return "", fmt.Errorf("response_mode %q is not supported for response_type=%s (expected %q)",
			requested, respType, want)
	}
	return want, nil
}

// writeAuthorizeErr delivers an authorization error using the negotiated
// response mode so the client parses it the same way it would a success.
func writeAuthorizeErr(w http.ResponseWriter, r *http.Request, mode, redirectURI, state, code, desc string) {
	if mode != constants.ResponseModeFormPost {
		redirectErr(w, r, redirectURI, state, code, desc)
		return
	}
	fields := []formPostField{
		{Name: "error", Value: code},
		{Name: "error_description", Value: desc},
	}
	if state != "" {
		fields = append(fields, formPostField{Name: "state", Value: state})
	}
	writeFormPost(w, redirectURI, fields)
}

func hasOpenIDScope(scope string) bool {
	for _, s := range splitScope(scope) {
		if s == constants.ScopeOpenID {
			return true
		}
	}
	return false
}

func splitScope(scope string) []string {
	var out []string
	var cur []byte
	for i := 0; i < len(scope); i++ {
		if scope[i] == ' ' || scope[i] == '\t' {
			if len(cur) > 0 {
				out = append(out, string(cur))
				cur = cur[:0]
			}
			continue
		}
		cur = append(cur, scope[i])
	}
	if len(cur) > 0 {
		out = append(out, string(cur))
	}
	return out
}

func redirectErr(w http.ResponseWriter, r *http.Request, redirectURI, state, code, desc string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		httputil.WriteError(w, http.StatusBadRequest, code, desc)
		return
	}
	q := u.Query()
	q.Set("error", code)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}
