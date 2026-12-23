package oidc

import (
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/wh0isroot/oidc-lark/internal/constants"
	"github.com/wh0isroot/oidc-lark/internal/httputil"
)

// handleFeishuCallback receives Feishu's redirect after the user consents there.
//
// Query params from Feishu:
//
//	code   authorization code to exchange for an access token
//	state  the HMAC-signed token we minted in /authorize
//
// Flow:
//  1. verify state → recover downstream client_id/redirect_uri/state/nonce
//  2. exchange Feishu code for access_token (flat v2 response)
//  3. call Feishu user_info (unwrap `data`)
//  4. mint a fresh local auth code, remember claims in codeStore
//  5. 302 to downstream redirect_uri?code=<local>&state=<downstream>
func (s *Server) handleFeishuCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		httputil.WriteError(w, http.StatusBadRequest, "feishu_error", e+": "+q.Get("error_description"))
		return
	}
	code := q.Get("code")
	stateTok := q.Get("state")
	if code == "" || stateTok == "" {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_request", "missing code or state")
		return
	}

	st, err := s.state.decode(stateTok)
	if err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_state", err.Error())
		return
	}

	ctx := r.Context()
	tok, err := s.feishu.ExchangeCode(ctx, code, s.cfg.Feishu.RedirectURI)
	if err != nil {
		slog.Error("callback: exchange", "err", err)
		s.redirectDownstreamErr(w, r, st, "server_error", "feishu token exchange failed")
		return
	}
	ui, err := s.feishu.UserInfoByAccessToken(ctx, tok.AccessToken)
	if err != nil {
		slog.Error("callback: user_info", "err", err)
		s.redirectDownstreamErr(w, r, st, "server_error", "feishu user_info failed")
		return
	}

	slog.Info("feishu user_info fields (presence only, no PII values logged)",
		"client_id", st.ClientID,
		"has_union_id", ui.UnionID != "",
		"has_open_id", ui.OpenID != "",
		"has_user_id", ui.UserID != "",
		"has_name", ui.Name != "",
		"has_en_name", ui.EnName != "",
		"has_email", ui.Email != "",
		"has_enterprise_email", ui.EnterpriseEmail != "",
		"has_mobile", ui.Mobile != "",
		"has_avatar_url", ui.AvatarURL != "",
	)

	claims := fromFeishu(ui)
	slog.Info("issued claims (presence only)",
		"client_id", st.ClientID,
		"has_name", claims.Name != "",
		"has_preferred_username", claims.PreferredUsername != "",
		"has_email", claims.Email != "",
		"email_verified", claims.EmailVerified,
		"has_picture", claims.Picture != "",
		"has_phone_number", claims.PhoneNumber != "",
	)

	if st.ResponseType == constants.ResponseTypeIDToken {
		s.completeImplicit(w, r, st, claims)
		return
	}

	localCode := s.codes.mint(codeEntry{
		ClientID:    st.ClientID,
		RedirectURI: st.RedirectURI,
		Nonce:       st.Nonce,
		Scope:       st.Scope,
		Claims:      claims,
	})

	// Redirect back to downstream with our own code.
	dst, err := url.Parse(st.RedirectURI)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "server_error", "bad stored redirect_uri")
		return
	}
	dq := dst.Query()
	dq.Set("code", localCode)
	if st.Downstream != "" {
		dq.Set("state", st.Downstream)
	}
	dst.RawQuery = dq.Encode()
	http.Redirect(w, r, dst.String(), http.StatusFound)
}

// completeImplicit finishes an OIDC implicit login: it signs the id_token and
// hands it to the client through the response mode negotiated at /authorize.
// No authorization code is minted, so /token is never involved and the token
// never travels as a URL parameter.
func (s *Server) completeImplicit(w http.ResponseWriter, r *http.Request, st *stateClaims, claims idClaims) {
	idTok, err := s.signJWT(claims, st.ClientID, time.Now(), constants.IDTokenTTL, st.Nonce)
	if err != nil {
		slog.Error("callback: sign implicit id_token", "err", err)
		s.redirectDownstreamErr(w, r, st, "server_error", "sign id_token")
		return
	}
	fields := []formPostField{{Name: "id_token", Value: idTok}}
	if st.Downstream != "" {
		fields = append(fields, formPostField{Name: "state", Value: st.Downstream})
	}
	writeFormPost(w, st.RedirectURI, fields)
}

func (s *Server) redirectDownstreamErr(w http.ResponseWriter, r *http.Request, st *stateClaims, code, desc string) {
	if st == nil || st.RedirectURI == "" {
		httputil.WriteError(w, http.StatusBadGateway, code, desc)
		return
	}
	writeAuthorizeErr(w, r, st.ResponseMode, st.RedirectURI, st.Downstream, code, desc)
}
