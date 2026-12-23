package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/wh0isroot/oidc-lark/internal/constants"
)

// Scenario 1: an implicit client completes Feishu login and receives an
// auto-submitting form whose action is the exact registered redirect URI and
// whose hidden fields carry a non-empty id_token plus the original state.
func TestImplicitFormPostDeliversIDTokenAndState(t *testing.T) {
	s := newTestServer(t, giteaClient(), tencentClient())
	params := implicitAuthorizeParams()

	state := feishuState(t, authorize(s, params))
	w := callback(s, state)

	if w.Code != http.StatusOK {
		t.Fatalf("callback status = %d, want %d (body %s)", w.Code, http.StatusOK, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}

	form := parseFormPost(t, w.Body.String())
	if form.Action != tencentRedirect {
		t.Fatalf("form action = %q, want %q", form.Action, tencentRedirect)
	}
	if form.Fields["id_token"] == "" {
		t.Fatal("id_token field is empty")
	}
	if got := form.Fields["state"]; got != params["state"] {
		t.Fatalf("state = %q, want %q", got, params["state"])
	}
	if _, leaked := form.Fields["code"]; leaked {
		t.Fatal("implicit response must not carry an authorization code")
	}
}

// Scenario 2: the implicit ID Token verifies against the published JWKS and
// carries the claims Tencent Cloud CAM matches on.
func TestImplicitIDTokenClaimsVerifyAgainstJWKS(t *testing.T) {
	s := newTestServer(t, tencentClient())
	params := implicitAuthorizeParams()

	state := feishuState(t, authorize(s, params))
	form := parseFormPost(t, callback(s, state).Body.String())

	claims := verifyWithJWKS(t, s, form.Fields["id_token"])

	if got := claimString(t, claims, "iss"); got != testIssuer {
		t.Fatalf("iss = %q, want %q", got, testIssuer)
	}
	if got := claimString(t, claims, "sub"); got != testUnionID {
		t.Fatalf("sub = %q, want %q", got, testUnionID)
	}
	if got := claimString(t, claims, "nonce"); got != params["nonce"] {
		t.Fatalf("nonce = %q, want %q", got, params["nonce"])
	}
	if got := claimString(t, claims, "preferred_username"); got != testUsername {
		t.Fatalf("preferred_username = %q, want %q (email local-part)", got, testUsername)
	}
	if got := claimString(t, claims, "email"); got != testEmail {
		t.Fatalf("email = %q, want %q", got, testEmail)
	}

	aud, ok := claims["aud"].([]any)
	if !ok || len(aud) != 1 || aud[0] != tencentClientID {
		t.Fatalf("aud = %#v, want [%q]", claims["aud"], tencentClientID)
	}
	for _, key := range []string{"iat", "exp"} {
		if _, ok := claims[key].(float64); !ok {
			t.Fatalf("claim %q missing or not numeric: %#v", key, claims[key])
		}
	}
	if claims["exp"].(float64) <= claims["iat"].(float64) {
		t.Fatal("exp must be after iat")
	}
}

// Scenario 3: enabling implicit for one client leaves the authorization code
// flow of every other client byte-for-byte unchanged.
func TestAuthorizationCodeFlowRegression(t *testing.T) {
	s := newTestServer(t, giteaClient(), tencentClient())
	params := codeAuthorizeParams()

	state := feishuState(t, authorize(s, params))
	w := callback(s, state)

	if w.Code != http.StatusFound {
		t.Fatalf("callback status = %d, want %d (body %s)", w.Code, http.StatusFound, w.Body)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse callback redirect: %v", err)
	}
	if base := loc.Scheme + "://" + loc.Host + loc.Path; base != giteaRedirect {
		t.Fatalf("redirect base = %q, want %q", base, giteaRedirect)
	}
	if got := loc.Query().Get("state"); got != params["state"] {
		t.Fatalf("state = %q, want %q", got, params["state"])
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatal("no authorization code in redirect")
	}
	if strings.Contains(loc.RawQuery, "id_token") {
		t.Fatal("code flow must not put an id_token in the redirect")
	}

	tok := exchangeCode(t, s, code, giteaRedirect, "gitea", giteaSecret, http.StatusOK)
	if tok["token_type"] != "Bearer" {
		t.Fatalf("token_type = %v, want Bearer", tok["token_type"])
	}
	idToken, _ := tok["id_token"].(string)
	if idToken == "" {
		t.Fatal("no id_token in token response")
	}
	claims := verifyWithJWKS(t, s, idToken)
	if got := claimString(t, claims, "nonce"); got != params["nonce"] {
		t.Fatalf("nonce = %q, want %q", got, params["nonce"])
	}
	if got := claimString(t, claims, "preferred_username"); got != testUsername {
		t.Fatalf("preferred_username = %q, want %q", got, testUsername)
	}

	// The code is one-time use, exactly as before.
	exchangeCode(t, s, code, giteaRedirect, "gitea", giteaSecret, http.StatusBadRequest)
}

func TestTokenEndpointStillRejectsBadClientSecret(t *testing.T) {
	s := newTestServer(t, giteaClient())
	state := feishuState(t, authorize(s, codeAuthorizeParams()))
	loc, err := url.Parse(callback(s, state).Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse callback redirect: %v", err)
	}
	code := loc.Query().Get("code")

	exchangeCode(t, s, code, giteaRedirect, "gitea", "wrong-secret", http.StatusUnauthorized)
}

// Scenario 4 and FR-5: every rejected authorization must stop before a token
// exists, and an unverified redirect target must not even be redirected to.
func TestImplicitRejections(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(map[string]string)
		wantStatus int
		wantError  string
	}{
		{
			name:       "unregistered redirect uri",
			mutate:     func(p map[string]string) { p["redirect_uri"] = "https://evil.example.test/collect" },
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_request",
		},
		{
			name:       "unknown client",
			mutate:     func(p map[string]string) { p["client_id"] = "not-registered" },
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_client",
		},
		{
			name:       "empty nonce",
			mutate:     func(p map[string]string) { delete(p, "nonce") },
			wantStatus: http.StatusOK,
			wantError:  "invalid_request",
		},
		{
			name:       "scope without openid",
			mutate:     func(p map[string]string) { p["scope"] = "profile email" },
			wantStatus: http.StatusOK,
			wantError:  "invalid_scope",
		},
		{
			name:       "unsupported response mode",
			mutate:     func(p map[string]string) { p["response_mode"] = "fragment" },
			wantStatus: http.StatusFound,
			wantError:  "invalid_request",
		},
		{
			name:       "response type not enabled for client",
			mutate:     func(p map[string]string) { p["response_type"] = constants.ResponseTypeCode },
			wantStatus: http.StatusFound,
			wantError:  "unsupported_response_type",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t, tencentClient())
			params := implicitAuthorizeParams()
			tc.mutate(params)

			w := authorize(s, params)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", w.Code, tc.wantStatus, w.Body)
			}
			assertNoTokenAnywhere(t, w)

			body := w.Body.String()
			loc := w.Header().Get("Location")
			if !strings.Contains(body, tc.wantError) && !strings.Contains(loc, tc.wantError) {
				t.Fatalf("error %q not reported; body=%s location=%s", tc.wantError, body, loc)
			}
			if strings.Contains(loc, "evil.example.test") {
				t.Fatal("must not redirect to an unregistered redirect_uri")
			}
		})
	}
}

// A client that never opted into implicit must keep rejecting id_token, which
// is what stops Gitea or Headscale from silently becoming implicit clients.
func TestCodeOnlyClientRejectsIDTokenRequest(t *testing.T) {
	s := newTestServer(t, giteaClient())
	w := authorize(s, map[string]string{
		"response_type": constants.ResponseTypeIDToken,
		"response_mode": constants.ResponseModeFormPost,
		"client_id":     "gitea",
		"redirect_uri":  giteaRedirect,
		"scope":         "openid",
		"state":         "s",
		"nonce":         "n",
	})
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusFound)
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "unsupported_response_type") {
		t.Fatalf("expected unsupported_response_type, got %q", loc)
	}
	if strings.HasPrefix(loc, constants.FeishuAuthorizeURL) {
		t.Fatal("must not start a Feishu login for a disallowed response_type")
	}
	assertNoTokenAnywhere(t, w)
}

// A tampered state must not complete a login, since the state is the only thing
// binding the Feishu callback back to a validated client and redirect URI.
func TestCallbackRejectsTamperedState(t *testing.T) {
	s := newTestServer(t, tencentClient())
	state := feishuState(t, authorize(s, implicitAuthorizeParams()))

	w := callback(s, state[:len(state)-2]+"xx")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
	assertNoTokenAnywhere(t, w)
}

// assertNoTokenAnywhere fails if a rejected authorization still carried a
// token: either as a delivered id_token field or as a raw JWT ("eyJ" is the
// base64url prefix of every RS256 header this service signs).
func assertNoTokenAnywhere(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	haystack := w.Body.String() + "\n" + w.Header().Get("Location")
	for _, needle := range []string{`name="id_token"`, "id_token=", "eyJ"} {
		if strings.Contains(haystack, needle) {
			t.Fatalf("response leaked %q: %s", needle, haystack)
		}
	}
}

func exchangeCode(t *testing.T, s *Server, code, redirectURI, clientID, secret string, wantStatus int) map[string]any {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", constants.GrantTypeAuthorizationCode)
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("client_secret", secret)

	r := httptest.NewRequest(http.MethodPost, constants.PathToken, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := serve(s, r)

	if w.Code != wantStatus {
		t.Fatalf("token status = %d, want %d (body %s)", w.Code, wantStatus, w.Body)
	}
	out := map[string]any{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	return out
}
