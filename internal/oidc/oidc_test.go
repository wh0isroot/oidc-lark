package oidc

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/wh0isroot/oidc-lark/internal/config"
	"github.com/wh0isroot/oidc-lark/internal/constants"
	"github.com/wh0isroot/oidc-lark/internal/feishu"
	"github.com/wh0isroot/oidc-lark/internal/keys"
)

const (
	testIssuer      = "https://sso.example.test"
	testHMACSecret  = "0123456789abcdef0123456789abcdef0123456789abcdef"
	testFeishuCode  = "feishu-auth-code"
	giteaSecret     = "gitea-client-secret-placeholder"
	giteaRedirect   = "https://git.example.test/user/oauth2/Feishu/callback"
	tencentClientID = "tencent-user-sso"
	tencentRedirect = "https://cloud.example.test/sso/oidc/post?uin=EXAMPLE_UIN"
	testEmail       = "test.user@example.test"
	testUsername    = "test.user"
	testUnionID     = "on_union_abcdef"
)

// sharedKeys generates the 2048-bit RSA key once per test binary; regenerating
// it per test would dominate this package's runtime.
var (
	sharedKeysOnce sync.Once
	sharedKeys     *keys.Manager
	sharedKeysErr  error
)

func testKeys(t *testing.T) *keys.Manager {
	t.Helper()
	sharedKeysOnce.Do(func() {
		var dir string
		dir, sharedKeysErr = os.MkdirTemp("", "feishu-oidc-keys")
		if sharedKeysErr != nil {
			return
		}
		sharedKeys, sharedKeysErr = keys.Load(filepath.Join(dir, "rsa.pem"))
	})
	if sharedKeysErr != nil {
		t.Fatalf("keys.Load: %v", sharedKeysErr)
	}
	return sharedKeys
}

// stubFeishu answers the two Feishu endpoints this service calls so a whole
// login can be driven end to end without leaving the process.
type stubFeishu struct {
	userInfo map[string]any
}

func (s stubFeishu) RoundTrip(r *http.Request) (*http.Response, error) {
	var body string
	switch r.URL.String() {
	case constants.FeishuTokenURL:
		body = `{"code":0,"access_token":"stub-user-access-token","token_type":"Bearer","expires_in":7200}`
	case constants.FeishuUserInfoURL:
		data, err := json.Marshal(s.userInfo)
		if err != nil {
			return nil, err
		}
		body = `{"code":0,"msg":"success","data":` + string(data) + `}`
	default:
		return nil, fmt.Errorf("unexpected feishu call: %s", r.URL)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Request:    r,
	}, nil
}

func defaultUserInfo() map[string]any {
	return map[string]any{
		"name":             "测试用户",
		"en_name":          "测试用户-Test",
		"union_id":         testUnionID,
		"open_id":          "ou_open_abcdef",
		"enterprise_email": testEmail,
		"mobile":           "+10000000000",
		"avatar_url":       "https://feishu.example.test/avatar.png",
		"tenant_key":       "tenant-1",
	}
}

func newTestServer(t *testing.T, clients ...config.Client) *Server {
	t.Helper()
	return newTestServerWithUser(t, defaultUserInfo(), clients...)
}

func newTestServerWithUser(t *testing.T, userInfo map[string]any, clients ...config.Client) *Server {
	t.Helper()
	cfg := &config.Config{
		Server: config.ServerConfig{Addr: ":0", Issuer: testIssuer},
		Feishu: config.FeishuConfig{
			AppID:       "cli_test",
			AppSecret:   "feishu-app-secret-placeholder",
			RedirectURI: testIssuer + constants.PathCallback,
		},
		State:   config.StateConfig{HMACSecret: testHMACSecret},
		Clients: clients,
	}
	fc := feishu.New(cfg.Feishu.AppID, cfg.Feishu.AppSecret,
		feishu.WithHTTPClient(&http.Client{Transport: stubFeishu{userInfo: userInfo}}))
	s := NewServer(cfg, testKeys(t), fc)
	t.Cleanup(s.Close)
	return s
}

func giteaClient() config.Client {
	return config.Client{
		ID:           "gitea",
		Name:         "Gitea",
		Secret:       giteaSecret,
		RedirectURIs: []string{giteaRedirect},
	}
}

func tencentClient() config.Client {
	return config.Client{
		ID:            tencentClientID,
		Name:          "Tencent Cloud User SSO",
		RedirectURIs:  []string{tencentRedirect},
		ResponseTypes: []string{constants.ResponseTypeIDToken},
		ResponseMode:  constants.ResponseModeFormPost,
	}
}

func serve(s *Server, r *http.Request) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	s.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func authorize(s *Server, params map[string]string) *httptest.ResponseRecorder {
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	return serve(s, httptest.NewRequest(http.MethodGet, constants.PathAuthorize+"?"+q.Encode(), nil))
}

func implicitAuthorizeParams() map[string]string {
	return map[string]string{
		"response_type": constants.ResponseTypeIDToken,
		"response_mode": constants.ResponseModeFormPost,
		"client_id":     tencentClientID,
		"redirect_uri":  tencentRedirect,
		"scope":         "openid profile email",
		"state":         "tencent-state-123",
		"nonce":         "tencent-nonce-456",
	}
}

func codeAuthorizeParams() map[string]string {
	return map[string]string{
		"response_type": constants.ResponseTypeCode,
		"client_id":     "gitea",
		"redirect_uri":  giteaRedirect,
		"scope":         "openid profile email",
		"state":         "gitea-state-123",
		"nonce":         "gitea-nonce-456",
	}
}

// feishuState reads back the HMAC state this service minted, out of the Feishu
// authorize URL the browser was redirected to.
func feishuState(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != http.StatusFound {
		t.Fatalf("authorize status = %d, want %d (body %s)", w.Code, http.StatusFound, w.Body)
	}
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, constants.FeishuAuthorizeURL) {
		t.Fatalf("authorize did not redirect to Feishu: %q", loc)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse feishu redirect %q: %v", loc, err)
	}
	state := u.Query().Get("state")
	if state == "" {
		t.Fatalf("no state in feishu redirect %q", loc)
	}
	return state
}

func callback(s *Server, state string) *httptest.ResponseRecorder {
	q := url.Values{}
	q.Set("code", testFeishuCode)
	q.Set("state", state)
	return serve(s, httptest.NewRequest(http.MethodGet, constants.PathCallback+"?"+q.Encode(), nil))
}

var (
	formActionRe  = regexp.MustCompile(`<form[^>]*action="([^"]*)"`)
	hiddenFieldRe = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)
)

type parsedForm struct {
	Action string
	Fields map[string]string
}

// parseFormPost reads the auto-submit page the way a browser would: the form
// action is the POST target and each hidden input is a posted field. Values are
// HTML-unescaped because that is what a browser actually submits.
func parseFormPost(t *testing.T, body string) parsedForm {
	t.Helper()
	m := formActionRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no form action in body:\n%s", body)
	}
	out := parsedForm{Action: html.UnescapeString(m[1]), Fields: map[string]string{}}
	for _, f := range hiddenFieldRe.FindAllStringSubmatch(body, -1) {
		out.Fields[html.UnescapeString(f[1])] = html.UnescapeString(f[2])
	}
	return out
}

// verifyWithJWKS parses tok using only the public material published at
// /jwks.json, which is exactly what a relying party such as Tencent Cloud does.
func verifyWithJWKS(t *testing.T, s *Server, tok string) jwt.MapClaims {
	t.Helper()
	pub := publicKeyFromJWKS(t, s)
	claims := jwt.MapClaims{}
	parsed, err := jwt.ParseWithClaims(tok, claims, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != constants.JWTAlgorithm {
			return nil, fmt.Errorf("unexpected alg %q", token.Method.Alg())
		}
		return pub, nil
	})
	if err != nil {
		t.Fatalf("verify id_token against JWKS: %v", err)
	}
	if !parsed.Valid {
		t.Fatal("id_token reported invalid")
	}
	if kid, _ := parsed.Header["kid"].(string); kid != s.keys.KeyID {
		t.Fatalf("kid = %q, want %q", kid, s.keys.KeyID)
	}
	return claims
}

func publicKeyFromJWKS(t *testing.T, s *Server) *rsa.PublicKey {
	t.Helper()
	w := serve(s, httptest.NewRequest(http.MethodGet, constants.PathJWKS, nil))
	var doc keys.JWKS
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	if len(doc.Keys) != 1 {
		t.Fatalf("jwks keys = %d, want 1", len(doc.Keys))
	}
	n, err := base64.RawURLEncoding.DecodeString(doc.Keys[0].N)
	if err != nil {
		t.Fatalf("decode jwks n: %v", err)
	}
	e, err := base64.RawURLEncoding.DecodeString(doc.Keys[0].E)
	if err != nil {
		t.Fatalf("decode jwks e: %v", err)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
}

func claimString(t *testing.T, c jwt.MapClaims, key string) string {
	t.Helper()
	v, ok := c[key].(string)
	if !ok {
		t.Fatalf("claim %q missing or not a string: %#v", key, c[key])
	}
	return v
}
