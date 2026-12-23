// Package feishu is a thin OAuth 2.0 client for the Feishu (Lark) open platform.
//
// Response shape depends on the endpoint (verified against open.feishu.cn 2026):
//
//   - v2 /open-apis/authen/v2/oauth/token — flat OAuth2 with a top-level `code`
//     field for error signaling. Success: {"code":0,"access_token":"...",...}.
//     Request body MUST be application/json.
//   - v1 /open-apis/authen/v1/user_info — legacy envelope
//     {"code":0,"msg":"success","data":{...}}.
//
// Callers MUST NOT decode Feishu responses directly; use the helpers here.
package feishu

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/wh0isroot/oidc-lark/internal/constants"
)

// Client is safe for concurrent use.
type Client struct {
	appID     string
	appSecret string
	http      *http.Client
}

// Option customizes a Client at construction time.
type Option func(*Client)

// WithHTTPClient replaces the outbound HTTP client. Tests use it to serve
// canned Feishu payloads without reaching open.feishu.cn.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) { c.http = h }
}

func New(appID, appSecret string, opts ...Option) *Client {
	c := &Client{
		appID:     appID,
		appSecret: appSecret,
		http: &http.Client{
			Timeout: constants.FeishuRequestTimeout,
		},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// wrapped is the outer envelope of every Feishu Open API response.
type wrapped struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

// decodeWrapped reads body, verifies code==0, and unmarshals data into out.
// It is the ONLY entry point for decoding Feishu responses.
func decodeWrapped(body []byte, out any) error {
	var env wrapped
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("feishu: decode envelope: %w", err)
	}
	if env.Code != constants.FeishuSuccessCode {
		return fmt.Errorf("feishu: api error code=%d", env.Code)
	}
	if out == nil || len(env.Data) == 0 {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("feishu: decode data: %w", err)
	}
	return nil
}

// TokenResponse is the flat OAuth2 payload of POST /open-apis/authen/v2/oauth/token.
// `Code` at top level is Feishu's error signal (0 = success). On failure, the
// standard OAuth2 `error` / `error_description` fields are populated instead of
// the token fields.
type TokenResponse struct {
	Code             int    `json:"code"`
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`
	AccessToken      string `json:"access_token,omitempty"`
	RefreshToken     string `json:"refresh_token,omitempty"`
	ExpiresIn        int    `json:"expires_in,omitempty"`
	RefreshExpiresIn int    `json:"refresh_token_expires_in,omitempty"`
	Scope            string `json:"scope,omitempty"`
	TokenType        string `json:"token_type,omitempty"`
}

// UserInfo is the unwrapped payload of GET /open-apis/authen/v1/user_info.
// Field availability depends on requested scopes; see docs/feishu-mapping.md.
type UserInfo struct {
	Name            string `json:"name"`
	EnName          string `json:"en_name"`
	AvatarURL       string `json:"avatar_url"`
	AvatarThumb     string `json:"avatar_thumb"`
	AvatarMiddle    string `json:"avatar_middle"`
	AvatarBig       string `json:"avatar_big"`
	OpenID          string `json:"open_id"`
	UnionID         string `json:"union_id"`
	UserID          string `json:"user_id"`
	Email           string `json:"email"`
	EnterpriseEmail string `json:"enterprise_email"`
	Mobile          string `json:"mobile"`
	TenantKey       string `json:"tenant_key"`
	EmployeeNo      string `json:"employee_no"`
}

// AuthorizeURL builds the URL to redirect the end-user to for Feishu authorization.
// state MUST be a value we can verify on callback (HMAC-signed).
func (c *Client) AuthorizeURL(redirectURI, state, scope string) string {
	if scope == "" {
		scope = constants.FeishuDefaultScopes
	}
	q := url.Values{}
	q.Set("client_id", c.appID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", scope)
	q.Set("state", state)
	return constants.FeishuAuthorizeURL + "?" + q.Encode()
}

// ExchangeCode swaps an authorization code for a user access token.
//
// Endpoint: POST /open-apis/authen/v2/oauth/token
// Content-Type MUST be application/json (docs, not just RFC 6749).
// Response is flat OAuth2 with a top-level `code` int for error signaling.
func (c *Client) ExchangeCode(ctx context.Context, code, redirectURI string) (*TokenResponse, error) {
	reqBody := map[string]string{
		"grant_type":    "authorization_code",
		"client_id":     c.appID,
		"client_secret": c.appSecret,
		"code":          code,
		"redirect_uri":  redirectURI,
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, constants.FeishuTokenURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")

	raw, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("feishu: token exchange: %w", err)
	}
	var out TokenResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("feishu: token exchange decode: %w", err)
	}
	if out.Code != constants.FeishuSuccessCode {
		return nil, fmt.Errorf("feishu: token exchange error code=%d", out.Code)
	}
	if out.AccessToken == "" {
		return nil, fmt.Errorf("feishu: token exchange returned empty access_token")
	}
	return &out, nil
}

// UserInfoByAccessToken calls GET /open-apis/authen/v1/user_info with the user access token.
func (c *Client) UserInfoByAccessToken(ctx context.Context, accessToken string) (*UserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, constants.FeishuUserInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	body, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("feishu: user_info: %w", err)
	}
	var out UserInfo
	if err := decodeWrapped(body, &out); err != nil {
		return nil, err
	}
	if out.UnionID == "" {
		return nil, fmt.Errorf("feishu: user_info missing union_id (check app scopes)")
	}
	return &out, nil
}

func (c *Client) do(req *http.Request) ([]byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	// Feishu often returns HTTP 200 even on business errors; the wrapper's code
	// is the source of truth. Still surface non-2xx for genuine transport issues.
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("feishu: http %d", resp.StatusCode)
	}
	return body, nil
}
