// Package constants centralizes all magic values used across the service:
// external URLs, path prefixes, TTLs, JWT parameters, scope strings.
// Business code MUST NOT hardcode these values — always import from here.
package constants

import "time"

// Feishu OAuth 2.0 endpoints (current as of 2026).
// Docs:
//
//	authorize: https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/reference/authen-v1/authorize/get
//	token:     https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/authentication-management/access-token/get-user-access-token
//	user_info: https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/reference/authen-v1/user_info/get
const (
	FeishuAuthorizeURL = "https://accounts.feishu.cn/open-apis/authen/v1/authorize"
	FeishuTokenURL     = "https://open.feishu.cn/open-apis/authen/v2/oauth/token"
	FeishuUserInfoURL  = "https://open.feishu.cn/open-apis/authen/v1/user_info"
)

// Feishu scope strings.
// The user_info endpoint itself requires no scope; individual fields do:
//
//	name / en_name / avatar / open_id / union_id → contact:user.base:readonly
//	email (personal, user-entered)               → contact:user.email:readonly
//	enterprise_email (IT-managed corporate mail) → contact:user.employee:readonly
//	mobile                                       → contact:user.phone:readonly
//	union_id                                     → always returned in-tenant
const (
	FeishuScopeUserBase     = "contact:user.base:readonly"
	FeishuScopeUserEmail    = "contact:user.email:readonly"
	FeishuScopeUserEmployee = "contact:user.employee:readonly"
	FeishuScopeUserPhone    = "contact:user.phone:readonly"

	// FeishuDefaultScopes is the space-separated scope list requested at /authorize
	// when the downstream client does not send an explicit scope parameter.
	// We request enterprise_email (via ...employee:readonly) so downstream OIDC
	// clients that hard-require a verified email (e.g. Gitea with
	// ENABLE_AUTO_REGISTRATION + ACCOUNT_LINKING=auto) can auto-provision users.
	FeishuDefaultScopes = FeishuScopeUserBase + " " + FeishuScopeUserEmail + " " + FeishuScopeUserEmployee
)

// FeishuSuccessCode is the value of the top-level `code` field in a successful
// wrapped response ({"code":0,"msg":"success","data":{...}}).
const FeishuSuccessCode = 0

// OIDC endpoint paths exposed by this service.
const (
	PathDiscovery = "/.well-known/openid-configuration"
	PathJWKS      = "/jwks.json"
	PathAuthorize = "/authorize"
	PathCallback  = "/feishu/callback"
	PathToken     = "/token"
	PathUserinfo  = "/userinfo"
	PathHealth    = "/healthz"
)

// TTLs. All durations that gate protocol correctness live here so docs
// (docs/architecture.md) can reference them by name instead of literal seconds.
const (
	// AuthCodeTTL: OIDC spec recommends ≤ 10 min; we use 5 min.
	AuthCodeTTL = 5 * time.Minute

	// StateTTL: max time between /authorize and Feishu callback returning.
	StateTTL = 10 * time.Minute

	// AccessTokenTTL: how long the JWT access_token is valid.
	AccessTokenTTL = 1 * time.Hour

	// IDTokenTTL: how long the id_token is valid.
	IDTokenTTL = 1 * time.Hour

	// CodeSweepInterval: how often the in-memory code store purges expired entries.
	CodeSweepInterval = 30 * time.Second
)

// JWT signing parameters.
const (
	JWTAlgorithm = "RS256"
	JWTKeyID     = "feishu-oidc-key-1"
)

// Filesystem defaults for the RSA signing key.
const (
	DefaultKeyPath = "data/keys/rsa.pem"
	KeyFileMode    = 0o600
	KeyDirMode     = 0o700
	KeyBits        = 2048
)

// OIDC response types this service can serve.
//
// ResponseTypeCode is the authorization code flow used by Headscale / Gitea.
// ResponseTypeIDToken is the implicit flow required by Tencent Cloud CAM user
// SSO, whose CreateUserOIDCConfig API hardcodes ResponseType=id_token.
// Implicit is opt-in per client (config.Client.ResponseTypes) — a client that
// does not list it keeps rejecting response_type=id_token.
const (
	ResponseTypeCode    = "code"
	ResponseTypeIDToken = "id_token"
)

// OIDC response modes this service can serve.
//
// ResponseModeQuery is the implicit default for the code flow: the result is
// appended to the redirect URI query string on a 302.
// ResponseModeFormPost (OAuth 2.0 Form Post Response Mode) delivers the result
// as an auto-submitting HTML form POST. It is the only mode allowed with
// ResponseTypeIDToken here: `fragment` is deliberately unimplemented because a
// fragment never reaches the server side of the relying party.
const (
	ResponseModeQuery    = "query"
	ResponseModeFormPost = "form_post"
)

// OAuth 2.0 grant types advertised in the discovery document.
const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeImplicit          = "implicit"
)

const (
	FormPostTitle      = "Submitting login response…"
	FormPostNonceBytes = 16
)

// OIDC capabilities advertised in the discovery document.
var (
	SupportedResponseTypes = []string{ResponseTypeCode, ResponseTypeIDToken}
	SupportedResponseModes = []string{ResponseModeQuery, ResponseModeFormPost}
	SupportedGrantTypes    = []string{GrantTypeAuthorizationCode, GrantTypeImplicit}
	SupportedSubjectTypes  = []string{"public"}
	SupportedSigningAlgs   = []string{JWTAlgorithm}
	SupportedScopes        = []string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopePhone}
	SupportedClaims        = []string{
		"sub", "name", "preferred_username", "email", "email_verified",
		"picture", "phone_number", "iss", "aud", "exp", "iat", "nonce",
	}
	SupportedTokenEndpointAuth = []string{"client_secret_post", "client_secret_basic"}
)

// Shared limits, scopes and Worker-specific routes and cookie names.
const (
	PathReady              = "/readyz"
	PathCheck              = "/check"
	PathCheckCallback      = "/check/callback"
	CheckClientID          = "oidc-lark-check"
	CheckCookiePrefix      = "__Host-check-"
	MaxStateCookieBytes    = 3800
	ScopeOpenID            = "openid"
	ScopeProfile           = "profile"
	ScopeEmail             = "email"
	ScopePhone             = "phone"
	LoginCookiePrefix      = "__Host-oidc-"
	FeishuRequestTimeout   = 15 * time.Second
	MaxTokenRequestBytes   = 16 << 10
	MaxFeishuResponseBytes = 64 << 10
	AuthCodeBytes          = 32
)
