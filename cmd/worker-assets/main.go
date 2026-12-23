// Command worker-assets exports the Go protocol constants and the html/template
// form skeleton. It does not read the local configuration or signing key.
package main

import (
	"encoding/json"
	"log"
	"os"

	c "github.com/wh0isroot/oidc-lark/internal/constants"
	"github.com/wh0isroot/oidc-lark/internal/oidc"
)

func main() {
	form, err := oidc.FormPostSkeleton()
	if err != nil {
		log.Fatal(err)
	}
	assets := map[string]any{
		"paths": map[string]string{
			"discovery": c.PathDiscovery, "jwks": c.PathJWKS,
			"authorize": c.PathAuthorize, "callback": c.PathCallback,
			"token": c.PathToken, "userinfo": c.PathUserinfo,
			"health": c.PathHealth, "ready": c.PathReady,
			"check": c.PathCheck, "checkCallback": c.PathCheckCallback,
		},
		"feishu": map[string]any{
			"authorize": c.FeishuAuthorizeURL, "token": c.FeishuTokenURL,
			"userinfo": c.FeishuUserInfoURL, "scopes": c.FeishuDefaultScopes,
			"phone": c.FeishuScopeUserPhone, "success": c.FeishuSuccessCode,
			"timeoutMs": c.FeishuRequestTimeout.Milliseconds(),
			"maxBytes":  c.MaxFeishuResponseBytes,
		},
		"ttl": map[string]any{
			"state": c.StateTTL.Seconds(), "code": c.AuthCodeTTL.Seconds(),
			"access": c.AccessTokenTTL.Seconds(), "id": c.IDTokenTTL.Seconds(),
		},
		"discovery": map[string]any{
			"response_types_supported":              c.SupportedResponseTypes,
			"response_modes_supported":              c.SupportedResponseModes,
			"grant_types_supported":                 c.SupportedGrantTypes,
			"subject_types_supported":               c.SupportedSubjectTypes,
			"id_token_signing_alg_values_supported": c.SupportedSigningAlgs,
			"scopes_supported":                      c.SupportedScopes,
			"claims_supported":                      c.SupportedClaims,
			"token_endpoint_auth_methods_supported": c.SupportedTokenEndpointAuth,
		},
		"alg": c.JWTAlgorithm, "kid": c.JWTKeyID, "keyBits": c.KeyBits,
		"cookiePrefix": c.LoginCookiePrefix, "form": form,
		"nonceBytes": c.FormPostNonceBytes, "codeBytes": c.AuthCodeBytes,
		"maxTokenBytes": c.MaxTokenRequestBytes,
		"checkId":       c.CheckClientID, "checkCookie": c.CheckCookiePrefix,
		"maxStateBytes": c.MaxStateCookieBytes,
		"scope": map[string]string{
			"openid": c.ScopeOpenID, "profile": c.ScopeProfile, "email": c.ScopeEmail, "phone": c.ScopePhone,
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(assets); err != nil {
		log.Fatal(err)
	}
}
