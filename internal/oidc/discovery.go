package oidc

import (
	"net/http"

	"github.com/wh0isroot/oidc-lark/internal/constants"
	"github.com/wh0isroot/oidc-lark/internal/httputil"
)

// discoveryDoc mirrors the shape required by OpenID Connect Discovery 1.0 §3.
// Only the fields Headscale/Gitea actually consume are populated.
type discoveryDoc struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
	JwksURI                           string   `json:"jwks_uri"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	ResponseModesSupported            []string `json:"response_modes_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	ClaimsSupported                   []string `json:"claims_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

func (s *Server) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	iss := s.cfg.Server.Issuer
	doc := discoveryDoc{
		Issuer:                            iss,
		AuthorizationEndpoint:             iss + constants.PathAuthorize,
		TokenEndpoint:                     iss + constants.PathToken,
		UserinfoEndpoint:                  iss + constants.PathUserinfo,
		JwksURI:                           iss + constants.PathJWKS,
		ResponseTypesSupported:            constants.SupportedResponseTypes,
		ResponseModesSupported:            constants.SupportedResponseModes,
		GrantTypesSupported:               constants.SupportedGrantTypes,
		SubjectTypesSupported:             constants.SupportedSubjectTypes,
		IDTokenSigningAlgValuesSupported:  constants.SupportedSigningAlgs,
		ScopesSupported:                   constants.SupportedScopes,
		ClaimsSupported:                   constants.SupportedClaims,
		TokenEndpointAuthMethodsSupported: constants.SupportedTokenEndpointAuth,
	}
	httputil.WriteJSON(w, http.StatusOK, doc)
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	httputil.WriteJSON(w, http.StatusOK, s.keys.JWKS())
}
