package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/wh0isroot/oidc-lark/internal/constants"
)

func TestDiscoveryPublishesBothFlows(t *testing.T) {
	s := newTestServer(t, giteaClient(), tencentClient())
	w := serve(s, httptest.NewRequest(http.MethodGet, constants.PathDiscovery, nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}
	var doc struct {
		Issuer                 string   `json:"issuer"`
		AuthorizationEndpoint  string   `json:"authorization_endpoint"`
		TokenEndpoint          string   `json:"token_endpoint"`
		JwksURI                string   `json:"jwks_uri"`
		ResponseTypesSupported []string `json:"response_types_supported"`
		ResponseModesSupported []string `json:"response_modes_supported"`
		GrantTypesSupported    []string `json:"grant_types_supported"`
		TokenEndpointAuth      []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}

	if doc.Issuer != testIssuer {
		t.Fatalf("issuer = %q, want %q", doc.Issuer, testIssuer)
	}
	for _, want := range []string{constants.ResponseTypeCode, constants.ResponseTypeIDToken} {
		if !slices.Contains(doc.ResponseTypesSupported, want) {
			t.Fatalf("response_types_supported = %v, missing %q", doc.ResponseTypesSupported, want)
		}
	}
	for _, want := range []string{constants.ResponseModeQuery, constants.ResponseModeFormPost} {
		if !slices.Contains(doc.ResponseModesSupported, want) {
			t.Fatalf("response_modes_supported = %v, missing %q", doc.ResponseModesSupported, want)
		}
	}
	for _, want := range []string{constants.GrantTypeAuthorizationCode, constants.GrantTypeImplicit} {
		if !slices.Contains(doc.GrantTypesSupported, want) {
			t.Fatalf("grant_types_supported = %v, missing %q", doc.GrantTypesSupported, want)
		}
	}
	if slices.Contains(doc.ResponseModesSupported, "fragment") {
		t.Fatal("fragment is not implemented and must not be advertised")
	}
	if doc.TokenEndpoint != testIssuer+constants.PathToken {
		t.Fatalf("token_endpoint = %q, want %q", doc.TokenEndpoint, testIssuer+constants.PathToken)
	}
	if len(doc.TokenEndpointAuth) == 0 {
		t.Fatal("token endpoint auth methods must still be advertised")
	}
}
