package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wh0isroot/oidc-lark/internal/constants"
)

const clientsHeader = `server:
  addr: ":8080"
  issuer: "https://sso.example.test"
feishu:
  app_id: "cli_test"
  app_secret: "feishu-app-secret-placeholder"
  redirect_uri: "https://sso.example.test/feishu/callback"
keys:
  path: "/app/data/keys/rsa.pem"
state:
  hmac_secret: "0123456789abcdef0123456789abcdef0123456789abcdef"
clients:
`

func loadYAML(t *testing.T, clientsBlock string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(clientsHeader+clientsBlock), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return Load(path)
}

// The YAML keys are the deployment contract: a typo here silently disables the
// implicit opt-in, so parsing is asserted through Load rather than by hand.
func TestLoadImplicitClient(t *testing.T) {
	cfg, err := loadYAML(t, `  - id: "tencent-user-sso"
    name: "Tencent Cloud User SSO"
    response_types: ["id_token"]
    response_mode: "form_post"
    redirect_uris:
      - "https://cloud.example.test/sso/oidc/post?uin=1"
`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cli := cfg.FindClient("tencent-user-sso")
	if cli == nil {
		t.Fatal("client not found")
	}
	if !cli.AllowsResponseType(constants.ResponseTypeIDToken) {
		t.Fatal("id_token not enabled")
	}
	if cli.AllowsResponseType(constants.ResponseTypeCode) {
		t.Fatal("code must not be enabled implicitly")
	}
	if cli.ResponseMode != constants.ResponseModeFormPost {
		t.Fatalf("response_mode = %q, want %q", cli.ResponseMode, constants.ResponseModeFormPost)
	}
}

// FR-6: a client written before implicit existed keeps code-only behaviour.
func TestLegacyClientDefaultsToCodeOnly(t *testing.T) {
	cfg, err := loadYAML(t, `  - id: "gitea"
    secret: "gitea-client-secret-placeholder"
    redirect_uris:
      - "https://git.example.test/user/oauth2/Feishu/callback"
`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cli := cfg.FindClient("gitea")
	if !cli.AllowsResponseType(constants.ResponseTypeCode) {
		t.Fatal("code must be the default response type")
	}
	if cli.AllowsResponseType(constants.ResponseTypeIDToken) {
		t.Fatal("id_token must never be enabled by default")
	}
}

func TestValidationRejectsMisconfiguredClients(t *testing.T) {
	tests := []struct {
		name        string
		block       string
		wantMessage string
	}{
		{
			name: "code client without secret",
			block: `  - id: "gitea"
    redirect_uris: ["https://git.example.test/cb"]
`,
			wantMessage: "secret is required",
		},
		{
			name: "implicit client carrying an unusable secret",
			block: `  - id: "tencent-user-sso"
    secret: "unused-secret"
    response_types: ["id_token"]
    response_mode: "form_post"
    redirect_uris: ["https://cloud.example.test/sso/oidc/post?uin=1"]
`,
			wantMessage: "secret must be empty",
		},
		{
			name: "implicit client without form_post",
			block: `  - id: "tencent-user-sso"
    response_types: ["id_token"]
    redirect_uris: ["https://cloud.example.test/sso/oidc/post?uin=1"]
`,
			wantMessage: "response_mode must be",
		},
		{
			name: "implicit client asking for fragment",
			block: `  - id: "tencent-user-sso"
    response_types: ["id_token"]
    response_mode: "fragment"
    redirect_uris: ["https://cloud.example.test/sso/oidc/post?uin=1"]
`,
			wantMessage: "response_mode must be",
		},
		{
			name: "unknown response type",
			block: `  - id: "weird"
    secret: "x"
    response_types: ["token"]
    redirect_uris: ["https://example.test/cb"]
`,
			wantMessage: "must be",
		},
		{
			name: "response_mode on a code-only client",
			block: `  - id: "gitea"
    secret: "gitea-client-secret-placeholder"
    response_mode: "form_post"
    redirect_uris: ["https://git.example.test/cb"]
`,
			wantMessage: "only meaningful with",
		},
		{
			name: "no redirect uris",
			block: `  - id: "tencent-user-sso"
    response_types: ["id_token"]
    response_mode: "form_post"
    redirect_uris: []
`,
			wantMessage: "redirect_uris must not be empty",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadYAML(t, tc.block)
			if err == nil {
				t.Fatal("expected a validation error")
			}
			if !strings.Contains(err.Error(), tc.wantMessage) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.wantMessage)
			}
		})
	}
}

// A client may serve both flows; the secret rule then follows the code flow.
func TestDualFlowClientIsAccepted(t *testing.T) {
	cfg, err := loadYAML(t, `  - id: "dual"
    secret: "dual-client-secret-placeholder"
    response_types: ["code", "id_token"]
    response_mode: "form_post"
    redirect_uris: ["https://dual.example.test/cb"]
`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cli := cfg.FindClient("dual")
	if !cli.AllowsResponseType(constants.ResponseTypeCode) || !cli.AllowsResponseType(constants.ResponseTypeIDToken) {
		t.Fatalf("both response types must be enabled: %#v", cli.ResponseTypes)
	}
}

func TestClientAllowsRedirectStaysExact(t *testing.T) {
	cli := &Client{RedirectURIs: []string{"https://cloud.example.test/sso/oidc/post?uin=1"}}
	for _, bad := range []string{
		"https://cloud.example.test/sso/oidc/post?uin=2",
		"https://cloud.example.test/sso/oidc/post",
		"https://cloud.example.test/sso/oidc/post?uin=1/",
		"https://Cloud.example.test/sso/oidc/post?uin=1",
	} {
		if ClientAllowsRedirect(cli, bad) {
			t.Fatalf("redirect %q must not match", bad)
		}
	}
	if !ClientAllowsRedirect(cli, "https://cloud.example.test/sso/oidc/post?uin=1") {
		t.Fatal("exact redirect must match")
	}
}
