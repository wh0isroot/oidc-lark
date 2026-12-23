package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wh0isroot/oidc-lark/internal/config"
	"github.com/wh0isroot/oidc-lark/internal/constants"
)

const liveConfig = `server:
  addr: ":8080"
  issuer: "https://oidc.example.com"
feishu:
  app_id: "cli_live"
  app_secret: "feishu-app-secret-value"
  redirect_uri: "https://oidc.example.com/feishu/callback"
keys:
  path: "/app/data/keys/rsa.pem"
state:
  # generated once at bootstrap
  hmac_secret: "0123456789abcdef0123456789abcdef0123456789abcdef"
clients:
  - id: "gitea"
    name: "Gitea"
    secret: "gitea-client-secret-value"
    redirect_uris:
      - "https://git.example.com/user/oauth2/Feishu/callback"
`

func tencentClient() config.Client {
	return config.Client{
		ID:            "tencent-user-sso",
		Name:          "Tencent Cloud User SSO",
		ResponseTypes: []string{constants.ResponseTypeIDToken},
		ResponseMode:  constants.ResponseModeFormPost,
		RedirectURIs:  []string{"https://cloud.tencent.com/sso/oidc/post?uin=EXAMPLE_UIN"},
	}
}

func TestUpsertClientAppendsPublicClientAndKeepsExistingSecrets(t *testing.T) {
	got, err := upsertClient([]byte(liveConfig), tencentClient())
	if err != nil {
		t.Fatalf("upsertClient: %v", err)
	}

	cfg, err := config.Parse(got)
	if err != nil {
		t.Fatalf("result does not load: %v", err)
	}
	if cfg.State.HMACSecret != "0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("state.hmac_secret was rewritten: %q", cfg.State.HMACSecret)
	}
	if cfg.Feishu.AppSecret != "feishu-app-secret-value" {
		t.Errorf("feishu.app_secret was rewritten: %q", cfg.Feishu.AppSecret)
	}
	if cfg.Keys.Path != "/app/data/keys/rsa.pem" {
		t.Errorf("keys.path was rewritten: %q", cfg.Keys.Path)
	}
	gitea := cfg.FindClient("gitea")
	if gitea == nil || gitea.Secret != "gitea-client-secret-value" {
		t.Fatalf("existing gitea client secret was not preserved: %+v", gitea)
	}
	if !gitea.AllowsResponseType(constants.ResponseTypeCode) {
		t.Error("existing gitea client lost the authorization code flow")
	}

	tencent := cfg.FindClient("tencent-user-sso")
	if tencent == nil {
		t.Fatal("tencent-user-sso was not added")
	}
	if tencent.Secret != "" {
		t.Errorf("public client must not carry a secret, got %q", tencent.Secret)
	}
	if !tencent.AllowsResponseType(constants.ResponseTypeIDToken) {
		t.Error("tencent-user-sso does not allow id_token")
	}
	if tencent.ResponseMode != constants.ResponseModeFormPost {
		t.Errorf("response_mode = %q, want form_post", tencent.ResponseMode)
	}
	if !config.ClientAllowsRedirect(tencent, "https://cloud.tencent.com/sso/oidc/post?uin=EXAMPLE_UIN") {
		t.Errorf("redirect URI not registered verbatim: %v", tencent.RedirectURIs)
	}
	if !strings.Contains(string(got), "# generated once at bootstrap") {
		t.Error("comments in the live document were dropped")
	}
}

func TestUpsertClientIsIdempotent(t *testing.T) {
	once, err := upsertClient([]byte(liveConfig), tencentClient())
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	twice, err := upsertClient(once, tencentClient())
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	if !bytes.Equal(once, twice) {
		t.Errorf("re-running the upsert changed the document:\n%s\n---\n%s", once, twice)
	}
}

func TestUpsertClientReplacesRedirectURIOfExistingClient(t *testing.T) {
	client := tencentClient()
	client.RedirectURIs = []string{"https://cloud.tencent.com/sso/oidc/post?uin=999"}

	once, err := upsertClient([]byte(liveConfig), tencentClient())
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	got, err := upsertClient(once, client)
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	cfg, err := config.Parse(got)
	if err != nil {
		t.Fatalf("result does not load: %v", err)
	}
	tencent := cfg.FindClient("tencent-user-sso")
	if len(tencent.RedirectURIs) != 1 || tencent.RedirectURIs[0] != "https://cloud.tencent.com/sso/oidc/post?uin=999" {
		t.Errorf("redirect URIs = %v, want the replacement only", tencent.RedirectURIs)
	}
	if n := strings.Count(string(got), "id: tencent-user-sso"); n != 1 {
		t.Errorf("client was duplicated instead of replaced (%d entries)", n)
	}
}

func TestUpsertClientRejectsConfigTheServerWouldNotLoad(t *testing.T) {
	client := tencentClient()
	client.ResponseMode = ""

	if _, err := upsertClient([]byte(liveConfig), client); err == nil {
		t.Fatal("expected id_token without form_post to be rejected")
	}
}

func TestUpsertClientRejectsDocumentWithoutClients(t *testing.T) {
	if _, err := upsertClient([]byte("server:\n  addr: \":8080\"\n"), tencentClient()); err == nil {
		t.Fatal("expected a config without a clients section to be rejected")
	}
}

func TestRunWritesResultToFile(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yaml")
	out := filepath.Join(dir, "next.yaml")
	if err := os.WriteFile(in, []byte(liveConfig), 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}

	err := run([]string{
		"upsert-client",
		"-in", in,
		"-out", out,
		"-id", "tencent-user-sso",
		"-name", "Tencent Cloud User SSO",
		"-response-types", constants.ResponseTypeIDToken,
		"-response-mode", constants.ResponseModeFormPost,
		"-redirect-uri", "https://cloud.tencent.com/sso/oidc/post?uin=EXAMPLE_UIN",
	}, bytes.NewReader(nil), &bytes.Buffer{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	written, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	cfg, err := config.Parse(written)
	if err != nil {
		t.Fatalf("written config does not load: %v", err)
	}
	if cfg.FindClient("tencent-user-sso") == nil {
		t.Error("tencent-user-sso missing from written config")
	}
}

func TestRunRequiresRedirectURI(t *testing.T) {
	err := run([]string{"upsert-client", "-id", "x"}, bytes.NewReader(nil), &bytes.Buffer{})
	if err == nil {
		t.Fatal("expected -redirect-uri to be required")
	}
}

func TestWorkerClientsPreserveAndValidate(t *testing.T) {
	current := []byte(`[{"id":"git","secret":"keep-me","redirect_uris":["https://git.example.test/cb"]}]`)
	got, err := upsertWorkerClient(current, tencentClient())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte(`"secret": "keep-me"`)) || bytes.Count(got, []byte(`"secret"`)) != 1 {
		t.Fatal("unexpected secret change")
	}
	again, err := upsertWorkerClient(got, tencentClient())
	if err != nil || !bytes.Equal(got, again) {
		t.Fatalf("repeat update not idempotent: %v", err)
	}
	bad := tencentClient()
	bad.ResponseMode = ""
	if _, err := upsertWorkerClient(got, bad); err == nil {
		t.Fatal("accepted implicit client without form_post")
	}
	for _, raw := range []string{`null`, `[{"id":"test","unknown":"value"}]`, `[] []`} {
		if _, err := upsertWorkerClient([]byte(raw), tencentClient()); err == nil {
			t.Error("unexpected input accepted")
		}
	}
}
