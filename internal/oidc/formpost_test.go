package oidc

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// A redirect URI or state value must never be able to close the attribute it
// sits in and inject markup, because this page carries an ID token.
func TestFormPostEscapesHostileValues(t *testing.T) {
	hostileAction := `https://cloud.example.test/sso/oidc/post?uin=1"><script>alert(1)</script>`
	hostileState := `"><img src=x onerror=alert(1)>`

	w := httptest.NewRecorder()
	writeFormPost(w, hostileAction, []formPostField{
		{Name: "id_token", Value: "header.payload.signature"},
		{Name: "state", Value: hostileState},
	})

	body := w.Body.String()
	for _, injected := range []string{"<script>alert", "<img", `="x"`} {
		if strings.Contains(body, injected) {
			t.Fatalf("hostile input produced markup %q:\n%s", injected, body)
		}
	}
	if n := strings.Count(body, "<script"); n != 1 {
		t.Fatalf("script tag count = %d, want exactly the one auto-submit script:\n%s", n, body)
	}
	if strings.Count(body, `<input type="hidden"`) != 2 {
		t.Fatalf("hostile input changed the hidden field count:\n%s", body)
	}

	form := parseFormPost(t, body)
	if form.Fields["state"] != hostileState {
		t.Fatalf("state round-trip = %q, want %q", form.Fields["state"], hostileState)
	}
}

// The auto-submit script is inline, so it only runs if the CSP nonce in the
// header is the same one rendered on the tag.
func TestFormPostCSPNonceMatchesScriptTag(t *testing.T) {
	w := httptest.NewRecorder()
	writeFormPost(w, "https://cloud.example.test/sso/oidc/post?uin=1", []formPostField{
		{Name: "id_token", Value: "header.payload.signature"},
	})

	csp := w.Header().Get("Content-Security-Policy")
	m := regexp.MustCompile(`<script nonce="([^"]+)">`).FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatalf("no nonced script tag:\n%s", w.Body.String())
	}
	if !strings.Contains(csp, "'nonce-"+m[1]+"'") {
		t.Fatalf("CSP %q does not authorize script nonce %q", csp, m[1])
	}
	if !strings.Contains(csp, "form-action https://cloud.example.test") {
		t.Fatalf("CSP %q does not pin the form target", csp)
	}
}

func TestFormPostNonceIsFreshPerResponse(t *testing.T) {
	nonces := map[string]bool{}
	for range 8 {
		n, err := scriptNonce()
		if err != nil {
			t.Fatalf("scriptNonce: %v", err)
		}
		if nonces[n] {
			t.Fatalf("nonce %q reused", n)
		}
		nonces[n] = true
	}
}

func TestFormPostKeepsFieldOrderAndTarget(t *testing.T) {
	action := "https://cloud.example.test/sso/oidc/post?uin=EXAMPLE_UIN&lang=zh"
	w := httptest.NewRecorder()
	writeFormPost(w, action, []formPostField{
		{Name: "id_token", Value: "a.b.c"},
		{Name: "state", Value: "opaque-state"},
	})

	form := parseFormPost(t, w.Body.String())
	if form.Action != action {
		t.Fatalf("action = %q, want %q", form.Action, action)
	}
	if form.Fields["id_token"] != "a.b.c" || form.Fields["state"] != "opaque-state" {
		t.Fatalf("fields = %#v", form.Fields)
	}
	if !strings.Contains(w.Body.String(), `method="post"`) {
		t.Fatal("form must be submitted with POST")
	}
}
