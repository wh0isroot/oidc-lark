package oidc

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/wh0isroot/oidc-lark/internal/constants"
	"github.com/wh0isroot/oidc-lark/internal/httputil"
)

// formPostField is one hidden input of the auto-submitting form.
type formPostField struct {
	Name  string
	Value string
}

type formPostPage struct {
	Title       string
	Action      string
	ScriptNonce string
	Fields      []formPostField
}

// formPostTemplate implements OAuth 2.0 Form Post Response Mode. html/template
// contextual escaping is what keeps the action URL and every field value from
// breaking out of their attribute — never switch this to text/template or
// string concatenation, since these values carry an ID token.
var formPostTemplate = template.Must(template.New("form_post").Parse(
	`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>{{.Title}}</title></head>
<body>
<form id="response" method="post" action="{{.Action}}">
{{- range .Fields}}
<input type="hidden" name="{{.Name}}" value="{{.Value}}">
{{- end}}
<noscript><button type="submit">Continue</button></noscript>
</form>
<script nonce="{{.ScriptNonce}}">document.getElementById("response").submit();</script>
</body>
</html>
`))

// writeFormPost renders the auto-submitting form that POSTs fields to action.
// action MUST already have been validated against the client's registered
// redirect URIs: this function is the point where a token leaves the service.
func writeFormPost(w http.ResponseWriter, action string, fields []formPostField) {
	nonce, err := scriptNonce()
	if err != nil {
		slog.Error("form_post: nonce", "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "server_error", "failed to render response")
		return
	}

	var buf bytes.Buffer
	page := formPostPage{
		Title:       constants.FormPostTitle,
		Action:      action,
		ScriptNonce: nonce,
		Fields:      fields,
	}
	if err := formPostTemplate.Execute(&buf, page); err != nil {
		slog.Error("form_post: render", "err", err)
		httputil.WriteError(w, http.StatusInternalServerError, "server_error", "failed to render response")
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", formPostCSP(nonce, action))
	w.WriteHeader(http.StatusOK)
	if _, err := buf.WriteTo(w); err != nil {
		slog.Error("form_post: write", "err", err)
	}
}

// formPostCSP allows exactly one inline script (by nonce) and exactly one form
// target (the client's own origin). A CSP source expression carries no query
// string, so the origin is used rather than the full redirect URI.
func formPostCSP(nonce, action string) string {
	csp := "default-src 'none'; base-uri 'none'; script-src 'nonce-" + nonce + "'"
	if u, err := url.Parse(action); err == nil && u.Scheme != "" && u.Host != "" {
		csp += "; form-action " + u.Scheme + "://" + u.Host
	}
	return csp
}

func scriptNonce() (string, error) {
	b := make([]byte, constants.FormPostNonceBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// URL-safe alphabet: a "+" or "/" would be HTML-escaped inside the script
	// tag and no longer match the raw nonce in the CSP header.
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// FormPostSkeleton renders the shared template at build time for the Worker.
// Only these predeclared fields can be populated by HTMLRewriter at runtime.
func FormPostSkeleton() (string, error) {
	var buf bytes.Buffer
	err := formPostTemplate.Execute(&buf, formPostPage{
		Title: constants.FormPostTitle,
		Fields: []formPostField{
			{Name: "id_token"}, {Name: "state"}, {Name: "error"}, {Name: "error_description"},
		},
	})
	return buf.String(), err
}
