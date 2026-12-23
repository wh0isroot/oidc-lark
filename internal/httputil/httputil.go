// Package httputil provides small HTTP helpers used across OIDC handlers.
package httputil

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

// OIDCError is the RFC 6749 / OIDC Core error response shape.
type OIDCError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// WriteJSON serializes v as JSON with the given status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("write json", "err", err)
	}
}

// WriteError writes a standard OIDC/OAuth2 error JSON body.
func WriteError(w http.ResponseWriter, status int, code, description string) {
	WriteJSON(w, status, OIDCError{Error: code, ErrorDescription: description})
}

// WriteBearerError writes an RFC 6750 WWW-Authenticate Bearer challenge alongside the JSON body.
func WriteBearerError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("WWW-Authenticate", `Bearer error="`+code+`", error_description="`+description+`"`)
	WriteError(w, status, code, description)
}
