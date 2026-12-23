// Package oidc implements the six OIDC endpoints exposed by this service.
// See docs/architecture.md for the flow and internal/constants for all
// magic values (paths, TTLs, scopes).
package oidc

import (
	"net/http"

	"github.com/wh0isroot/oidc-lark/internal/config"
	"github.com/wh0isroot/oidc-lark/internal/constants"
	"github.com/wh0isroot/oidc-lark/internal/feishu"
	"github.com/wh0isroot/oidc-lark/internal/keys"
)

// Server wires config, keys, Feishu client, and stateless helpers together.
type Server struct {
	cfg    *config.Config
	keys   *keys.Manager
	feishu *feishu.Client
	state  *stateCodec
	codes  *codeStore
}

func NewServer(cfg *config.Config, km *keys.Manager, fc *feishu.Client) *Server {
	return &Server{
		cfg:    cfg,
		keys:   km,
		feishu: fc,
		state:  newStateCodec(cfg.State.HMACSecret),
		codes:  newCodeStore(),
	}
}

// Close releases background resources.
func (s *Server) Close() { s.codes.Close() }

// Register wires all endpoints onto mux.
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+constants.PathDiscovery, s.handleDiscovery)
	mux.HandleFunc("GET "+constants.PathJWKS, s.handleJWKS)
	mux.HandleFunc("GET "+constants.PathAuthorize, s.handleAuthorize)
	mux.HandleFunc("GET "+constants.PathCallback, s.handleFeishuCallback)
	mux.HandleFunc("POST "+constants.PathToken, s.handleToken)
	mux.HandleFunc("GET "+constants.PathUserinfo, s.handleUserinfo)
	mux.HandleFunc("POST "+constants.PathUserinfo, s.handleUserinfo) // OIDC allows POST too
	mux.HandleFunc("GET "+constants.PathHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
}
