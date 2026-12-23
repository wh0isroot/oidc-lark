// Command feishu-oidc bridges Feishu OAuth 2.0 into a standard OIDC provider.
// See AGENTS.md for design and docs/architecture.md for the flow.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wh0isroot/oidc-lark/internal/config"
	"github.com/wh0isroot/oidc-lark/internal/feishu"
	"github.com/wh0isroot/oidc-lark/internal/keys"
	"github.com/wh0isroot/oidc-lark/internal/oidc"
)

func main() {
	var configPath string
	flag.StringVar(&configPath, "config", "configs/config.yaml", "path to YAML config")
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := config.Load(configPath)
	if err != nil {
		slog.Error("config load", "err", err, "path", configPath)
		os.Exit(2)
	}

	km, err := keys.Load(cfg.Keys.Path)
	if err != nil {
		slog.Error("keys load", "err", err)
		os.Exit(2)
	}

	fc := feishu.New(cfg.Feishu.AppID, cfg.Feishu.AppSecret)

	srv := oidc.NewServer(cfg, km, fc)
	defer srv.Close()

	mux := http.NewServeMux()
	srv.Register(mux)

	httpSrv := &http.Server{
		Addr:              cfg.Server.Addr,
		Handler:           logMiddleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		slog.Info("http: listening", "addr", cfg.Server.Addr, "issuer", cfg.Server.Issuer, "clients", len(cfg.Clients))
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("http: serve", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	slog.Info("http: shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		slog.Error("http: shutdown", "err", err)
	}
}

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rr := &recordingWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(rr, r)
		slog.Info("http",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rr.status,
			"dur_ms", time.Since(start).Milliseconds(),
			"remote", r.RemoteAddr,
		)
	})
}

type recordingWriter struct {
	http.ResponseWriter
	status int
}

func (r *recordingWriter) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}
