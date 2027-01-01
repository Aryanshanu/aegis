package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Aryanshanu/aegis/internal/audit"
	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/gateway"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg := config.Load()
	if err := cfg.Validate(); err != nil {
		slog.Error("refusing to start with insecure configuration", "err", err)
		os.Exit(1)
	}
	if err := audit.CheckKeyEnv(); err != nil {
		slog.Error("refusing to start with an unusable audit key", "err", err)
		os.Exit(1)
	}
	if cfg.DevMode {
		slog.Warn("AEGIS_DEV_MODE=true: control plane is unauthenticated, CORS is open and the default JWT secret is accepted. Never use this in production.")
	}
	srv := gateway.NewServer(cfg)
	defer srv.Close()

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	go func() {
		slog.Info("Aegis Zero-Trust Gateway listening",
			"version", version,
			"addr", cfg.ListenAddr,
			"opa_url", cfg.OPAURL,
			"redis_addr", cfg.RedisAddr,
		)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("gateway server error", "err", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
	slog.Info("Aegis Gateway shut down cleanly")
}
