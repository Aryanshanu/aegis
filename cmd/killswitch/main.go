package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/killswitch"
	"github.com/Aryanshanu/aegis/internal/models"
	"github.com/redis/go-redis/v9"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	cfg := config.Load()
	if cfg.RedisAddr == "" {
		cfg.RedisAddr = "localhost:6379"
	}

	isolator := &killswitch.Isolator{
		Mode:       os.Getenv("AEGIS_ISOLATION_MODE"),
		DumpDir:    cfg.ForensicDumpDir,
		DockerHost: os.Getenv("DOCKER_HOST"),
		WebhookURL: os.Getenv("AEGIS_ISOLATION_WEBHOOK_URL"),
		Kube:       &killswitch.KubeConfig{Namespace: os.Getenv("AEGIS_AGENT_NAMESPACE")},
	}
	if isolator.Mode == "" {
		isolator.Mode = "lockfile"
	}

	rdb := redis.NewClient(&redis.Options{
		Addr:     cfg.RedisAddr,
		Password: cfg.RedisPassword,
	})
	defer rdb.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	for {
		if err := rdb.Ping(ctx).Err(); err == nil {
			break
		}
		slog.Warn("waiting for Redis connection for killswitch daemon", "addr", cfg.RedisAddr)
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}

	sub := rdb.Subscribe(ctx, killswitch.PubSubChannel)
	defer sub.Close()
	slog.Info("Aegis KillSwitch isolation daemon active",
		"channel", killswitch.PubSubChannel,
		"isolation_mode", isolator.Mode,
	)

	ch := sub.Channel()
	for {
		select {
		case <-ctx.Done():
			slog.Info("KillSwitch daemon exiting")
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			var ev models.KillSwitchEvent
			if err := json.Unmarshal([]byte(msg.Payload), &ev); err != nil {
				slog.Error("invalid killswitch event", "err", err)
				continue
			}
			actions, err := isolator.Isolate(ctx, ev, []byte(msg.Payload))
			if err != nil {
				slog.Error("isolation action failed", "agent_id", ev.AgentID, "err", err)
			}
			slog.Warn("AGENT ISOLATED BY KILLSWITCH",
				"agent_id", ev.AgentID,
				"dump_id", ev.DumpID,
				"reason", ev.Reason,
				"actions", actions,
			)
		}
	}
}
