package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hacdias/webdav/webdav-authguard/api"
	"github.com/hacdias/webdav/webdav-authguard/guard"
	"github.com/hacdias/webdav/webdav-authguard/notify"
	"github.com/hacdias/webdav/webdav-authguard/store"
	"go.uber.org/zap"
)

var version = "untracked"

func main() {
	configPath := flag.String("config", "", "path to config file")
	showVersion := flag.Bool("version", false, "show version")
	flag.Parse()

	if *showVersion {
		fmt.Println("webdav-authguard version:", version)
		os.Exit(0)
	}

	cfg, err := ParseConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse config: %v\n", err)
		os.Exit(1)
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "validate config: %v\n", err)
		os.Exit(1)
	}

	logger, err := zap.NewProduction()
	if err != nil {
		fmt.Fprintf(os.Stderr, "create logger: %v\n", err)
		os.Exit(1)
	}
	defer logger.Sync()
	zap.ReplaceGlobals(logger)

	var s store.Store
	switch cfg.Store.Type {
	case "json":
		s = store.NewJSONStore(cfg.Store.Path)
	default:
		s = store.NewMemoryStore()
	}

	if _, err := s.Load(); err != nil {
		logger.Fatal("load store", zap.Error(err))
	}

	if jsonStore, ok := s.(*store.JSONStore); ok {
		jsonStore.StartAutosave(cfg.Store.AutosaveInterval)
	}
	defer s.Close()

	whitelist, err := guard.ParseWhitelist(cfg.Whitelist)
	if err != nil {
		logger.Fatal("parse whitelist", zap.Error(err))
	}

	g := guard.NewGuard(s, whitelist, cfg.Window.Duration, cfg.Window.MaxFailures, cfg.Window.MaxTrackedIPs, cfg.Ban.Duration)

	var notifiers []notify.Notifier
	if cfg.Notify.Webhook.Enabled {
		notifiers = append(notifiers, notify.NewWebhookNotifier(
			cfg.Notify.Webhook.Enabled,
			cfg.Notify.Webhook.URL,
			cfg.Notify.Webhook.Method,
			cfg.Notify.Webhook.Headers,
		))
	}
	if cfg.Notify.Email.Enabled {
		notifiers = append(notifiers, notify.NewEmailNotifier(
			cfg.Notify.Email.Enabled,
			cfg.Notify.Email.SMTPHost,
			cfg.Notify.Email.SMTPPort,
			cfg.Notify.Email.SMTPUser,
			cfg.Notify.Email.SMTPPass,
			cfg.Notify.Email.From,
			cfg.Notify.Email.To,
			cfg.Notify.Email.Subject,
			cfg.Notify.Email.UseTLS,
			cfg.Notify.Email.UseStartTLS,
			cfg.Notify.Email.InsecureSkipVerify,
		))
	}
	multiNotifier := notify.NewMultiNotifier(notifiers...)

	srv := api.NewServer(g, multiNotifier, logger, api.Options{
		CheckPath:      cfg.Check.Path,
		FailPath:       cfg.Fail.Path,
		IPParam:        cfg.Fail.IPParam,
		TrustedHeaders: cfg.Check.TrustedHeaders,
		BlockStatus:    cfg.Check.BlockStatus,
		BlockMessage:   cfg.Check.BlockMessage,
		APIEnabled:     cfg.API.Enabled,
		APIPrefix:      cfg.API.Prefix,
		APISecret:      cfg.API.Secret,
		TrustedProxies: cfg.TrustedProxies,
		RateLimit: api.RateLimitOptions{
			Enabled: cfg.Check.RateLimit.Enabled,
			Window:  cfg.Check.RateLimit.Window,
			MaxReqs: cfg.Check.RateLimit.MaxReqs,
			MaxIPs:  cfg.Check.RateLimit.MaxIPs,
		},
	})

	httpServer := &http.Server{
		Addr:         cfg.Listen,
		Handler:      srv,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		logger.Info("starting server", zap.String("addr", cfg.Listen))
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatal("server error", zap.Error(err))
		}
	}()

	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				g.Cleanup()
			case <-ctx.Done():
				return
			}
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Info("shutting down server")
	cancel()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("server shutdown error", zap.Error(err))
	}

	logger.Info("server stopped")
}
