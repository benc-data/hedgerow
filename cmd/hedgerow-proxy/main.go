// Command hedgerow-proxy sits between applications and PostgreSQL or
// MongoDB, encrypting configured fields.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/benc-data/hedgerow/internal/brand"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/benc-data/hedgerow/internal/access"
	"github.com/benc-data/hedgerow/internal/alert"
	"github.com/benc-data/hedgerow/internal/audit"
	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/keys"
	"github.com/benc-data/hedgerow/internal/mongo"
	"github.com/benc-data/hedgerow/internal/pg"
	"github.com/benc-data/hedgerow/internal/policy"
	"github.com/benc-data/hedgerow/internal/protect"
)

func main() {
	policyPath := flag.String("policy", brand.PolicyFile, "path to the policy file")
	logLevel := flag.String("log-level", "info", "debug, info, warn or error")
	flag.Parse()

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintln(os.Stderr, "invalid -log-level:", err)
		os.Exit(2)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if err := run(*policyPath, log); err != nil {
		log.Error(brand.Proxy+" stopped", "err", err)
		os.Exit(1)
	}
}

func run(policyPath string, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pol, err := policy.Load(policyPath)
	if err != nil {
		return err
	}
	provider, err := keys.FromPolicy(ctx, pol)
	if err != nil {
		return err
	}
	root, err := provider.RootKey(ctx)
	if err != nil {
		return err
	}
	if k, ok := provider.(*keys.AWSKMS); ok && k.TLS != nil {
		k.TLS.LogKMS(log)
	}
	ring, err := crypto.NewKeyring(root)
	for i := range root {
		root[i] = 0
	}
	if err != nil {
		return err
	}

	var sinks []alert.Sink
	if pol.Alerts.WebhookURL != "" {
		sinks = append(sinks, &alert.Webhook{URL: pol.Alerts.WebhookURL})
	}
	alerts := alert.NewDispatcher(log, sinks...)
	defer alerts.Close()

	aw, err := audit.Open(pol.Audit.Path)
	if err != nil {
		return err
	}
	defer func() { _ = aw.Close() }()
	if aw == nil {
		log.Warn("audit.path is empty; audit logging is disabled")
	}

	eng := &protect.Engine{Policy: pol, Keys: ring, Limiter: access.NewLimiter(), Alerts: alerts, Audit: aw, Log: log}
	if pol.Mode == policy.ModeObserve {
		log.Warn("mode is observe: statements are forwarded unchanged, so new writes to protected fields are stored as plaintext; switch to enforce once the observe log is clean")
	}
	log.Info("client limits", "max_connections", pol.Limits.MaxConnections, "handshake_timeout", pol.Limits.HandshakeTimeout.String(),
		"message_timeout", pol.Limits.MessageTimeout.String(), "idle_timeout", pol.Limits.IdleTimeout.String(), "max_message_bytes", pol.Limits.MaxMessageBytes)

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	if pol.Postgres != nil {
		dsn := os.Getenv(pol.Postgres.CatalogDSNEnv)
		if pol.Postgres.CatalogDSNEnv == "" || dsn == "" {
			return fmt.Errorf("postgres.catalog_dsn_env must name an environment variable holding the catalog DSN")
		}
		cat := pg.NewCatalog(pol, dsn, log)
		if err := loadWithRetry(ctx, log, "postgres catalog", cat.Load); err != nil {
			return err
		}
		go cat.Refresh(ctx, 5*time.Minute)
		ln, err := net.Listen("tcp", pol.Postgres.Listen)
		if err != nil {
			return err
		}
		srv, err := pg.NewServer(eng, cat, pol.Postgres.Upstream)
		if err != nil {
			return err
		}
		wg.Add(1)
		go func() { defer wg.Done(); errs <- srv.Serve(ctx, ln) }()
	}
	if pol.Mongo != nil {
		ln, err := net.Listen("tcp", pol.Mongo.Listen)
		if err != nil {
			return err
		}
		srv, err := mongo.NewServer(eng, pol.Mongo.Upstream)
		if err != nil {
			return err
		}
		wg.Add(1)
		go func() { defer wg.Done(); errs <- srv.Serve(ctx, ln) }()
	}

	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				log.Info("metrics", "pending_plaintext_values_served", eng.PendingPlaintext.Load(), "alerts_dropped", alerts.Dropped())
			}
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errs:
		if err != nil {
			stop()
			wg.Wait()
			return err
		}
	}
	wg.Wait()
	return nil
}

// loadWithRetry retries startup steps for up to a minute, since databases
// in a compose stack may still be starting.
func loadWithRetry(ctx context.Context, log *slog.Logger, what string, fn func(context.Context) error) error {
	deadline := time.Now().Add(time.Minute)
	for {
		err := fn(ctx)
		if err == nil {
			return nil
		}
		var netErr net.Error
		retryable := errors.As(err, &netErr) || isConnErr(err)
		if !retryable || time.Now().After(deadline) {
			return fmt.Errorf("%s: %w", what, err)
		}
		log.Info("waiting for database", "what", what)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func isConnErr(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) || errors.Is(err, syscall.ECONNREFUSED)
}
