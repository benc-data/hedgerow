// Command hedgerow-proxy is a field-level encryption proxy for PostgreSQL and
// MongoDB. It sits on the wire, encrypts configured fields with AES-256-GCM
// before they are stored, decrypts them for callers allowed to see them, and
// rewrites exact-match lookups to blind indexes. Applications keep their
// drivers and queries; only the connection string changes.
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
	"strings"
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
	hook, err := pol.Alerts.ResolveWebhookURL(os.Getenv)
	if err != nil {
		return err
	}
	if hook != "" {
		sinks = append(sinks, &alert.Webhook{URL: hook})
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
		warnPlaintext(log, "postgres", pol.Postgres.Listen, pol.TLS != nil, pol.Postgres.UpstreamTLS != nil, pol.Postgres.Upstream)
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
		warnPlaintext(log, "mongo", pol.Mongo.Listen, pol.TLS != nil, pol.Mongo.UpstreamTLS != nil, pol.Mongo.Upstream)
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

// warnPlaintext warns when a hop that leaves the machine has no TLS:
// authentication exchanges and field values would cross the network in the clear.
func warnPlaintext(log *slog.Logger, proto, listen string, clientTLS, upstreamTLS bool, upstream string) {
	if !clientTLS && !loopbackAddr(listen) {
		log.Warn("client connections are not encrypted: listen is not loopback and the policy has no tls section", "proxy", proto, "listen", listen)
	}
	if !upstreamTLS && !loopbackAddr(upstreamHost(upstream)) {
		log.Warn("upstream connections are not encrypted: set upstream_tls when the database is on another host", "proxy", proto)
	}
}

// loopbackAddr reports whether host[:port] names only the loopback interface.
// An empty host ("":6432) listens on every interface.
func loopbackAddr(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// upstreamHost returns host:port from an upstream address, which may be a
// mongodb:// URI.
func upstreamHost(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
		if at := strings.LastIndex(u, "@"); at >= 0 {
			u = u[at+1:]
		}
		if j := strings.IndexAny(u, "/?,"); j >= 0 {
			u = u[:j]
		}
	}
	return u
}
