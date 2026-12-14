// Package pg implements the PostgreSQL side of the proxy.
package pg

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"

	"github.com/benc-data/hedgerow/internal/netguard"
	"github.com/benc-data/hedgerow/internal/protect"
)

// Server accepts client connections and proxies each to the upstream
// database over its own connection.
type Server struct {
	eng      *protect.Engine
	an       *Analyzer
	cat      *Catalog
	upstream string
	log      *slog.Logger
	limits   netguard.Limits

	wg sync.WaitGroup
}

// NewServer wires a proxy server. The catalog must already be loaded.
func NewServer(eng *protect.Engine, cat *Catalog, upstream string) *Server {
	an := NewAnalyzer(eng.Policy, eng.Keys, cat.Columns)
	an.Dependents = cat.Dependents
	an.Generation = cat.Generation
	return &Server{
		eng:      eng,
		an:       an,
		cat:      cat,
		upstream: upstream,
		log:      eng.Log.With("proto", "postgres"),
		limits:   netguard.FromPolicy(eng.Policy.Limits),
	}
}

// Serve accepts connections on ln until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ln = netguard.Listen(ln, s.limits.MaxConns, s.log)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	s.log.Info("postgres proxy listening", "addr", ln.Addr().String(), "upstream", s.upstream, "mode", string(s.eng.Policy.Mode))
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}
			s.log.Error("accept failed", "err", err)
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer netguard.Recover(s.log, "postgres session", func() { _ = c.Close() })
			newSession(s, c).run()
		}()
	}
}
