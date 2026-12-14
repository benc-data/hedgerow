// Package pg implements the PostgreSQL side of the proxy.
package pg

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/benc-data/hedgerow/internal/netguard"
	"github.com/benc-data/hedgerow/internal/protect"
	"github.com/benc-data/hedgerow/internal/tlsconf"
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
	tls      *tls.Config // client-facing; nil = plaintext
	upTLS    *tls.Config // to the database; nil = plaintext

	wg sync.WaitGroup
}

// NewServer wires a proxy server. The catalog must already be loaded.
func NewServer(eng *protect.Engine, cat *Catalog, upstream string) (*Server, error) {
	an := NewAnalyzer(eng.Policy, eng.Keys, cat.Columns)
	an.Dependents = cat.Dependents
	an.Generation = cat.Generation
	srvTLS, err := tlsconf.Server(eng.Policy.TLS)
	if err != nil {
		return nil, err
	}
	var upTLS *tls.Config
	if eng.Policy.Postgres != nil {
		if upTLS, err = tlsconf.Upstream(eng.Policy.Postgres.UpstreamTLS, upstream); err != nil {
			return nil, err
		}
	}
	return &Server{
		tls:      srvTLS,
		upTLS:    upTLS,
		eng:      eng,
		an:       an,
		cat:      cat,
		upstream: upstream,
		log:      eng.Log.With("proto", "postgres"),
		limits:   netguard.FromPolicy(eng.Policy.Limits),
	}, nil
}

// sslRequest is the 8-byte SSLRequest packet.
var sslRequest = []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}

// dialUpstream connects to the database, negotiating TLS with full
// certificate verification when upstream_tls is configured.
func (s *Server) dialUpstream(timeout time.Duration) (net.Conn, *tls.ConnectionState, error) {
	c, err := net.DialTimeout("tcp", s.upstream, timeout)
	if err != nil {
		return nil, nil, err
	}
	if s.upTLS == nil {
		return c, nil, nil
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(sslRequest); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	if b[0] != 'S' {
		_ = c.Close()
		return nil, nil, errors.New("upstream database refused TLS (is ssl enabled on the server?)")
	}
	tc := tls.Client(c, s.upTLS)
	if err := tc.HandshakeContext(context.Background()); err != nil {
		_ = c.Close()
		return nil, nil, fmt.Errorf("upstream tls: %w", err)
	}
	_ = c.SetDeadline(time.Time{})
	st := tc.ConnectionState()
	return tc, &st, nil
}

// Serve accepts connections on ln until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ln = netguard.Listen(ln, s.limits.MaxConns, s.log)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	s.log.Info("postgres proxy listening", "addr", ln.Addr().String(), "upstream", s.upstream, "mode", string(s.eng.Policy.Mode),
		"client_tls", s.tls != nil, "upstream_tls", s.upTLS != nil)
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
