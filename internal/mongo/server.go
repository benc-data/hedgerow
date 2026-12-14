// Package mongo implements the MongoDB side of the proxy: it parses OP_MSG
// commands, rewrites those that touch protected collections and decrypts
// cursor batches on the way back.
package mongo

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/benc-data/hedgerow/internal/netguard"
	"github.com/benc-data/hedgerow/internal/policy"
	"github.com/benc-data/hedgerow/internal/protect"
	"github.com/benc-data/hedgerow/internal/tlsconf"
)

// Server accepts client connections and proxies each over its own upstream
// connection.
type Server struct {
	eng       *protect.Engine
	upstream  string
	log       *slog.Logger
	rw        *rewriter
	colls     map[string]*collInfo
	protected protectedSet // protected collections by name and namespace
	limits    netguard.Limits
	tls       *tls.Config // client-facing; nil = plaintext
	upTLS     *tls.Config // to the database; nil = plaintext

	wg sync.WaitGroup
}

// NewServer wires a MongoDB proxy server.
func NewServer(eng *protect.Engine, upstream string) (*Server, error) {
	s := &Server{
		eng:       eng,
		upstream:  upstream,
		log:       eng.Log.With("proto", "mongo"),
		rw:        &rewriter{keys: eng.Keys},
		colls:     map[string]*collInfo{},
		protected: protectedNames(eng.Policy),
		limits:    netguard.FromPolicy(eng.Policy.Limits),
	}
	if eng.Policy.Mongo != nil {
		for ns, c := range eng.Policy.Mongo.Collections {
			s.colls[ns] = newCollInfo(ns, c)
		}
	}
	var err error
	if s.tls, err = tlsconf.Server(eng.Policy.TLS); err != nil {
		return nil, err
	}
	if eng.Policy.Mongo != nil {
		if s.upTLS, err = tlsconf.Upstream(eng.Policy.Mongo.UpstreamTLS, upstream); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// dialUpstream connects to the database, with TLS and full certificate
// verification when upstream_tls is configured.
func (s *Server) dialUpstream() (net.Conn, *tls.ConnectionState, error) {
	c, err := net.DialTimeout("tcp", s.upstream, 10*time.Second)
	if err != nil || s.upTLS == nil {
		return c, nil, err
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	tc := tls.Client(c, s.upTLS)
	if err := tc.HandshakeContext(context.Background()); err != nil {
		_ = c.Close()
		return nil, nil, fmt.Errorf("upstream tls: %w", err)
	}
	_ = c.SetDeadline(time.Time{})
	st := tc.ConnectionState()
	return tc, &st, nil
}

func (s *Server) info(db, coll string) *collInfo {
	if db == "" || coll == "" {
		return nil
	}
	return s.colls[db+"."+coll]
}

func (s *Server) enforce() bool { return s.eng.Policy.Mode == policy.ModeEnforce }

// Serve accepts connections on ln until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ln = netguard.Listen(ln, s.limits.MaxConns, s.log)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	s.log.Info("mongo proxy listening", "addr", ln.Addr().String(), "upstream", s.upstream, "mode", string(s.eng.Policy.Mode),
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
			defer netguard.Recover(s.log, "mongo session", func() { _ = c.Close() })
			newSession(s, c).run()
		}()
	}
}
