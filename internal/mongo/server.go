// Package mongo implements the MongoDB side of the proxy: it parses OP_MSG
// commands, rewrites those that touch protected collections and decrypts
// cursor batches on the way back.
package mongo

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"

	"github.com/benc-data/hedgerow/internal/netguard"
	"github.com/benc-data/hedgerow/internal/policy"
	"github.com/benc-data/hedgerow/internal/protect"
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

	wg sync.WaitGroup
}

// NewServer wires a MongoDB proxy server.
func NewServer(eng *protect.Engine, upstream string) *Server {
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
	return s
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
	s.log.Info("mongo proxy listening", "addr", ln.Addr().String(), "upstream", s.upstream, "mode", string(s.eng.Policy.Mode))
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
