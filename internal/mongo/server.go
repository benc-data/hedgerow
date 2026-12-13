// Package mongo implements the MongoDB side of the proxy.
package mongo

import (
	"context"
	"errors"
	"net"

	"github.com/fieldveil/fieldveil/internal/protect"
)

// Server is the MongoDB proxy (milestone M6).
type Server struct{}

// NewServer wires a MongoDB proxy server.
func NewServer(_ *protect.Engine, _ string) *Server { return &Server{} }

// Serve is not implemented yet.
func (s *Server) Serve(_ context.Context, ln net.Listener) error {
	_ = ln.Close()
	return errors.New("mongo proxy not implemented yet")
}
