// Package netguard protects the proxies' client listeners: a connection
// limit, read deadlines for the handshake, idle periods and partly received
// messages, size-capped incremental reads, and panic recovery.
package netguard

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/benc-data/hedgerow/internal/policy"
)

// Limits configures client-facing protections.
type Limits struct {
	MaxConns         int           // concurrent client connections per listener; 0 = unlimited
	HandshakeTimeout time.Duration // startup and authentication must finish within this
	MessageTimeout   time.Duration // a started message must arrive in full within this
	IdleTimeout      time.Duration // close clients idle this long between messages; 0 = never
	MaxMessage       int           // largest client message in bytes
}

// Defaults returns the built-in limits.
func Defaults() Limits {
	return Limits{
		MaxConns:         1000,
		HandshakeTimeout: 30 * time.Second,
		MessageTimeout:   30 * time.Second,
		MaxMessage:       64 << 20,
	}
}

// ErrTooLarge reports a message over the size limit.
var ErrTooLarge = errors.New("protocol message too large")

// Listener caps concurrent connections. When the cap is reached, new
// connections are accepted and closed at once, so clients fail fast
// instead of queueing in the kernel backlog.
type Listener struct {
	net.Listener
	max    int64
	active atomic.Int64
	log    *slog.Logger
	warned atomic.Int64 // unix seconds of the last "limit reached" log
}

// Listen wraps ln. max <= 0 means unlimited.
func Listen(ln net.Listener, max int, log *slog.Logger) *Listener {
	return &Listener{Listener: ln, max: int64(max), log: log}
}

// Active returns the number of open connections.
func (l *Listener) Active() int64 { return l.active.Load() }

// Accept implements net.Listener.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.max > 0 && l.active.Load() >= l.max {
			_ = c.Close()
			now := time.Now().Unix()
			if last := l.warned.Load(); now-last >= 10 && l.warned.CompareAndSwap(last, now) {
				l.log.Warn("connection limit reached; refusing new connections", "max_conns", l.max)
			}
			continue
		}
		l.active.Add(1)
		return &trackedConn{Conn: c, l: l}, nil
	}
}

type trackedConn struct {
	net.Conn
	l    *Listener
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { c.l.active.Add(-1) })
	return c.Conn.Close()
}

// Guard sets read deadlines on a client connection around protocol
// messages. A nil Guard does nothing (used for upstream connections).
type Guard struct {
	Conn   net.Conn
	Limits Limits

	handshake bool
}

// handshakeMaxMessage bounds messages before authentication completes.
const handshakeMaxMessage = 1 << 20

// FromPolicy converts the policy's limits section.
func FromPolicy(l policy.Limits) Limits {
	return Limits{
		MaxConns:         l.MaxConnections,
		HandshakeTimeout: l.HandshakeTimeout,
		MessageTimeout:   l.MessageTimeout,
		IdleTimeout:      l.IdleTimeout,
		MaxMessage:       l.MaxMessageBytes,
	}
}

// AwaitMessage is called before reading the next message header: the idle
// deadline applies, or none.
func (g *Guard) AwaitMessage() {
	if g == nil || g.handshake {
		return
	}
	var t time.Time
	if g.Limits.IdleTimeout > 0 {
		t = time.Now().Add(g.Limits.IdleTimeout)
	}
	_ = g.Conn.SetReadDeadline(t)
}

// InMessage is called once a header has been read: the rest must follow
// within MessageTimeout.
func (g *Guard) InMessage() {
	if g == nil || g.handshake || g.Limits.MessageTimeout <= 0 {
		return
	}
	_ = g.Conn.SetReadDeadline(time.Now().Add(g.Limits.MessageTimeout))
}

// Handshake sets the deadline for the whole startup and authentication
// phase; call Done when it ends.
func (g *Guard) Handshake() {
	if g == nil {
		return
	}
	g.handshake = true
	if g.Limits.HandshakeTimeout <= 0 {
		return
	}
	_ = g.Conn.SetReadDeadline(time.Now().Add(g.Limits.HandshakeTimeout))
}

// Done clears the handshake deadline.
func (g *Guard) Done() {
	if g == nil {
		return
	}
	g.handshake = false
	g.AwaitMessage()
}

// Writer returns a writer to c that bounds each write by MessageTimeout, so
// a client that stops reading cannot hold its session, and the upstream
// connection behind it, open forever. With no timeout it returns c.
func (g *Guard) Writer(c net.Conn) io.Writer {
	if g == nil || g.Limits.MessageTimeout <= 0 {
		return c
	}
	return &deadlineWriter{c: c, d: g.Limits.MessageTimeout}
}

type deadlineWriter struct {
	c net.Conn
	d time.Duration
}

func (w *deadlineWriter) Write(p []byte) (int, error) {
	if err := w.c.SetWriteDeadline(time.Now().Add(w.d)); err != nil {
		return 0, err
	}
	return w.c.Write(p)
}

// MaxMessage returns the client message size limit, or fallback for a nil
// Guard.
func (g *Guard) MaxMessage(fallback int) int {
	if g == nil {
		return fallback
	}
	m := g.Limits.MaxMessage
	if m <= 0 {
		m = fallback
	}
	if g.handshake {
		m = min(m, handshakeMaxMessage)
	}
	return m
}

// ReadBody reads exactly n bytes, growing the buffer as data arrives
// rather than trusting n up front, so a client that announces a large
// message and sends nothing cannot make the proxy allocate it.
func ReadBody(r io.Reader, n int) ([]byte, error) {
	const chunk = 64 << 10
	if n <= chunk {
		b := make([]byte, n)
		_, err := io.ReadFull(r, b)
		return b, err
	}
	buf := make([]byte, 0, chunk)
	for len(buf) < n {
		want := min(n-len(buf), max(chunk, len(buf))) // at most double each step
		if cap(buf)-len(buf) < want {
			nb := make([]byte, len(buf), len(buf)+want)
			copy(nb, buf)
			buf = nb
		}
		m, err := io.ReadFull(r, buf[len(buf):len(buf)+want])
		buf = buf[:len(buf)+m]
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	return buf, nil
}

// Recover is deferred at the top of a connection goroutine. On a panic it
// logs that one happened (never the panic value, which could hold data)
// and calls cleanup, so one bad connection cannot take down the proxy.
func Recover(log *slog.Logger, where string, cleanup func()) {
	if r := recover(); r != nil {
		log.Error("panic recovered; connection closed", "where", where, "panic_type", fmt.Sprintf("%T", r))
		if cleanup != nil {
			cleanup()
		}
	}
}
