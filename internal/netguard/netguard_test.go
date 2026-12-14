package netguard

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestListenerLimit(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := Listen(inner, 2, quietLog())
	defer ln.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c1, c2 := dial(), dial()
	s1, s2 := <-accepted, <-accepted
	if ln.Active() != 2 {
		t.Fatalf("active = %d", ln.Active())
	}
	// A third connection is closed by the proxy straight away.
	c3 := dial()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c3.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("over-limit connection not closed: %v", err)
	}
	// Closing one frees a slot; closing twice does not free two.
	_ = s1.Close()
	_ = s1.Close()
	if ln.Active() != 1 {
		t.Fatalf("active after close = %d", ln.Active())
	}
	c4 := dial()
	select {
	case s4 := <-accepted:
		_ = s4.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("slot not reusable")
	}
	for _, c := range []net.Conn{c1, c2, c3, c4, s2} {
		_ = c.Close()
	}
}

func TestReadBodyDoesNotTrustLength(t *testing.T) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := ReadBody(bytes.NewReader([]byte("only a few bytes")), 512<<20)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 1<<20 {
		t.Fatalf("allocated %d bytes for a 16-byte body announced as 512 MiB", grew)
	}
	big := bytes.Repeat([]byte("x"), 300_000)
	got, err := ReadBody(bytes.NewReader(big), len(big))
	if err != nil || !bytes.Equal(got, big) {
		t.Fatalf("large read: %v", err)
	}
	small, err := ReadBody(strings.NewReader("abc"), 3)
	if err != nil || string(small) != "abc" {
		t.Fatal("small read")
	}
}

func TestGuardMessageTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	g := &Guard{Conn: a, Limits: Limits{MessageTimeout: 50 * time.Millisecond}}
	g.InMessage()
	start := time.Now()
	_, err := a.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() || time.Since(start) > time.Second {
		t.Fatalf("stalled message did not time out: %v", err)
	}
	// AwaitMessage with no idle timeout clears the deadline.
	g.AwaitMessage()
	go func() { _, _ = b.Write([]byte("z")) }()
	if _, err := a.Read(make([]byte, 1)); err != nil {
		t.Fatalf("deadline not cleared: %v", err)
	}
	var nilGuard *Guard
	nilGuard.AwaitMessage()
	nilGuard.InMessage()
	if nilGuard.MaxMessage(7) != 7 {
		t.Fatal("nil guard limit")
	}
}

func TestGuardHandshake(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	g := &Guard{Conn: a, Limits: Limits{HandshakeTimeout: 50 * time.Millisecond, MessageTimeout: time.Hour, MaxMessage: 64 << 20}}
	g.Handshake()
	if g.MaxMessage(1<<30) != 1<<20 {
		t.Fatal("handshake messages not capped at 1 MiB")
	}
	// Per-message deadlines must not extend the handshake deadline.
	g.AwaitMessage()
	g.InMessage()
	if _, err := a.Read(make([]byte, 1)); err == nil {
		t.Fatal("handshake did not time out")
	}
	g.Done()
	if g.MaxMessage(1<<30) != 64<<20 {
		t.Fatal("limit after handshake")
	}
}

func TestRecover(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	cleaned := false
	func() {
		defer Recover(log, "test", func() { cleaned = true })
		panic("secret-value-123")
	}()
	if !cleaned {
		t.Fatal("cleanup not called")
	}
	if strings.Contains(buf.String(), "secret-value-123") || !strings.Contains(buf.String(), "panic recovered") {
		t.Fatalf("log: %s", buf.String())
	}
}

func TestMain(m *testing.M) { os.Exit(m.Run()) }

// TestGuardWriteDeadline: a client that stops reading makes writes fail
// after MessageTimeout instead of blocking the session forever.
func TestGuardWriteDeadline(t *testing.T) {
	a, b := net.Pipe() // writes block until the other end reads; b never does
	defer a.Close()
	defer b.Close()
	g := &Guard{Conn: a, Limits: Limits{MessageTimeout: 100 * time.Millisecond}}
	start := time.Now()
	_, err := g.Writer(a).Write(make([]byte, 1024))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("got %v, want a timeout", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("write blocked for %v", el)
	}
	if w := (&Guard{Conn: a}).Writer(a); w != io.Writer(a) {
		t.Fatal("no timeout should return the connection itself")
	}
}
