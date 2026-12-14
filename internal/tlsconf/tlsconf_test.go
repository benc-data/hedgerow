package tlsconf

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/benc-data/hedgerow/internal/policy"
	"github.com/benc-data/hedgerow/internal/tlsconf/tlstest"
)

// handshake runs a TLS handshake between a server using srv and a client
// using cli over loopback TCP, and returns the client's view of it.
func handshake(t *testing.T, srv, cli *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	errc := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		errc <- tls.Server(c, srv).HandshakeContext(context.Background())
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	c := tls.Client(raw, cli)
	cerr := c.HandshakeContext(context.Background())
	if cerr != nil {
		_ = raw.Close()
		<-errc
		return tls.ConnectionState{}, cerr
	}
	st := c.ConnectionState()
	return st, <-errc
}

func setup(t *testing.T, requirePQ bool) (*tls.Config, *tls.Config) {
	t.Helper()
	f, err := tlstest.Write(t.TempDir(), "proxy.test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Server(&policy.TLS{CertFile: f.Cert, KeyFile: f.Key, RequirePostQuantum: requirePQ})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := Upstream(&policy.UpstreamTLS{CAFile: f.CA}, "proxy.test:5432")
	if err != nil {
		t.Fatal(err)
	}
	return srv, cli
}

func TestDefaultsNegotiateX25519MLKEM768(t *testing.T) {
	srv, cli := setup(t, false)
	st, err := handshake(t, srv, cli)
	if err != nil {
		t.Fatal(err)
	}
	if st.CurveID != tls.X25519MLKEM768 || st.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated %s over %s", st.CurveID, tls.VersionName(st.Version))
	}
	// A classical-only client still connects when post-quantum is not
	// required.
	classic := cli.Clone()
	classic.CurvePreferences = []tls.CurveID{tls.X25519}
	if st, err := handshake(t, srv, classic); err != nil || st.CurveID != tls.X25519 {
		t.Fatalf("classical client: %v %s", err, st.CurveID)
	}
}

func TestRequirePostQuantum(t *testing.T) {
	srv, cli := setup(t, true)
	if st, err := handshake(t, srv, cli); err != nil || !IsPostQuantum(st.CurveID) {
		t.Fatalf("post-quantum client: %v %s", err, st.CurveID)
	}
	for name, mod := range map[string]func(*tls.Config){
		"classical groups": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} },
		"tls 1.2 only":     func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
	} {
		c := cli.Clone()
		mod(c)
		if st, err := handshake(t, srv, c); err == nil {
			t.Errorf("%s: handshake succeeded with %s", name, st.CurveID)
		}
	}
	// Each hybrid group on its own is accepted.
	for _, g := range PostQuantumGroups {
		c := cli.Clone()
		c.CurvePreferences = []tls.CurveID{g}
		if st, err := handshake(t, srv, c); err != nil || st.CurveID != g {
			t.Errorf("%s: %v %s", g, err, st.CurveID)
		}
	}
}

func TestUpstreamVerifies(t *testing.T) {
	srv, _ := setup(t, false)
	// Wrong CA: verification fails.
	other, _ := tlstest.Write(t.TempDir(), "proxy.test")
	cli, _ := Upstream(&policy.UpstreamTLS{CAFile: other.CA}, "proxy.test:5432")
	if _, err := handshake(t, srv, cli); err == nil {
		t.Fatal("certificate from an unknown CA accepted")
	}
	// Wrong name: verification fails.
	f, _ := tlstest.Write(t.TempDir(), "proxy.test")
	srv2, _ := Server(&policy.TLS{CertFile: f.Cert, KeyFile: f.Key})
	cli2, _ := Upstream(&policy.UpstreamTLS{CAFile: f.CA, ServerName: "db.other"}, "x:1")
	if _, err := handshake(t, srv2, cli2); err == nil {
		t.Fatal("certificate for another name accepted")
	}
	if c, _ := Upstream(nil, "x:1"); c != nil {
		t.Fatal("nil policy should give nil config")
	}
	if _, err := Upstream(&policy.UpstreamTLS{CAFile: f.Cert + ".missing"}, "x:1"); err == nil {
		t.Fatal("missing CA file accepted")
	}
}

func TestServerErrorsNameFilesOnly(t *testing.T) {
	f, _ := tlstest.Write(t.TempDir(), "x")
	keyPEM, _ := io.ReadAll(must(t, f.Key))
	// Certificate and key that do not match.
	g, _ := tlstest.Write(t.TempDir(), "x")
	_, err := Server(&policy.TLS{CertFile: f.Cert, KeyFile: g.Key})
	if err == nil {
		t.Fatal("mismatched key accepted")
	}
	if strings.Contains(err.Error(), "PRIVATE KEY") || bytes.Contains([]byte(err.Error()), keyPEM[30:60]) {
		t.Fatalf("key material in error: %v", err)
	}
	if c, err := Server(nil); c != nil || err != nil {
		t.Fatal("nil policy")
	}
}

func TestRecordingClientLogsGroup(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer ts.Close()
	rc := &RecordingClient{Client: ts.Client()}
	req, _ := http.NewRequest(http.MethodGet, ts.URL, nil)
	resp, err := rc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	var buf bytes.Buffer
	rc.LogKMS(slog.New(slog.NewTextHandler(&buf, nil)))
	if !strings.Contains(buf.String(), "tls_group=X25519MLKEM768") || !strings.Contains(buf.String(), "post_quantum=true") {
		t.Fatalf("log: %s", buf.String())
	}
	buf.Reset()
	(&RecordingClient{}).LogKMS(slog.New(slog.NewTextHandler(&buf, nil)))
	if !strings.Contains(buf.String(), "did not use TLS") {
		t.Fatalf("log: %s", buf.String())
	}
}

func must(t *testing.T, path string) io.Reader {
	t.Helper()
	b, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}

var readFile = func(p string) ([]byte, error) { return os.ReadFile(p) }
