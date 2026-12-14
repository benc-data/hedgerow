// Package tlsconf builds the proxy's TLS configurations and describes
// negotiated connections for logging. Key exchange is left at Go's
// defaults, which offer the hybrid post-quantum X25519MLKEM768 first, unless
// the policy requires post-quantum key exchange.
package tlsconf

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"

	"github.com/benc-data/hedgerow/internal/policy"
)

// PostQuantumGroups are the hybrid post-quantum key exchanges Go supports.
var PostQuantumGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// IsPostQuantum reports whether id is a hybrid post-quantum key exchange.
func IsPostQuantum(id tls.CurveID) bool {
	for _, g := range PostQuantumGroups {
		if id == g {
			return true
		}
	}
	return false
}

// Server returns the client-facing configuration, or nil when the policy
// has no tls section.
func Server(t *policy.TLS) (*tls.Config, error) {
	if t == nil {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
	if err != nil {
		// crypto/tls errors name files and problems, never key contents.
		return nil, fmt.Errorf("tls: load certificate %s and key %s: %w", t.CertFile, t.KeyFile, err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if t.RequirePostQuantum {
		// Hybrid groups exist only in TLS 1.3. A client that offers no
		// post-quantum group fails the handshake.
		cfg.MinVersion = tls.VersionTLS13
		cfg.CurvePreferences = PostQuantumGroups
	}
	return cfg, nil
}

// Upstream returns the configuration for connecting to a database at addr
// (host:port), or nil when upstream TLS is not configured. Certificates are
// fully verified against ca_file, or the system roots.
func Upstream(u *policy.UpstreamTLS, addr string) (*tls.Config, error) {
	if u == nil {
		return nil, nil
	}
	name := u.ServerName
	if name == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("upstream %s: %w", addr, err)
		}
		name = host
	}
	cfg := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
	if u.CAFile != "" {
		pem, err := os.ReadFile(u.CAFile)
		if err != nil {
			return nil, fmt.Errorf("upstream tls: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("upstream tls: no certificates in %s", u.CAFile)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// Attrs returns log attributes for a negotiated connection: TLS version,
// key-exchange group and whether it is post-quantum. Never key material.
func Attrs(cs tls.ConnectionState) []any {
	return []any{
		"tls_version", tls.VersionName(cs.Version),
		"tls_group", cs.CurveID.String(),
		"post_quantum", IsPostQuantum(cs.CurveID),
	}
}

// RecordingClient is an HTTP client for the AWS SDK that remembers the TLS
// state of the first HTTPS response, so the proxy can log how it reached
// KMS.
type RecordingClient struct {
	Client *http.Client

	once  sync.Once
	mu    sync.Mutex
	state *tls.ConnectionState
}

// Do implements the AWS SDK's HTTPClient interface.
func (r *RecordingClient) Do(req *http.Request) (*http.Response, error) {
	c := r.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err == nil && resp.TLS != nil {
		r.once.Do(func() {
			st := *resp.TLS
			r.mu.Lock()
			r.state = &st
			r.mu.Unlock()
		})
	}
	return resp, err
}

// State returns the recorded connection state, or nil (no request yet, or
// plain HTTP as with LocalStack).
func (r *RecordingClient) State() *tls.ConnectionState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// LogKMS logs how the KMS client connected.
func (r *RecordingClient) LogKMS(log *slog.Logger) {
	st := r.State()
	if st == nil {
		log.Warn("aws kms: connection did not use TLS (custom endpoint?)")
		return
	}
	attrs := Attrs(*st)
	if IsPostQuantum(st.CurveID) {
		log.Info("aws kms: hybrid post-quantum TLS negotiated", attrs...)
	} else {
		log.Warn("aws kms: classical TLS key exchange negotiated", attrs...)
	}
}
