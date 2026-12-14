//go:build integration

package integration

// TLS with post-quantum key exchange (Phase 3, SPEC.md stretch milestone S1).

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.mongodb.org/mongo-driver/v2/bson"
	mongodrv "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/benc-data/hedgerow/internal/tlsconf/tlstest"
)

// tlsLog is one "client tls" or "upstream tls" line from the proxy log.
type tlsLog struct {
	Msg         string `json:"msg"`
	Proto       string `json:"proto"`
	Version     string `json:"tls_version"`
	Group       string `json:"tls_group"`
	PostQuantum bool   `json:"post_quantum"`
	Direct      bool   `json:"direct"`
}

func (p *proxy) tlsLogs(msg string) []tlsLog {
	var out []tlsLog
	for _, line := range strings.Split(p.logs.String(), "\n") {
		var l tlsLog
		if json.Unmarshal([]byte(line), &l) == nil && l.Msg == msg {
			out = append(out, l)
		}
	}
	return out
}

// lastTLS waits briefly for a new log line after n existing ones.
func (p *proxy) lastTLS(t *testing.T, msg string, n int) tlsLog {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if l := p.tlsLogs(msg); len(l) > n {
			return l[len(l)-1]
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no %q log line", msg)
	return tlsLog{}
}

func withClientTLS(f tlstest.Files, requirePQ bool) func(string) string {
	return func(src string) string {
		return src + fmt.Sprintf("tls:\n  cert_file: %s\n  key_file: %s\n  require_post_quantum: %v\n", f.Cert, f.Key, requirePQ)
	}
}

func tlsDSN(p *proxy, db *pgDB, f tlstest.Files) string {
	return strings.Replace(p.pgDSN(db, "app_rw", "app_rw"), "sslmode=disable", "sslmode=verify-full&sslrootcert="+f.CA, 1)
}

// TestPGClientTLS: a TLS client gets X25519MLKEM768 by default, the proxy
// logs it, and a plaintext client is refused.
func TestPGClientTLS(t *testing.T) {
	certs, err := tlstest.Write(t.TempDir(), "localhost", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{policyEdit: withClientTLS(certs, false)})
	ctx := context.Background()

	c, err := pgx.Connect(ctx, tlsDSN(p, db, certs))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, "INSERT INTO users (email) VALUES ($1)", "tls@example.com"); err != nil {
		t.Fatal(err)
	}
	var email string
	if err := c.QueryRow(ctx, "SELECT email FROM users WHERE email = $1", "tls@example.com").Scan(&email); err != nil || email != "tls@example.com" {
		t.Fatalf("round trip through TLS: %q %v", email, err)
	}
	l := p.lastTLS(t, "client tls", 0)
	if l.Group != "X25519MLKEM768" || !l.PostQuantum || l.Version != "TLS 1.3" {
		t.Fatalf("pgx negotiated %+v", l)
	}

	// Plaintext is refused with SQLSTATE 28000.
	_, err = pgx.Connect(ctx, p.pgDSN(db, "app_rw", "app_rw"))
	if err == nil || !strings.Contains(err.Error(), "28000") || !strings.Contains(err.Error(), "TLS is required") {
		t.Fatalf("plaintext client: %v", err)
	}

	// libpq clients, as found: psql (both SSLRequest and PostgreSQL 17
	// direct TLS) and psycopg.
	if psql, err := exec.LookPath("psql"); err == nil {
		// sslnegotiation (and direct TLS) arrived in libpq 17.
		modes := []string{""}
		if v, _ := exec.Command(psql, "--version").Output(); psqlMajor(string(v)) >= 17 {
			modes = []string{"postgres", "direct"}
		}
		for _, neg := range modes {
			n := len(p.tlsLogs("client tls"))
			host, port, _ := strings.Cut(p.pgAddr, ":")
			conn := fmt.Sprintf("host=%s port=%s dbname=%s user=app_rw sslmode=verify-full sslrootcert=%s", host, port, db.name, certs.CA)
			if neg != "" {
				conn += " sslnegotiation=" + neg
			}
			cmd := exec.Command(psql, conn, "-Atc", "SELECT 1")
			cmd.Env = append(os.Environ(), "PGPASSWORD=app_rw")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("psql sslnegotiation=%s: %v\n%s", neg, err, out)
			}
			l := p.lastTLS(t, "client tls", n)
			t.Logf("psql (sslnegotiation=%s): %s, %s", neg, l.Version, l.Group)
			if l.Direct != (neg == "direct") {
				t.Errorf("direct = %v for sslnegotiation=%s", l.Direct, neg)
			}
		}
	}
	if out, l, ok := runNode(t, p, `const {Client} = require("pg"); const fs = require("fs");
const c = new Client({connectionString: process.argv[1], ssl: {ca: fs.readFileSync(process.argv[2])}});
c.connect().then(() => c.query("select 1 as one")).then(r => { console.log(r.rows[0].one); return c.end(); }).catch(e => { console.error(e.message); process.exit(1); });`,
		strings.Replace(p.pgDSN(db, "app_rw", "app_rw"), "?sslmode=disable", "", 1), certs.CA); ok {
		t.Logf("node-postgres: %s, %s (%s)", l.Version, l.Group, strings.TrimSpace(out))
	}
	if py := os.Getenv("HEDGEROW_TEST_PYTHON"); py != "" {
		n := len(p.tlsLogs("client tls"))
		out, err := exec.Command(py, "-c", `import sys, psycopg
c = psycopg.connect(sys.argv[1]); print(c.execute("select 1").fetchone()[0])`, tlsDSN(p, db, certs)).CombinedOutput()
		if err != nil {
			t.Fatalf("psycopg: %v\n%s", err, out)
		}
		l := p.lastTLS(t, "client tls", n)
		t.Logf("psycopg (bundled libpq): %s, %s", l.Version, l.Group)
	}
}

// runNode runs a Node.js script with the driver test dependencies and
// returns its output and the proxy's newest "client tls" log line. ok is
// false when node or the dependencies are missing.
func runNode(t *testing.T, p *proxy, script string, args ...string) (string, tlsLog, bool) {
	t.Helper()
	node, err := exec.LookPath("node")
	modules, _ := filepath.Abs("drivers/node/node_modules")
	if err != nil {
		return "", tlsLog{}, false
	}
	if _, err := os.Stat(modules); err != nil {
		return "", tlsLog{}, false
	}
	n := len(p.tlsLogs("client tls"))
	cmd := exec.Command(node, append([]string{"-e", script}, args...)...)
	cmd.Env = append(os.Environ(), "NODE_PATH="+modules)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	return string(out), p.lastTLS(t, "client tls", n), true
}

// psqlMajor parses "psql (PostgreSQL) 17.12 (Homebrew)" into 17, or 0.
func psqlMajor(v string) int {
	for _, f := range strings.Fields(v) {
		if f[0] >= '0' && f[0] <= '9' {
			var major int
			_, _ = fmt.Sscanf(f, "%d", &major)
			return major
		}
	}
	return 0
}

// TestPGRequirePostQuantum: with require_post_quantum, classical-only
// clients cannot connect.
func TestPGRequirePostQuantum(t *testing.T) {
	certs, _ := tlstest.Write(t.TempDir(), "localhost", "127.0.0.1")
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{policyEdit: withClientTLS(certs, true)})
	ctx := context.Background()

	c, err := pgx.Connect(ctx, tlsDSN(p, db, certs))
	if err != nil {
		t.Fatalf("post-quantum client: %v", err)
	}
	c.Close(ctx)
	if l := p.lastTLS(t, "client tls", 0); l.Group != "X25519MLKEM768" {
		t.Fatalf("negotiated %+v", l)
	}

	for name, mod := range map[string]func(*tls.Config){
		"X25519 only":  func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} },
		"P-256 only":   func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} },
		"TLS 1.2 only": func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
	} {
		cfg, err := pgx.ParseConfig(tlsDSN(p, db, certs))
		if err != nil {
			t.Fatal(err)
		}
		mod(cfg.TLSConfig)
		if c, err := pgx.ConnectConfig(ctx, cfg); err == nil {
			c.Close(ctx)
			t.Errorf("%s: classical client connected", name)
		}
	}
}

// TestMongoClientTLS: MongoDB drivers reach the proxy over TLS with
// X25519MLKEM768.
func TestMongoClientTLS(t *testing.T) {
	name := newMongoDB(t)
	certs, _ := tlstest.Write(t.TempDir(), "localhost", "127.0.0.1")
	p := startProxy(t, nil, proxyOpts{mongoDB: name, policyEdit: withClientTLS(certs, false)})
	ctx := context.Background()
	uri := p.mongoURL(name, "app_rw") + "&tls=true&tlsCAFile=" + certs.CA
	c, err := mongodrv.Connect(options.Client().ApplyURI(uri).SetTimeout(10 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Disconnect(ctx) }()
	coll := c.Database(name).Collection("customers")
	if _, err := coll.InsertOne(ctx, bson.D{{Key: "email", Value: "tls@example.com"}}); err != nil {
		t.Fatal(err)
	}
	var got bson.M
	if err := coll.FindOne(ctx, bson.D{{Key: "email", Value: "tls@example.com"}}).Decode(&got); err != nil || got["email"] != "tls@example.com" {
		t.Fatalf("round trip: %v %v", got, err)
	}
	for _, l := range p.tlsLogs("client tls") {
		if l.Group != "X25519MLKEM768" || !l.PostQuantum {
			t.Fatalf("Go driver negotiated %+v", l)
		}
	}
	// Plaintext clients fail the handshake.
	plain, _ := mongodrv.Connect(options.Client().ApplyURI(p.mongoURL(name, "app_rw")).SetTimeout(2 * time.Second))
	if err := plain.Ping(ctx, nil); err == nil {
		t.Fatal("plaintext client connected")
	}
	_ = plain.Disconnect(ctx)

	if out, l, ok := runNode(t, p, `const {MongoClient} = require("mongodb");
const c = new MongoClient(process.argv[1]);
c.db(process.argv[2]).collection("customers").findOne({email: "tls@example.com"}).then(d => { console.log(d.email); return c.close(); }).catch(e => { console.error(e.message); process.exit(1); });`,
		uri, name); ok {
		t.Logf("node mongodb driver: %s, %s (%s)", l.Version, l.Group, strings.TrimSpace(out))
	}
	if py := os.Getenv("HEDGEROW_TEST_PYTHON"); py != "" {
		n := len(p.tlsLogs("client tls"))
		out, err := exec.Command(py, "-c", `import sys, pymongo
c = pymongo.MongoClient(sys.argv[1]); print(c[sys.argv[2]].customers.find_one({"email": "tls@example.com"})["email"])`, uri, name).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "tls@example.com") {
			t.Fatalf("pymongo: %v\n%s", err, out)
		}
		l := p.lastTLS(t, "client tls", n)
		t.Logf("pymongo: %s, %s", l.Version, l.Group)
	}
}

// startPG18TLS runs postgres:18 with TLS and ssl_groups preferring
// X25519MLKEM768 (OpenSSL 3.5 in the Debian trixie image). It returns a
// superuser DSN and the host:port.
func startPG18TLS(t *testing.T, certs tlstest.Files) (adminDSN, addr string) {
	t.Helper()
	ctx := context.Background()
	script := `set -e
cp /certs/server.pem /certs/server.key /var/lib/postgresql/
chown postgres /var/lib/postgresql/server.pem /var/lib/postgresql/server.key
chmod 600 /var/lib/postgresql/server.key
exec docker-entrypoint.sh postgres -c ssl=on \
  -c ssl_cert_file=/var/lib/postgresql/server.pem -c ssl_key_file=/var/lib/postgresql/server.key \
  -c "ssl_groups=X25519MLKEM768:X25519:prime256v1"`
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "postgres:18",
			Env:          map[string]string{"POSTGRES_PASSWORD": "postgres"},
			Entrypoint:   []string{"sh", "-c", script},
			ExposedPorts: []string{"5432/tcp"},
			Files: []testcontainers.ContainerFile{
				{HostFilePath: certs.Cert, ContainerFilePath: "/certs/server.pem", FileMode: 0o644},
				{HostFilePath: certs.Key, ContainerFilePath: "/certs/server.key", FileMode: 0o644},
			},
			WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2 * time.Minute),
		},
		Started: true,
	})
	if err != nil {
		t.Skipf("postgres:18 container unavailable: %v", err)
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "5432/tcp")
	addr = fmt.Sprintf("%s:%s", host, port.Port())
	return fmt.Sprintf("postgres://postgres:postgres@%s/postgres?sslmode=disable", addr), addr
}

// TestPGUpstreamTLS: the proxy verifies PostgreSQL 18's certificate and
// negotiates X25519MLKEM768 with it; a certificate from another CA is
// refused.
func TestPGUpstreamTLS(t *testing.T) {
	certs, _ := tlstest.Write(t.TempDir(), "localhost", "127.0.0.1")
	adminDSN, addr := startPG18TLS(t, certs)
	db := newPGDBAt(t, adminDSN, usersDDL)
	upstream := func(ca string) func(string) string {
		return func(src string) string {
			return strings.Replace(src, "  catalog_dsn_env:", "  upstream_tls: { ca_file: "+ca+", server_name: localhost }\n  catalog_dsn_env:", 1)
		}
	}
	p := startProxy(t, db, proxyOpts{pgUpstream: addr, policyEdit: upstream(certs.CA)})
	ctx := context.Background()
	c, err := pgx.Connect(ctx, p.pgDSN(db, "app_rw", "app_rw"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "INSERT INTO users (email) VALUES ($1)", "up@example.com"); err != nil {
		t.Fatal(err)
	}
	c.Close(ctx)
	l := p.lastTLS(t, "upstream tls", 0)
	t.Logf("proxy -> postgres:18: %s, %s", l.Version, l.Group)
	if l.Group != "X25519MLKEM768" || !l.PostQuantum {
		t.Fatalf("upstream negotiated %+v", l)
	}
	// The server really has TLS: ssl_groups is in effect.
	a := db.admin(t)
	var groups string
	if err := a.QueryRow(ctx, "SHOW ssl_groups").Scan(&groups); err != nil {
		t.Fatal(err)
	}
	a.Close(ctx)
	t.Logf("ssl_groups = %s", groups)

	// Wrong CA: the proxy refuses to talk to the server.
	other, _ := tlstest.Write(t.TempDir(), "localhost")
	p2 := startProxy(t, db, proxyOpts{pgUpstream: addr, policyEdit: upstream(other.CA)})
	if c, err := pgx.Connect(ctx, p2.pgDSN(db, "app_rw", "app_rw")); err == nil {
		c.Close(ctx)
		t.Fatal("connected through an upstream with an unverified certificate")
	} else if !strings.Contains(err.Error(), "08006") {
		t.Fatalf("wrong CA: %v", err)
	}
}

// TestMongoUpstreamTLS records what MongoDB negotiates with the proxy, for
// each image in HEDGEROW_TEST_MONGO_TLS_IMAGES (default mongo:8 and
// mongo:9). MongoDB's TLS comes from the OpenSSL in its image: mongo:8
// (Ubuntu 24.04, OpenSSL 3.0) has no ML-KEM and negotiates a classical
// group; mongo:9 (Ubuntu 26.04, OpenSSL 3.5) negotiates X25519MLKEM768.
func TestMongoUpstreamTLS(t *testing.T) {
	images := strings.Fields(os.Getenv("HEDGEROW_TEST_MONGO_TLS_IMAGES"))
	if len(images) == 0 {
		images = []string{"mongo:8", "mongo:9"}
	}
	expectPQ := map[string]bool{"mongo:9": true}
	certs, _ := tlstest.Write(t.TempDir(), "localhost", "127.0.0.1")
	combined := filepath.Join(t.TempDir(), "combined.pem")
	cert, _ := os.ReadFile(certs.Cert)
	key, _ := os.ReadFile(certs.Key)
	_ = os.WriteFile(combined, append(cert, key...), 0o600)

	for _, image := range images {
		t.Run(image, func(t *testing.T) {
			ctx := context.Background()
			c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image: image,
					// MongoDB 7+ needs a CA file even when clients send no
					// certificate (SERVER-72839).
					Cmd: []string{"mongod", "--bind_ip_all", "--tlsMode", "requireTLS", "--tlsCertificateKeyFile", "/certs/combined.pem",
						"--tlsCAFile", "/certs/ca.pem", "--tlsAllowConnectionsWithoutCertificates"},
					ExposedPorts: []string{"27017/tcp"},
					Files: []testcontainers.ContainerFile{
						{HostFilePath: combined, ContainerFilePath: "/certs/combined.pem", FileMode: 0o644},
						{HostFilePath: certs.CA, ContainerFilePath: "/certs/ca.pem", FileMode: 0o644},
					},
					WaitingFor: wait.ForLog("Waiting for connections").WithStartupTimeout(2 * time.Minute),
				},
				Started: true,
			})
			if err != nil {
				t.Skipf("%s unavailable: %v", image, err)
			}
			t.Cleanup(func() { _ = c.Terminate(context.Background()) })
			host, _ := c.Host(ctx)
			port, _ := c.MappedPort(ctx, "27017/tcp")
			addr := fmt.Sprintf("%s:%s", host, port.Port())
			p := startProxy(t, nil, proxyOpts{mongoDB: "tlsdb", mongoUpstream: addr, policyEdit: func(src string) string {
				return strings.Replace(src, "  collections:\n    tlsdb.customers:", "  upstream_tls: { ca_file: "+certs.CA+", server_name: localhost }\n  collections:\n    tlsdb.customers:", 1)
			}})
			cl, err := mongodrv.Connect(options.Client().ApplyURI("mongodb://" + p.mongoAddr + "/?directConnection=true").SetTimeout(10 * time.Second))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cl.Disconnect(ctx) }()
			coll := cl.Database("tlsdb").Collection("customers")
			if _, err := coll.InsertOne(ctx, bson.D{{Key: "email", Value: "up@example.com"}}); err != nil {
				t.Fatal(err)
			}
			var got bson.M
			// Unauthenticated, so the "*" rule applies: the blind-index
			// lookup finds the document and the value stays ciphertext.
			if err := coll.FindOne(ctx, bson.D{{Key: "email", Value: "up@example.com"}}).Decode(&got); err != nil {
				t.Fatal(err)
			}
			if e, _ := got["email"].(string); !strings.HasPrefix(e, "enc:v1:") {
				t.Fatalf("round trip: %v", got)
			}
			l := p.lastTLS(t, "upstream tls", 0)
			t.Logf("proxy -> %s: %s, %s (post-quantum: %v)", image, l.Version, l.Group, l.PostQuantum)
			if l.Version != "TLS 1.3" || (expectPQ[image] && l.Group != "X25519MLKEM768") {
				t.Fatalf("upstream negotiated %+v", l)
			}
		})
	}
}
