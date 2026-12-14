//go:build integration

// Package integration runs hedgerow against real databases. It uses
// testcontainers, or existing servers when HEDGEROW_TEST_PG_DSN (a
// superuser DSN) and HEDGEROW_TEST_MONGO_URI are set.
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	tcmongo "github.com/testcontainers/testcontainers-go/modules/mongodb"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/benc-data/hedgerow/internal/access"
	"github.com/benc-data/hedgerow/internal/alert"
	"github.com/benc-data/hedgerow/internal/audit"
	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/mongo"
	"github.com/benc-data/hedgerow/internal/pg"
	"github.com/benc-data/hedgerow/internal/policy"
	"github.com/benc-data/hedgerow/internal/protect"
)

var (
	pgAdminDSN string // superuser DSN (database postgres)
	mongoURI   string // admin URI with credentials
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	var cleanups []func()
	pgAdminDSN = os.Getenv("HEDGEROW_TEST_PG_DSN")
	if pgAdminDSN == "" {
		c, err := tcpostgres.Run(ctx, "postgres:17",
			tcpostgres.WithUsername("postgres"), tcpostgres.WithPassword("postgres"), tcpostgres.WithDatabase("postgres"),
			testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2*time.Minute)))
		if err != nil {
			fmt.Fprintln(os.Stderr, "postgres container:", err)
			os.Exit(1)
		}
		cleanups = append(cleanups, func() { _ = c.Terminate(ctx) })
		pgAdminDSN, _ = c.ConnectionString(ctx, "sslmode=disable")
	}
	mongoURI = os.Getenv("HEDGEROW_TEST_MONGO_URI")
	if mongoURI == "" && os.Getenv("HEDGEROW_TEST_SKIP_MONGO") == "" {
		c, err := tcmongo.Run(ctx, "mongo:8", tcmongo.WithUsername("root"), tcmongo.WithPassword("root"))
		if err != nil {
			fmt.Fprintln(os.Stderr, "mongo container:", err)
			os.Exit(1)
		}
		cleanups = append(cleanups, func() { _ = c.Terminate(ctx) })
		mongoURI, _ = c.ConnectionString(ctx)
	}
	code := m.Run()
	for _, c := range cleanups {
		c()
	}
	os.Exit(code)
}

// ---------------------------------------------------------------------------
// PostgreSQL fixtures

type pgDB struct {
	name     string
	host     string
	port     string
	adminDSN string // superuser on this database
}

func (d *pgDB) dsn(user, pass string) string {
	return fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable", user, pass, d.host, d.port, d.name)
}

func randName(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

const usersDDL = `
CREATE TABLE users (
  id serial PRIMARY KEY,
  email text,
  ssn text,
  full_name text,
  plan text NOT NULL DEFAULT 'free',
  created_at timestamptz NOT NULL DEFAULT now(),
  email__bidx text
);
CREATE UNIQUE INDEX users_email_bidx ON users (email__bidx);
CREATE TABLE orders (id serial PRIMARY KEY, user_id int, note text);
`

// newPGDB creates a fresh database with the demo roles. ddl runs as the
// superuser; pass usersDDL for a prepared (protected) schema.
func newPGDB(t *testing.T, ddl string) *pgDB {
	t.Helper()
	return newPGDBAt(t, pgAdminDSN, ddl)
}

// newPGDBAt is newPGDB on the server adminDSN points at.
func newPGDBAt(t *testing.T, adminDSN, ddl string) *pgDB {
	t.Helper()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	defer admin.Close(ctx)
	name := randName("fv_")
	for _, q := range []string{
		"CREATE DATABASE " + name,
		`DO $$BEGIN
		  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='app_rw') THEN CREATE ROLE app_rw LOGIN PASSWORD 'app_rw'; END IF;
		  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='analytics') THEN CREATE ROLE analytics LOGIN PASSWORD 'analytics'; END IF;
		  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='stranger') THEN CREATE ROLE stranger LOGIN PASSWORD 'stranger'; END IF;
		  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='fv_catalog') THEN CREATE ROLE fv_catalog LOGIN PASSWORD 'fv_catalog'; END IF;
		END$$`,
	} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	u, _ := url.Parse(adminDSN)
	d := &pgDB{name: name, host: u.Hostname(), port: u.Port()}
	u.Path = "/" + name
	d.adminDSN = u.String()
	t.Cleanup(func() {
		a, err := pgx.Connect(context.Background(), adminDSN)
		if err == nil {
			_, _ = a.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			a.Close(context.Background())
		}
	})
	db := d.admin(t)
	defer db.Close(ctx)
	if ddl != "" {
		if _, err := db.Exec(ctx, ddl); err != nil {
			t.Fatalf("ddl: %v", err)
		}
	}
	for _, q := range []string{
		"GRANT ALL ON ALL TABLES IN SCHEMA public TO app_rw",
		"GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO app_rw",
		"GRANT SELECT ON ALL TABLES IN SCHEMA public TO analytics, stranger",
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO app_rw",
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO app_rw",
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return d
}

func (d *pgDB) admin(t *testing.T) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(context.Background(), d.adminDSN)
	if err != nil {
		t.Fatalf("connect admin db: %v", err)
	}
	return c
}

// ---------------------------------------------------------------------------
// Proxy fixture

const policyTemplate = `version: 1
mode: {{mode}}
keys:
  provider: local
  local: { root_key_file: {{keyfile}} }
alerts:
  webhook_url: {{webhook}}
  on_canary: {{on_canary}}
audit:
  path: {{audit}}
canary:
  email_domain: canary.example.org
callers:
  app_rw:    { default: plaintext, max_decrypts_per_minute: {{limit}}, on_limit: block }
  analytics: { default: masked, fields: { public.users.ssn: ciphertext, app.customers.address.street: ciphertext } }
  "*":       { default: ciphertext }
postgres:
  listen: 127.0.0.1:0
  upstream: {{pg_upstream}}
  catalog_dsn_env: HEDGEROW_PG_CATALOG_DSN
  tables:
    public.users:
      primary_key: id
      columns:
        email:     { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        ssn:       { encrypt: true, mask: last4 }
        full_name: { encrypt: true, mask: initials }
mongo:
  listen: 127.0.0.1:0
  upstream: {{mongo_upstream}}
  collections:
    app.customers:
      fields:
        email:          { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        address.street: { encrypt: true, mask: redact }
`

type proxyOpts struct {
	mode          string
	onCanary      string
	limit         int
	mongoDB       string // database name to use in place of "app"
	keyFile       string // reuse an existing key file
	pgUpstream    string // override the PostgreSQL upstream address
	mongoUpstream string // override the MongoDB upstream address
	// policyEdit, when set, rewrites the policy text before it is parsed.
	policyEdit func(string) string
}

type proxy struct {
	pgAddr     string
	mongoAddr  string
	policy     *policy.Policy
	policyPath string
	keyFile    string
	auditPath  string
	logs       *syncBuffer
	alerts     *alertCollector
	eng        *protect.Engine
	ring       *crypto.Keyring
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type alertCollector struct {
	mu     sync.Mutex
	bodies []string
	at     []time.Time
	srv    *httptest.Server
}

func newAlertCollector(t *testing.T) *alertCollector {
	a := &alertCollector{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.bodies = append(a.bodies, string(b))
		a.at = append(a.at, time.Now())
		a.mu.Unlock()
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *alertCollector) all() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.bodies...)
}

// waitFor returns the first alert containing substr received before timeout.
func (a *alertCollector) waitFor(substr string, timeout time.Duration) (string, time.Time, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		for i, b := range a.bodies {
			if strings.Contains(b, substr) {
				at := a.at[i]
				a.mu.Unlock()
				return b, at, true
			}
		}
		a.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	return "", time.Time{}, false
}

func writeKey(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "root.key")
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(k)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mongoHostPort() string {
	if mongoURI == "" {
		return "127.0.0.1:1"
	}
	u, err := url.Parse(mongoURI)
	if err != nil {
		return "127.0.0.1:1"
	}
	return u.Host
}

// startProxy runs both proxies in-process against db (pg may be nil).
func startProxy(t *testing.T, db *pgDB, o proxyOpts) *proxy {
	t.Helper()
	if o.mode == "" {
		o.mode = "enforce"
	}
	if o.onCanary == "" {
		o.onCanary = "alert"
	}
	if o.limit == 0 {
		o.limit = 1_000_000
	}
	if o.keyFile == "" {
		o.keyFile = writeKey(t)
	}
	dir := t.TempDir()
	alerts := newAlertCollector(t)
	p := &proxy{keyFile: o.keyFile, auditPath: filepath.Join(dir, "audit.jsonl"), logs: &syncBuffer{}, alerts: alerts}
	pgUp := "127.0.0.1:1"
	if db != nil {
		pgUp = db.host + ":" + db.port
	}
	if o.pgUpstream != "" {
		pgUp = o.pgUpstream
	}
	mongoUp := o.mongoUpstream
	if mongoUp == "" {
		mongoUp = mongoHostPort()
	}
	src := policyTemplate
	for k, v := range map[string]string{
		"{{mode}}": o.mode, "{{keyfile}}": o.keyFile, "{{webhook}}": alerts.srv.URL + "/hook", "{{on_canary}}": o.onCanary,
		"{{audit}}": p.auditPath, "{{limit}}": fmt.Sprint(o.limit), "{{pg_upstream}}": pgUp, "{{mongo_upstream}}": mongoUp,
	} {
		src = strings.ReplaceAll(src, k, v)
	}
	if o.mongoDB != "" {
		src = strings.ReplaceAll(src, "app.customers", o.mongoDB+".customers")
	}
	if o.policyEdit != nil {
		src = o.policyEdit(src)
	}
	p.policyPath = filepath.Join(dir, "hedgerow.yaml")
	_ = os.WriteFile(p.policyPath, []byte(src), 0o600)
	pol, err := policy.Parse("hedgerow.yaml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	p.policy = pol
	keyB64, _ := os.ReadFile(o.keyFile)
	root, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(keyB64)))
	ring, _ := crypto.NewKeyring(root)
	p.ring = ring
	log := slog.New(slog.NewJSONHandler(p.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	disp := alert.NewDispatcher(log, &alert.Webhook{URL: alerts.srv.URL + "/hook"})
	aw, err := audit.Open(p.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	p.eng = &protect.Engine{Policy: pol, Keys: ring, Limiter: access.NewLimiter(), Alerts: disp, Audit: aw, Log: log}
	ctx, cancel := context.WithCancel(context.Background())

	if db != nil {
		cat := pg.NewCatalog(pol, db.dsn("fv_catalog", "fv_catalog"), log)
		if err := cat.Load(ctx); err != nil {
			cancel()
			t.Fatalf("catalog: %v", err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p.pgAddr = ln.Addr().String()
		srv, err := pg.NewServer(p.eng, cat, pgUp)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		go func() { _ = srv.Serve(ctx, ln) }()
	}
	if mongoURI != "" || o.mongoUpstream != "" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p.mongoAddr = ln.Addr().String()
		srv, err := mongo.NewServer(p.eng, mongoUp)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		go func() { _ = srv.Serve(ctx, ln) }()
	}
	t.Cleanup(func() {
		cancel()
		disp.Close()
		_ = aw.Close()
	})
	return p
}

// pgDSN is a connection string through the proxy.
func (p *proxy) pgDSN(db *pgDB, user, pass string) string {
	return fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=disable", user, pass, p.pgAddr, db.name)
}

func (p *proxy) auditLines(t *testing.T) []map[string]any {
	b, err := os.ReadFile(p.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func (p *proxy) fieldKeys(t *testing.T, ns, field, norm string) *crypto.FieldKeys {
	fk, err := p.ring.For(ns, field, norm)
	if err != nil {
		t.Fatal(err)
	}
	return fk
}

type policyT = policy.Policy

// parseTestPolicy renders the test policy with placeholder addresses.
func parseTestPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	src := policyTemplate
	for k, v := range map[string]string{
		"{{mode}}": "enforce", "{{keyfile}}": "unused", "{{webhook}}": "http://127.0.0.1:1/hook", "{{on_canary}}": "alert",
		"{{audit}}": "", "{{limit}}": "0", "{{pg_upstream}}": "127.0.0.1:1", "{{mongo_upstream}}": "127.0.0.1:1",
	} {
		src = strings.ReplaceAll(src, k, v)
	}
	p, err := policy.Parse("hedgerow.yaml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
