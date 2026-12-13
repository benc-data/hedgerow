package protect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fieldveil/fieldveil/internal/access"
	"github.com/fieldveil/fieldveil/internal/alert"
	"github.com/fieldveil/fieldveil/internal/audit"
	"github.com/fieldveil/fieldveil/internal/crypto"
	"github.com/fieldveil/fieldveil/internal/policy"
)

const testPolicy = `version: 1
mode: enforce
keys: { provider: local, local: { root_key_file: x } }
alerts: { on_canary: %s }
canary: { email_domain: canary.example.org }
callers:
  app_rw:    { default: plaintext, max_decrypts_per_minute: 3, on_limit: block }
  soft:      { default: plaintext, max_decrypts_per_minute: 1, on_limit: alert }
  analytics: { default: masked, fields: { public.users.ssn: ciphertext } }
postgres:
  listen: x
  upstream: y
  tables:
    public.users:
      primary_key: id
      columns:
        email: { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        ssn:   { encrypt: true, mask: last4 }
`

type memSink struct {
	mu  sync.Mutex
	evs []alert.Event
}

func (m *memSink) Send(_ context.Context, ev alert.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evs = append(m.evs, ev)
	return nil
}

func (m *memSink) all() []alert.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]alert.Event(nil), m.evs...)
}

func setup(t *testing.T, onCanary string) (*Engine, *memSink, *bytes.Buffer) {
	t.Helper()
	p, err := policy.Parse("p", []byte(strings.Replace(testPolicy, "%s", onCanary, 1)))
	if err != nil {
		t.Fatal(err)
	}
	kr, _ := crypto.NewKeyring(bytes.Repeat([]byte{1}, 32))
	sink := &memSink{}
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	var auditBuf bytes.Buffer
	e := &Engine{Policy: p, Keys: kr, Limiter: access.NewLimiter(), Alerts: alert.NewDispatcher(log, sink), Audit: audit.New(&auditBuf), Log: log}
	t.Cleanup(e.Alerts.Close)
	return e, sink, &auditBuf
}

func ref(e *Engine, col string) policy.FieldRef {
	return policy.FieldRef{Namespace: "public.users", Name: col, Field: e.Policy.PGTable("public", "users").Columns[col]}
}

func enc(t *testing.T, e *Engine, col, v string, canary bool) string {
	fk, _ := e.FieldKeys(ref(e, col))
	var s string
	var err error
	if canary {
		s, err = fk.EncryptCanary(v)
	} else {
		s, err = fk.Encrypt(v)
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestViews(t *testing.T) {
	e, _, auditBuf := setup(t, "alert")
	email := enc(t, e, "email", "jane.doe@example.com", false)
	ssn := enc(t, e, "ssn", "123-45-6789", false)

	cases := []struct{ user, col, in, want string }{
		{"app_rw", "email", email, "jane.doe@example.com"},
		{"analytics", "email", email, "j***@example.com"},
		{"analytics", "ssn", ssn, ssn},
		{"stranger", "email", email, email},
	}
	for _, c := range cases {
		s := &Session{Engine: e, Proto: "postgres", User: c.user}
		st := s.Begin("fp")
		got, err := st.Reveal(ref(e, c.col), c.in)
		if err != nil || got != c.want {
			t.Errorf("%s/%s: got %q, %v; want %q", c.user, c.col, got, err, c.want)
		}
		st.Finish()
	}
	if strings.Contains(auditBuf.String(), "jane") || strings.Contains(auditBuf.String(), "6789") {
		t.Fatal("audit log contains a value")
	}
	lines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit lines = %d, want 2 (ciphertext views decrypt nothing): %s", len(lines), auditBuf.String())
	}
	var ev audit.Event
	_ = json.Unmarshal([]byte(lines[0]), &ev)
	if ev.Caller != "app_rw" || ev.Decrypted != 1 || ev.Fields[0] != "public.users.email" || ev.Fingerprint != "fp" {
		t.Fatalf("bad audit event %+v", ev)
	}
}

func TestPendingPlaintextFollowsView(t *testing.T) {
	e, _, _ := setup(t, "alert")
	for user, check := range map[string]func(string) bool{
		"app_rw":    func(s string) bool { return s == "jane@example.com" },
		"analytics": func(s string) bool { return s == "j***@example.com" },
		"stranger":  func(s string) bool { return crypto.IsEnvelope(s) },
	} {
		st := (&Session{Engine: e, User: user}).Begin("fp")
		got, err := st.Reveal(ref(e, "email"), "jane@example.com")
		if err != nil || !check(got) {
			t.Errorf("%s: got %q %v", user, got, err)
		}
	}
	if e.PendingPlaintext.Load() != 3 {
		t.Errorf("pending = %d", e.PendingPlaintext.Load())
	}
}

func TestCanaryAlert(t *testing.T) {
	e, sink, _ := setup(t, "alert")
	c := enc(t, e, "email", "decoy@canary.example.org", true)
	st := (&Session{Engine: e, Proto: "postgres", User: "stranger", ClientAddr: "10.0.0.9:5555"}).Begin("fp123")
	got, err := st.Reveal(ref(e, "email"), c)
	if err != nil || got != c {
		t.Fatalf("stranger sees ciphertext: %q %v", got, err)
	}
	st2 := (&Session{Engine: e, Proto: "postgres", User: "app_rw"}).Begin("fp")
	got, _ = st2.Reveal(ref(e, "email"), c)
	if got != "decoy@canary.example.org" || st2.CloseConn {
		t.Fatalf("on_canary alert should serve the fake value: %q", got)
	}
	deadline := time.Now().Add(time.Second)
	for len(sink.all()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	evs := sink.all()
	if len(evs) != 2 {
		t.Fatalf("alerts = %d", len(evs))
	}
	if evs[0].Kind != alert.KindCanary || evs[0].ClientAddr != "10.0.0.9:5555" || evs[0].Fingerprint != "fp123" {
		t.Fatalf("bad alert %+v", evs[0])
	}
	b, _ := json.Marshal(evs)
	if strings.Contains(string(b), "decoy@") {
		t.Fatal("alert contains a value")
	}
}

func TestCanaryBlock(t *testing.T) {
	e, _, _ := setup(t, "alert_and_block")
	c := enc(t, e, "email", "decoy@canary.example.org", true)
	st := (&Session{Engine: e, User: "app_rw"}).Begin("fp")
	_, _ = st.Reveal(ref(e, "email"), c)
	if !st.CloseConn {
		t.Fatal("alert_and_block should close the connection")
	}
}

func TestRateLimit(t *testing.T) {
	e, sink, auditBuf := setup(t, "alert")
	v := enc(t, e, "email", "a@b.c", false)
	s := &Session{Engine: e, User: "app_rw"}
	st := s.Begin("fp")
	for i := 0; i < 3; i++ {
		if _, err := st.Reveal(ref(e, "email"), v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Reveal(ref(e, "email"), v); !errors.Is(err, ErrLimit) {
		t.Fatalf("err = %v", err)
	}
	if !s.LimitExhausted() {
		t.Fatal("LimitExhausted")
	}
	st.Finish()
	if !strings.Contains(auditBuf.String(), `"blocked":true`) {
		t.Fatal("audit should record the block")
	}

	soft := (&Session{Engine: e, User: "soft"}).Begin("fp")
	for i := 0; i < 3; i++ {
		if got, err := soft.Reveal(ref(e, "email"), v); err != nil || got != "a@b.c" {
			t.Fatalf("on_limit alert should serve: %v", err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	kinds := map[string]int{}
	for _, ev := range sink.all() {
		kinds[ev.Kind+"/"+ev.Action]++
	}
	if kinds["decrypt_rate_limit/block"] != 1 || kinds["decrypt_rate_limit/alert"] != 1 {
		t.Fatalf("alerts = %v", kinds)
	}
}

func TestTamper(t *testing.T) {
	e, _, _ := setup(t, "alert")
	v := enc(t, e, "ssn", "123-45-6789", false)
	st := (&Session{Engine: e, User: "app_rw"}).Begin("fp")
	if _, err := st.Reveal(ref(e, "email"), v); !errors.Is(err, ErrTamper) {
		t.Fatalf("value moved between columns: err = %v", err)
	}
}
