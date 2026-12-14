package policy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const validPolicy = `version: 1
mode: enforce
keys:
  provider: local
  local:
    root_key_file: ./secrets/root.key
alerts:
  webhook_url: http://alert-sink:8080/hook
  on_canary: alert
audit:
  path: /tmp/audit.jsonl
canary:
  email_domain: canary.example.org
callers:
  app_rw:      { default: plaintext, max_decrypts_per_minute: 6000, on_limit: block }
  analytics:   { default: masked, fields: { public.users.ssn: ciphertext } }
  "*":         { default: ciphertext }
postgres:
  listen: 0.0.0.0:6432
  upstream: postgres:5432
  catalog_dsn_env: HEDGEROW_PG_CATALOG_DSN
  tables:
    public.users:
      primary_key: id
      columns:
        email:     { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        ssn:       { encrypt: true, mask: last4 }
        full_name: { encrypt: true, mask: initials }
mongo:
  listen: 0.0.0.0:27018
  upstream: mongo:27017
  collections:
    app.customers:
      fields:
        email:          { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        address.street: { encrypt: true, mask: redact }
`

func TestParseValid(t *testing.T) {
	p, err := Parse("policy.yaml", []byte(validPolicy))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Mode != ModeEnforce {
		t.Errorf("mode = %q", p.Mode)
	}
	if got := p.ViewFor("analytics", "public.users.ssn"); got != ViewCiphertext {
		t.Errorf("analytics ssn view = %q", got)
	}
	if got := p.ViewFor("analytics", "public.users.email"); got != ViewMasked {
		t.Errorf("analytics email view = %q", got)
	}
	if got := p.ViewFor("nobody", "public.users.email"); got != ViewCiphertext {
		t.Errorf("unknown user view = %q", got)
	}
	if got := p.CallerName("nobody"); got != "*" {
		t.Errorf("CallerName = %q", got)
	}
	if tb := p.PGTable("public", "users"); tb == nil || !tb.Columns["email"].BlindIndex {
		t.Errorf("PGTable lookup failed")
	}
	if c := p.MongoCollection("app", "customers"); c == nil || c.Fields["address.street"] == nil {
		t.Errorf("MongoCollection lookup failed")
	}
	if got := len(p.PGFields()); got != 3 {
		t.Errorf("PGFields = %d", got)
	}
	if got := len(p.MongoFields()); got != 2 {
		t.Errorf("MongoFields = %d", got)
	}
	if p.PGTable("public", "users").Columns["ssn"].Normalize != NormalizeNone {
		t.Errorf("normalize default not applied")
	}
}

func TestLimits(t *testing.T) {
	p, err := Parse("p.yaml", []byte(validPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if p.Limits.MaxConnections != 1000 || p.Limits.HandshakeTimeout != 30*time.Second ||
		p.Limits.MessageTimeout != 30*time.Second || p.Limits.IdleTimeout != 0 || p.Limits.MaxMessageBytes != 64<<20 {
		t.Fatalf("defaults: %+v", p.Limits)
	}
	p, err = Parse("p.yaml", []byte(validPolicy+"limits:\n  max_connections: 5\n  idle_timeout: 10m\n  max_message_bytes: 2097152\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Limits.MaxConnections != 5 || p.Limits.IdleTimeout != 10*time.Minute || p.Limits.MaxMessageBytes != 2<<20 {
		t.Fatalf("explicit: %+v", p.Limits)
	}
}

func TestDefaultsStarRule(t *testing.T) {
	src := strings.Replace(validPolicy, `  "*":         { default: ciphertext }`+"\n", "", 1)
	p, err := Parse("p.yaml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if p.Caller("x").Default != ViewCiphertext {
		t.Errorf("missing * rule should default to ciphertext")
	}
}

// Each case replaces one fragment of the valid policy and expects an error
// naming the given path and line.
func TestValidationErrors(t *testing.T) {
	cases := []struct {
		name, old, new, path string
		line                 int
	}{
		{"version", "version: 1", "version: 2", "version", 1},
		{"mode", "mode: enforce", "mode: loud", "mode", 2},
		{"provider", "provider: local", "provider: vault", "keys.provider", 4},
		{"root key", "root_key_file: ./secrets/root.key", "root_key_file: \"\"", "keys.local.root_key_file", 6},
		{"webhook", "webhook_url: http://alert-sink:8080/hook", "webhook_url: ftp://x", "alerts.webhook_url", 8},
		{"on_canary", "on_canary: alert", "on_canary: shout", "alerts.on_canary", 9},
		{"email domain", "email_domain: canary.example.org", "email_domain: bob@x.org", "canary.email_domain", 13},
		{"caller default", "analytics:   { default: masked,", "analytics:   { default: blurry,", "callers.analytics.default", 16},
		{"caller field view", "public.users.ssn: ciphertext", "public.users.ssn: hidden", "callers.analytics.fields.public.users.ssn", 16},
		{"caller unknown field", "public.users.ssn: ciphertext", "public.users.dob: ciphertext", "callers.analytics.fields.public.users.dob", 16},
		{"on_limit", "on_limit: block", "on_limit: shrug", "callers.app_rw.on_limit", 15},
		{"negative limit", "max_decrypts_per_minute: 6000", "max_decrypts_per_minute: -1", "callers.app_rw.max_decrypts_per_minute", 15},
		{"listen", "listen: 0.0.0.0:6432", "listen: \"\"", "postgres.listen", 19},
		{"table name", "    public.users:", "    users:", "postgres.tables.users", 23},
		{"primary key", "primary_key: id", "primary_key: \"\"", "postgres.tables.public.users.primary_key", 24},
		{"normalize", "ssn:       { encrypt: true, mask: last4 }", "ssn:       { encrypt: true, blind_index: true, normalize: upper, mask: last4 }", "postgres.tables.public.users.columns.ssn.normalize", 27},
		{"normalize without bidx", "ssn:       { encrypt: true, mask: last4 }", "ssn:       { encrypt: true, normalize: digits_only, mask: last4 }", "postgres.tables.public.users.columns.ssn.normalize", 27},
		{"mask", "full_name: { encrypt: true, mask: initials }", "full_name: { encrypt: true, mask: blur }", "postgres.tables.public.users.columns.full_name.mask", 28},
		{"encrypt false", "full_name: { encrypt: true, mask: initials }", "full_name: { encrypt: false, mask: initials }", "postgres.tables.public.users.columns.full_name.encrypt", 28},
		{"bidx suffix column", "full_name: { encrypt: true", "full_name__bidx: { encrypt: true", "postgres.tables.public.users.columns.full_name__bidx", 28},
		{"pk protected", "primary_key: id", "primary_key: ssn", "postgres.tables.public.users.columns.ssn", 27},
		{"collection name", "    app.customers:", "    customers:", "mongo.collections.customers", 33},
		{"mongo path", "address.street: { encrypt", "address..street: { encrypt", "mongo.collections.app.customers.fields.address..street", 36},
		{"mongo _id", "address.street: { encrypt", "_id: { encrypt", "mongo.collections.app.customers.fields._id", 36},
		{"mongo prefix", "address.street: { encrypt", "email.street: { encrypt", "mongo.collections.app.customers.fields.email", 35},
		{"null field options", "full_name: { encrypt: true, mask: initials }", "full_name: ~", "postgres.tables.public.users.columns.full_name", 28},
		{"null table", "  tables:\n", "  tables:\n    public.other: ~\n", "postgres.tables.public.other", 23},
		{"no columns", "      columns:\n        email:     { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }\n        ssn:       { encrypt: true, mask: last4 }\n        full_name: { encrypt: true, mask: initials }\n", "      columns: {}\n", "postgres.tables.public.users.columns", 25},
		{"pg upstream", "upstream: postgres:5432", "upstream: \"\"", "postgres.upstream", 20},
		{"mongo listen", "listen: 0.0.0.0:27018", "listen: \"\"", "mongo.listen", 30},
		{"mongo upstream", "upstream: mongo:27017", "upstream: \"\"", "mongo.upstream", 31},
		{"no fields", "      fields:\n        email:          { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }\n        address.street: { encrypt: true, mask: redact }\n", "      fields: {}\n", "mongo.collections.app.customers.fields", 34},
		{"key collision", "address.street: { encrypt: true, mask: redact }\n", "address.street: { encrypt: true, mask: redact }\n    app.customers.address:\n      fields:\n        street: { encrypt: true }\n", "mongo.collections.app.customers.address.fields.street", 39},
		{"limit conns", "address.street: { encrypt: true, mask: redact }\n", "address.street: { encrypt: true, mask: redact }\nlimits:\n  max_connections: -1\n", "limits.max_connections", 38},
		{"limit message", "address.street: { encrypt: true, mask: redact }\n", "address.street: { encrypt: true, mask: redact }\nlimits:\n  max_message_bytes: 100\n", "limits.max_message_bytes", 38},
		{"limit timeout", "address.street: { encrypt: true, mask: redact }\n", "address.street: { encrypt: true, mask: redact }\nlimits:\n  idle_timeout: -1s\n", "limits", 37},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(validPolicy, tc.old) {
				t.Fatalf("fragment %q not in policy", tc.old)
			}
			src := strings.Replace(validPolicy, tc.old, tc.new, 1)
			_, err := Parse("policy.yaml", []byte(src))
			if err == nil {
				t.Fatal("expected error")
			}
			var found bool
			for _, e := range unwrapAll(err) {
				var ve *ValidationError
				if errors.As(e, &ve) && ve.Path == tc.path {
					found = true
					if ve.Line != tc.line {
						t.Errorf("line = %d, want %d (%v)", ve.Line, tc.line, ve)
					}
					if !strings.HasPrefix(ve.Error(), "policy.yaml:") {
						t.Errorf("error does not name the file: %v", ve)
					}
				}
			}
			if !found {
				t.Errorf("no error for path %q; got: %v", tc.path, err)
			}
		})
	}
}

func unwrapAll(err error) []error {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return j.Unwrap()
	}
	return []error{err}
}

func TestUnknownFieldRejected(t *testing.T) {
	src := strings.Replace(validPolicy, "mode: enforce", "mode: enforce\nmood: happy", 1)
	_, err := Parse("policy.yaml", []byte(src))
	if err == nil || !strings.Contains(err.Error(), "line 3") || !strings.Contains(err.Error(), "mood") {
		t.Fatalf("expected unknown field error naming line 3, got %v", err)
	}
}

func TestNoDatabases(t *testing.T) {
	src := validPolicy[:strings.Index(validPolicy, "postgres:")]
	src = strings.Replace(src, "  analytics:   { default: masked, fields: { public.users.ssn: ciphertext } }\n", "", 1)
	_, err := Parse("policy.yaml", []byte(src))
	if err == nil || !strings.Contains(err.Error(), "at least one of postgres or mongo") {
		t.Fatalf("got %v", err)
	}
}

func TestAWSKMSRequiresFields(t *testing.T) {
	src := strings.Replace(validPolicy, "provider: local", "provider: aws-kms", 1)
	_, err := Parse("policy.yaml", []byte(src))
	if err == nil || !strings.Contains(err.Error(), "keys.aws_kms.key_id") || !strings.Contains(err.Error(), "wrapped_root_key_file") {
		t.Fatalf("got %v", err)
	}
}

func TestBadYAML(t *testing.T) {
	if _, err := Parse("policy.yaml", []byte("version: [")); err == nil {
		t.Fatal("expected error")
	}
}

func TestWebhookURLEnv(t *testing.T) {
	src := strings.Replace(validPolicy, "webhook_url: http://alert-sink:8080/hook", "webhook_url_env: HOOK", 1)
	p, err := Parse("p.yaml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	if _, err := p.Alerts.ResolveWebhookURL(get); err == nil || !strings.Contains(err.Error(), "HOOK is not set") {
		t.Fatalf("unset variable: %v", err)
	}
	env["HOOK"] = "ftp://x"
	if _, err := p.Alerts.ResolveWebhookURL(get); err == nil {
		t.Fatal("non-http URL accepted")
	}
	env["HOOK"] = "https://hooks.example.com/T0/B0/s3cr3t"
	if u, err := p.Alerts.ResolveWebhookURL(get); err != nil || u != env["HOOK"] {
		t.Fatalf("got %q, %v", u, err)
	}
	both := strings.Replace(src, "webhook_url_env: HOOK", "webhook_url_env: HOOK\n  webhook_url: https://x.example", 1)
	if _, err := Parse("p.yaml", []byte(both)); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("both set: %v", err)
	}
}
