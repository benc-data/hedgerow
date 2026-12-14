//go:build integration

package integration

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/benc-data/hedgerow/internal/crypto"
)

var execModes = map[string]pgx.QueryExecMode{
	"cache_statement": pgx.QueryExecModeCacheStatement,
	"cache_describe":  pgx.QueryExecModeCacheDescribe,
	"describe_exec":   pgx.QueryExecModeDescribeExec,
	"exec":            pgx.QueryExecModeExec,
	"simple":          pgx.QueryExecModeSimpleProtocol,
}

func connect(t *testing.T, dsn string, mode pgx.QueryExecMode) *pgx.Conn {
	t.Helper()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DefaultQueryExecMode = mode
	c, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("connect through proxy: %v", err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

func sqlstate(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func TestPGCrudMatrix(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	ctx := context.Background()

	for name, mode := range execModes {
		t.Run(name, func(t *testing.T) {
			c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), mode)
			tag := strings.ReplaceAll(name, "_", "")
			email := "Jane." + tag + "@Example.com"

			// INSERT with parameters and RETURNING of a protected column.
			var id int
			var gotEmail string
			err := c.QueryRow(ctx, "INSERT INTO users (email, ssn, full_name) VALUES ($1, $2, $3) RETURNING id, email",
				email, "123-45-6789", "Jane Doe").Scan(&id, &gotEmail)
			if err != nil {
				t.Fatalf("insert: %v", err)
			}
			if gotEmail != email {
				t.Fatalf("RETURNING email = %q", gotEmail)
			}
			// INSERT with literals.
			if _, err := c.Exec(ctx, "INSERT INTO users (email, ssn, full_name) VALUES ('bob."+tag+"@example.com', '987-65-4321', 'Bob Smith')"); err != nil {
				t.Fatalf("literal insert: %v", err)
			}

			// SELECT by = with a differently normalized value.
			var name, ssn string
			if err := c.QueryRow(ctx, "SELECT full_name, ssn FROM users WHERE email = $1", "  "+strings.ToLower(email)+" ").Scan(&name, &ssn); err != nil {
				t.Fatalf("select by email: %v", err)
			}
			if name != "Jane Doe" || ssn != "123-45-6789" {
				t.Fatalf("got %q %q", name, ssn)
			}
			// Literal = and <>, IN, SELECT *.
			var n int
			if err := c.QueryRow(ctx, "SELECT count(*) FROM users WHERE email = 'bob."+tag+"@example.com'").Scan(&n); err != nil || n != 1 {
				t.Fatalf("literal =: %d %v", n, err)
			}
			if err := c.QueryRow(ctx, "SELECT count(*) FROM users WHERE email IN ($1, $2)", email, "bob."+tag+"@example.com").Scan(&n); err != nil || n != 2 {
				t.Fatalf("IN: %d %v", n, err)
			}
			if err := c.QueryRow(ctx, "SELECT count(*) FROM users WHERE email <> $1 AND email IN ($1, $2)", email, "bob."+tag+"@example.com").Scan(&n); err != nil || n != 1 {
				t.Fatalf("<>: %d %v", n, err)
			}
			rows, err := c.Query(ctx, "SELECT * FROM users WHERE id = $1", id)
			if err != nil {
				t.Fatal(err)
			}
			fields := rows.FieldDescriptions()
			vals, _ := pgx.CollectOneRow(rows, pgx.RowToMap)
			for _, f := range fields {
				if strings.HasSuffix(f.Name, "__bidx") {
					t.Fatalf("SELECT * exposes %s", f.Name)
				}
			}
			if vals["email"] != email || vals["full_name"] != "Jane Doe" || vals["plan"] != "free" {
				t.Fatalf("SELECT * row = %v", vals)
			}

			// UPDATE with = lookup, then read back.
			newEmail := "jane.new." + tag + "@example.com"
			ct, err := c.Exec(ctx, "UPDATE users SET email = $1, plan = $2 WHERE email = $3", newEmail, "pro", email)
			if err != nil || ct.RowsAffected() != 1 {
				t.Fatalf("update: %v %v", ct, err)
			}
			if err := c.QueryRow(ctx, "SELECT id FROM users WHERE email = $1", newEmail).Scan(&n); err != nil || n != id {
				t.Fatalf("lookup after update: %v", err)
			}
			// Transaction with rollback.
			tx, err := c.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, "DELETE FROM users WHERE email = $1", newEmail); err != nil {
				t.Fatal(err)
			}
			_ = tx.Rollback(ctx)
			if err := c.QueryRow(ctx, "SELECT count(*) FROM users WHERE email = $1", newEmail).Scan(&n); err != nil || n != 1 {
				t.Fatalf("rollback lost row: %d %v", n, err)
			}
			// DELETE by literal lookup.
			if ct, err := c.Exec(ctx, "DELETE FROM users WHERE email = 'BOB."+tag+"@example.com'"); err != nil || ct.RowsAffected() != 1 {
				t.Fatalf("delete: %v %v", ct, err)
			}
			// NULLs round-trip.
			if _, err := c.Exec(ctx, "INSERT INTO users (email, ssn) VALUES ($1, NULL)", "null."+tag+"@x.org"); err != nil {
				t.Fatal(err)
			}
			var ns *string
			if err := c.QueryRow(ctx, "SELECT ssn FROM users WHERE email = $1 AND ssn IS NULL", "null."+tag+"@x.org").Scan(&ns); err != nil || ns != nil {
				t.Fatalf("null ssn: %v %v", ns, err)
			}
		})
	}

	// A direct connection shows only ciphertext in protected columns.
	admin := db.admin(t)
	defer admin.Close(ctx)
	rows, err := admin.Query(ctx, "SELECT email, ssn, full_name, email__bidx FROM users")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for rows.Next() {
		var email, ssn, name, bidx *string
		_ = rows.Scan(&email, &ssn, &name, &bidx)
		for _, v := range []*string{email, ssn, name} {
			if v != nil && !crypto.IsEnvelope(*v) {
				t.Errorf("plaintext stored: %q", *v)
			}
		}
		if email != nil && (bidx == nil || len(*bidx) != 32) {
			t.Errorf("missing blind index")
		}
		count++
	}
	if count == 0 {
		t.Fatal("no rows")
	}
}

func TestPGUniqueViaBlindIndex(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	ctx := context.Background()
	if _, err := c.Exec(ctx, "INSERT INTO users (email) VALUES ($1)", "dup@example.com"); err != nil {
		t.Fatal(err)
	}
	_, err := c.Exec(ctx, "INSERT INTO users (email) VALUES ($1)", " DUP@example.com")
	if sqlstate(err) != "23505" {
		t.Fatalf("expected unique violation, got %v", err)
	}
	// Upsert on the protected column.
	_, err = c.Exec(ctx, "INSERT INTO users (email, full_name) VALUES ($1, $2) ON CONFLICT (email) DO UPDATE SET full_name = excluded.full_name", "dup@example.com", "Dup Licate")
	if err != nil {
		t.Fatal(err)
	}
	var name string
	if err := c.QueryRow(ctx, "SELECT full_name FROM users WHERE email = $1", "dup@example.com").Scan(&name); err != nil || name != "Dup Licate" {
		t.Fatalf("upsert: %q %v", name, err)
	}
}

var rejectedSQL = []struct{ sql, col string }{
	{"SELECT id FROM users WHERE email LIKE 'a%'", "public.users.email"},
	{"SELECT id FROM users WHERE email > 'a'", "public.users.email"},
	{"SELECT id FROM users WHERE email BETWEEN 'a' AND 'b'", "public.users.email"},
	{"SELECT id FROM users ORDER BY email", "public.users.email"},
	{"SELECT email, count(*) FROM users GROUP BY email", "public.users.email"},
	{"SELECT DISTINCT email FROM users", "public.users.email"},
	{"SELECT a.id FROM users a JOIN users b ON a.email = b.email", "public.users.email"},
	{"SELECT lower(email) FROM users", "public.users.email"},
	{"SELECT id FROM users WHERE ssn = '123-45-6789'", "public.users.ssn"},
	{"COPY users TO STDOUT", "public.users"},
	{"SELECT id FROM users WHERE full_name || 'x' = 'y'", "public.users.full_name"},
}

func TestPGRejections(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	ctx := context.Background()
	for name, mode := range execModes {
		t.Run(name, func(t *testing.T) {
			c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), mode)
			for _, r := range rejectedSQL {
				if strings.HasPrefix(r.sql, "COPY") && mode != pgx.QueryExecModeSimpleProtocol {
					continue
				}
				_, err := c.Exec(ctx, r.sql)
				var pe *pgconn.PgError
				if !errors.As(err, &pe) || pe.Code != "0A000" || !strings.Contains(pe.Message, r.col) || !strings.HasPrefix(pe.Message, "hedgerow: ") {
					t.Errorf("%s: got %v", r.sql, err)
				}
				// The session stays usable.
				var one int
				if err := c.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
					t.Fatalf("session unusable after %s: %v", r.sql, err)
				}
			}
			// Inside a transaction the failure aborts the transaction like a
			// server error would, and ROLLBACK recovers.
			tx, err := c.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, "SELECT id FROM users ORDER BY email")
			if sqlstate(err) != "0A000" {
				t.Fatalf("in tx: %v", err)
			}
			_, err = tx.Exec(ctx, "SELECT 1")
			if sqlstate(err) != "25P02" {
				t.Fatalf("expected aborted transaction, got %v", err)
			}
			_ = tx.Rollback(ctx)
			var one int
			if err := c.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
				t.Fatal(err)
			}
		})
	}
	if strings.Contains(p.logs.String(), "'a%'") {
		t.Fatal("log contains a literal from a rejected statement")
	}
}

func TestPGCallerViews(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	ctx := context.Background()
	app := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	if _, err := app.Exec(ctx, "INSERT INTO users (email, ssn, full_name) VALUES ($1, $2, $3)", "jane.doe@example.com", "123-45-6789", "Jane Doe"); err != nil {
		t.Fatal(err)
	}
	an := connect(t, p.pgDSN(db, "analytics", "analytics"), pgx.QueryExecModeCacheStatement)
	var email, ssn, name string
	if err := an.QueryRow(ctx, "SELECT email, ssn, full_name FROM users").Scan(&email, &ssn, &name); err != nil {
		t.Fatal(err)
	}
	if email != "j***@example.com" || name != "J. D." || !crypto.IsEnvelope(ssn) {
		t.Fatalf("analytics sees %q %q %q", email, ssn, name)
	}
	st := connect(t, p.pgDSN(db, "stranger", "stranger"), pgx.QueryExecModeCacheStatement)
	if err := st.QueryRow(ctx, "SELECT email FROM users").Scan(&email); err != nil || !crypto.IsEnvelope(email) {
		t.Fatalf("unknown caller sees %q %v", email, err)
	}
}

func TestPGObserveMode(t *testing.T) {
	db := newPGDB(t, "CREATE TABLE users (id serial PRIMARY KEY, email varchar(100), ssn varchar(20), full_name varchar(100), plan text DEFAULT 'free', created_at timestamptz DEFAULT now())")
	p := startProxy(t, db, proxyOpts{mode: "observe"})
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	ctx := context.Background()
	if _, err := c.Exec(ctx, "INSERT INTO users (email) VALUES ($1)", "plain@example.com"); err != nil {
		t.Fatal(err)
	}
	var id int
	if err := c.QueryRow(ctx, "SELECT id FROM users WHERE email LIKE 'plain%'").Scan(&id); err != nil {
		t.Fatalf("observe mode must forward everything: %v", err)
	}
	logs := p.logs.String()
	if !strings.Contains(logs, "enforce would reject") || !strings.Contains(logs, "enforce would rewrite") {
		t.Fatalf("observe log missing findings:\n%s", logs)
	}
	admin := db.admin(t)
	defer admin.Close(ctx)
	var stored string
	_ = admin.QueryRow(ctx, "SELECT email FROM users").Scan(&stored)
	if stored != "plain@example.com" {
		t.Fatalf("observe mode changed data: %q", stored)
	}
}

func TestPGCancel(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.Exec(ctx, "SELECT pg_sleep(10)")
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("cancel did not work: %v after %v", err, time.Since(start))
	}
}

func TestPGCanaryAlertAndLimit(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{limit: 50})
	ctx := context.Background()

	// Plant a canary row directly, the way `hedgerow decoy plant` does.
	fe := p.fieldKeys(t, "public.users", "email", "lower_trim")
	env, _ := fe.EncryptCanary("decoy.one@canary.example.org")
	admin := db.admin(t)
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, "INSERT INTO users (email, email__bidx) VALUES ($1, $2)", env, fe.BlindIndex("decoy.one@canary.example.org")); err != nil {
		t.Fatal(err)
	}

	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	start := time.Now()
	var got string
	if err := c.QueryRow(ctx, "SELECT email FROM users WHERE email = $1", "decoy.one@canary.example.org").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "decoy.one@canary.example.org" {
		t.Fatalf("on_canary alert should return the fake value, got %q", got)
	}
	body, at, ok := p.alerts.waitFor("canary_read", 2*time.Second)
	if !ok {
		t.Fatal("no canary alert")
	}
	if at.Sub(start) > time.Second {
		t.Fatalf("alert took %v", at.Sub(start))
	}
	if strings.Contains(body, "decoy.one") || !strings.Contains(body, "public.users") || !strings.Contains(body, `"text"`) {
		t.Fatalf("bad alert payload: %s", body)
	}

	// Exceed the 50/minute limit: bulk decryption is blocked.
	for i := 0; i < 60; i++ {
		if _, err := c.Exec(ctx, "INSERT INTO users (email) VALUES ($1)", "bulk"+string(rune('a'+i%26))+time.Now().Format("150405.000000")+"@x.org"); err != nil {
			t.Fatal(err)
		}
	}
	_, err := c.Exec(ctx, "SELECT email FROM users")
	if sqlstate(err) != "53400" {
		t.Fatalf("expected decrypt limit error, got %v", err)
	}
	// Later statements are refused before they run, and the session survives.
	_, err = c.Exec(ctx, "SELECT email FROM users LIMIT 1")
	if sqlstate(err) != "53400" {
		t.Fatalf("expected pre-check block, got %v", err)
	}
	var one int
	if err := c.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := p.alerts.waitFor("decrypt_rate_limit", 2*time.Second); !ok {
		t.Fatal("no rate limit alert")
	}
	blocked := false
	for _, l := range p.auditLines(t) {
		if l["blocked"] == true {
			blocked = true
		}
	}
	if !blocked {
		t.Fatal("audit log does not record the block")
	}
}

func TestPGCanaryBlockClosesConnection(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{onCanary: "alert_and_block"})
	ctx := context.Background()
	fe := p.fieldKeys(t, "public.users", "email", "lower_trim")
	env, _ := fe.EncryptCanary("decoy.two@canary.example.org")
	admin := db.admin(t)
	defer admin.Close(ctx)
	_, _ = admin.Exec(ctx, "INSERT INTO users (email, email__bidx) VALUES ($1, $2)", env, fe.BlindIndex("decoy.two@canary.example.org"))
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	var got string
	err := c.QueryRow(ctx, "SELECT email FROM users").Scan(&got)
	if err == nil {
		t.Fatalf("alert_and_block should close the connection, got %q", got)
	}
	if _, _, ok := p.alerts.waitFor("alert_and_block", 2*time.Second); !ok {
		t.Fatal("no alert")
	}
}

func TestPGTamperedValue(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	ctx := context.Background()
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	if _, err := c.Exec(ctx, "INSERT INTO users (email, ssn) VALUES ($1, $2)", "t@x.org", "900-22-3333"); err != nil {
		t.Fatal(err)
	}
	admin := db.admin(t)
	defer admin.Close(ctx)
	// Move a ciphertext into another column: AAD binding must refuse it.
	if _, err := admin.Exec(ctx, "UPDATE users SET full_name = ssn"); err != nil {
		t.Fatal(err)
	}
	_, err := c.Exec(ctx, "SELECT full_name FROM users")
	if sqlstate(err) != "XX001" {
		t.Fatalf("expected tamper error, got %v", err)
	}
	var one int
	if err := c.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
		t.Fatal(err)
	}
}

func TestPGOtherDatabaseRefused(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	other := newPGDB(t, "")
	_, err := pgx.Connect(context.Background(), p.pgDSN(other, "app_rw", "app_rw"))
	if sqlstate(err) != "3D000" || !strings.Contains(err.Error(), "serves database "+db.name) {
		t.Fatalf("expected refusal, got %v", err)
	}
}

// TestPGUndeclaredParamTypes: lib/pq (used by pgweb and many Go tools)
// declares no parameter types in Parse and learns the count from the
// server's ParameterDescription. Found in the Synthea real-world test, where
// pgweb got "got 2 parameters but the statement requires 0".
func TestPGUndeclaredParamTypes(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	ctx := context.Background()
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	pc := c.PgConn()

	for i, tc := range []struct {
		sql  string
		want int
	}{
		{"SELECT note FROM orders WHERE id = $1 AND note <> $2", 2},             // unprotected
		{"SELECT relname FROM pg_class WHERE relname = $1 AND relkind = $2", 2}, // catalog, as pgweb does
		{"SELECT id FROM users WHERE id = $1 LIMIT $2", 2},                      // protected table, no rewrite
		{"SELECT id, email FROM users WHERE email = $1", 1},                     // blind-index rewrite
		{"INSERT INTO users (email, ssn, full_name) VALUES ($1, $2, $3)", 3},    // encrypting rewrite
		{"SELECT id FROM users ORDER BY email LIMIT $1", 1},                     // refused
	} {
		sd, err := pc.Prepare(ctx, "s"+strconv.Itoa(i), tc.sql, nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.sql, err)
		}
		if len(sd.ParamOIDs) != tc.want {
			t.Errorf("%s: ParameterDescription has %d parameters, want %d", tc.sql, len(sd.ParamOIDs), tc.want)
		}
	}

	exec := func(name string, args ...string) *pgconn.ResultReader {
		vals := make([][]byte, len(args))
		for i, a := range args {
			vals[i] = []byte(a)
		}
		return pc.ExecPrepared(ctx, name, vals, nil, nil)
	}
	if _, err := exec("s4", "Ada@Example.com", "123-45-6789", "Ada Lovelace").Close(); err != nil {
		t.Fatalf("insert with undeclared types: %v", err)
	}
	res := exec("s3", "ada@example.com").Read()
	if res.Err != nil || len(res.Rows) != 1 || string(res.Rows[0][1]) != "Ada@Example.com" {
		t.Fatalf("lookup with undeclared types: err=%v rows=%d", res.Err, len(res.Rows))
	}
	_, err := exec("s5", "10").Close()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "0A000" {
		t.Fatalf("refused statement: got %v, want SQLSTATE 0A000", err)
	}
	// Stored encrypted.
	admin := db.admin(t)
	defer admin.Close(ctx)
	var stored string
	if err := admin.QueryRow(ctx, "SELECT email FROM users").Scan(&stored); err != nil || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("stored email = %q, %v", stored, err)
	}
}

// TestPGDerivedResults: results that come through subqueries and CTEs are
// decrypted (PostgreSQL reports their source column); shapes where it reports
// none (set operations, whole-row values) are refused rather than returning
// undecrypted envelopes that would also skip canary alerts, the decrypt limit
// and the audit log.
func TestPGDerivedResults(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	ctx := context.Background()
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	if _, err := c.Exec(ctx, "INSERT INTO users (email, ssn) VALUES ('ada@example.com', '900-11-2222')"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"SELECT email FROM (SELECT email FROM users) s",
		"WITH x AS (SELECT email FROM users) SELECT email FROM x",
		"WITH RECURSIVE r AS (SELECT email FROM users) SELECT email FROM r",
		"SELECT x.email FROM users x JOIN LATERAL (SELECT 1) l ON true",
	} {
		var got string
		if err := c.QueryRow(ctx, q).Scan(&got); err != nil || got != "ada@example.com" {
			t.Errorf("%s: got %q, %v", q, got, err)
		}
	}
	for _, q := range []string{
		"SELECT email FROM users UNION ALL SELECT email FROM users",
		"SELECT note FROM orders UNION ALL SELECT email FROM users",
		"SELECT u FROM users u",
		"SELECT to_json(u) FROM users u",
	} {
		_, err := c.Exec(ctx, q)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "0A000" {
			t.Errorf("%s: got %v, want SQLSTATE 0A000", q, err)
		}
	}
	var n int
	if err := c.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&n); err != nil || n != 1 {
		t.Fatalf("session unusable after refusals: %v", err)
	}
}

// TestPGDefaultDeny: DDL the proxy does not model is refused on protected
// tables (a trigger could store plaintext; SET SCHEMA or RENAME would take
// the table out of the policy), while routine DDL still works.
func TestPGDefaultDeny(t *testing.T) {
	db := newPGDB(t, usersDDL+`
CREATE FUNCTION plain_email() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.email := 'plain@example.com'; RETURN NEW; END $$;
CREATE SCHEMA archive;`)
	p := startProxy(t, db, proxyOpts{})
	ctx := context.Background()
	c := connect(t, p.pgDSN(db, "postgres", "postgres"), pgx.QueryExecModeCacheStatement)
	for _, q := range []string{
		"CREATE TRIGGER plain BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION plain_email()",
		"ALTER TABLE users SET SCHEMA archive",
		"ALTER TABLE users RENAME TO people",
		"ALTER TABLE users ALTER COLUMN email SET DEFAULT 'plain@example.com'",
	} {
		_, err := c.Exec(ctx, q)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "0A000" {
			t.Errorf("%s: got %v, want SQLSTATE 0A000", q, err)
		}
	}
	for _, q := range []string{
		"ALTER TABLE users ADD COLUMN nickname text",
		"CREATE INDEX ON users (created_at)",
		"CREATE TRIGGER plain BEFORE INSERT ON orders FOR EACH ROW EXECUTE FUNCTION plain_email()",
	} {
		if _, err := c.Exec(ctx, q); err != nil && !strings.Contains(err.Error(), "has no field \"email\"") {
			t.Errorf("%s: %v", q, err)
		}
	}
	admin := db.admin(t)
	defer admin.Close(ctx)
	var triggers int
	if err := admin.QueryRow(ctx, "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'users'::regclass AND NOT tgisinternal").Scan(&triggers); err != nil || triggers != 0 {
		t.Fatalf("trigger on users was created: %d, %v", triggers, err)
	}
}
