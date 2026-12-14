package pg

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/policy"
)

const analyzePolicy = `version: 1
mode: enforce
keys: { provider: local, local: { root_key_file: x } }
canary: { email_domain: canary.example.org }
postgres:
  listen: x
  upstream: y
  tables:
    public.users:
      primary_key: id
      columns:
        email:     { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        ssn:       { encrypt: true, mask: last4 }
        full_name: { encrypt: true, mask: initials }
`

func newTestAnalyzer(t testing.TB) (*Analyzer, *crypto.Keyring, *policy.Policy) {
	t.Helper()
	p, err := policy.Parse("p", []byte(analyzePolicy))
	if err != nil {
		t.Fatal(err)
	}
	kr, _ := crypto.NewKeyring(bytes.Repeat([]byte{9}, 32))
	cols := func(ns string) []string {
		if ns == "public.users" {
			return []string{"id", "email", "ssn", "full_name", "created_at", "email__bidx"}
		}
		return nil
	}
	return NewAnalyzer(p, kr, cols), kr, p
}

func bidx(t testing.TB, kr *crypto.Keyring, v string) string {
	fk, _ := kr.For("public.users", "email", "lower_trim")
	return fk.BlindIndex(v)
}

func TestAnalyzePassThrough(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	for _, sql := range []string{
		"SELECT 1",
		"SELECT * FROM orders WHERE note = 'x'",
		"BEGIN",
		"SET search_path = public",
		"SELECT id, email, ssn FROM users WHERE id = 5",
		"SELECT * FROM users",
		"SELECT u.email FROM users u WHERE u.id = $1",
		"SELECT email FROM users WHERE email IS NULL",
		"SELECT email FROM users WHERE ssn IS NOT NULL ORDER BY id LIMIT 10",
		"DELETE FROM users WHERE id = 1",
		"UPDATE users SET created_at = now() WHERE id = 1",
		"SELECT count(*) FROM users",
		"SELECT o.id, u.email FROM orders o JOIN users u ON u.id = o.user_id",
		"SELECT email FROM (SELECT email FROM users) s",
		"WITH x AS (SELECT email FROM users) SELECT email FROM x",
		"SELECT id FROM users UNION ALL SELECT id FROM orders",
		"SELECT o FROM orders o",
		"SELECT created_at FROM users created_at", // a column, not the whole row
		"ALTER TABLE users ADD COLUMN nickname text",
		"SELECT 1 FROM users WHERE EXISTS (SELECT 1 FROM orders WHERE orders.user_id = users.id)",
	} {
		an := a.Analyze(sql, 0)
		if an.Reject != "" || an.Rewritten {
			t.Errorf("%s\n  rejected=%q rewritten=%v sql=%s", sql, an.Reject, an.Rewritten, an.SQL)
		}
	}
}

func TestAnalyzeRewrites(t *testing.T) {
	a, kr, _ := newTestAnalyzer(t)
	h := bidx(t, kr, "a@b.com")
	cases := []struct {
		sql  string
		want string // regexp on the rewritten SQL
	}{
		{"SELECT id FROM users WHERE email = 'A@B.com '", `WHERE email__bidx = '` + h + `'$`},
		{"SELECT id FROM users WHERE 'a@b.com' = email", `WHERE '` + h + `' = email__bidx$`},
		{"SELECT id FROM users u WHERE u.email <> 'a@b.com'", `WHERE u\.email__bidx <> '` + h + `'$`},
		{"SELECT id FROM users WHERE email IN ('a@b.com', 'x@y.z')", `WHERE email__bidx IN \('` + h + `', '[0-9a-f]{32}'\)$`},
		{"SELECT id FROM users WHERE email = 'a@b.com' AND id > 3", `WHERE email__bidx = '` + h + `' AND id > 3$`},
		{"SELECT id FROM users WHERE NOT (email = 'a@b.com' OR id = 1)", `WHERE NOT \(email__bidx = '` + h + `' OR id = 1\)$`},
		{"SELECT id FROM public.users WHERE public.users.email = 'a@b.com'", `public\.users\.email__bidx = '` + h + `'`},
		{"DELETE FROM users WHERE email = 'a@b.com'", `DELETE FROM users WHERE email__bidx = '` + h + `'`},
		{"SELECT id FROM users WHERE email = 'a@b.com'::varchar", `email__bidx = '` + h + `'::varchar`},
		{"SELECT id FROM users WHERE email IS DISTINCT FROM 'a@b.com'", `email__bidx IS DISTINCT FROM '` + h + `'`},
		{"SELECT * FROM orders WHERE user_id IN (SELECT id FROM users WHERE email = 'a@b.com')", `email__bidx = '` + h + `'`},
	}
	for _, c := range cases {
		an := a.Analyze(c.sql, 0)
		if an.Reject != "" {
			t.Errorf("%s: rejected: %s", c.sql, an.Reject)
			continue
		}
		if !regexp.MustCompile(c.want).MatchString(an.SQL) {
			t.Errorf("%s\n  got  %s\n  want /%s/", c.sql, an.SQL, c.want)
		}
		if !an.Touches || an.Fingerprint == "" {
			t.Errorf("%s: touches=%v fingerprint=%q", c.sql, an.Touches, an.Fingerprint)
		}
	}
}

func TestAnalyzeInsertLiterals(t *testing.T) {
	a, kr, _ := newTestAnalyzer(t)
	an := a.Analyze("INSERT INTO users (email, ssn, created_at) VALUES ('A@b.com', '123-45-6789', now()), ('x@y.z', NULL, now()) RETURNING id, email", 0)
	if an.Reject != "" {
		t.Fatal(an.Reject)
	}
	if an.Cacheable {
		t.Error("statements with encrypted literals must not be cached")
	}
	if strings.Contains(an.SQL, "A@b.com") || strings.Contains(an.SQL, "123-45-6789") || strings.Contains(an.SQL, "x@y.z") {
		t.Fatalf("plaintext in rewritten SQL: %s", an.SQL)
	}
	if !strings.Contains(an.SQL, "(email, ssn, created_at, email__bidx)") {
		t.Fatalf("bidx column not added: %s", an.SQL)
	}
	if !strings.Contains(an.SQL, "'"+bidx(t, kr, "a@b.com")+"')") || strings.Count(an.SQL, "'enc:v1:") != 3 {
		t.Fatalf("values not transformed: %s", an.SQL)
	}
	an2 := a.Analyze("INSERT INTO users (email, ssn, created_at) VALUES ('A@b.com', '123-45-6789', now()), ('x@y.z', NULL, now()) RETURNING id, email", 0)
	if an2.SQL == an.SQL {
		t.Fatal("same ciphertext produced twice (nonce reuse through cache)")
	}

	an = a.Analyze("INSERT INTO users VALUES (1, 'a@b.com', '1')", 0)
	if an.Reject != "" || !strings.Contains(an.SQL, "(id, email, ssn, email__bidx)") {
		t.Fatalf("implicit columns: %s %s", an.Reject, an.SQL)
	}
}

func TestAnalyzeParams(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	cases := []struct {
		sql     string
		decl    int
		wantSQL string
		client  int
		params  []ParamSource
	}{
		{
			sql: "INSERT INTO users (email, full_name) VALUES ($1, $2) RETURNING id", wantSQL: "VALUES ($1, $2, $3)", client: 2,
			params: []ParamSource{{Src: 0, Kind: ParamEncrypt}, {Src: 1, Kind: ParamEncrypt}, {Src: 0, Kind: ParamBidx}},
		},
		{
			sql: "SELECT id FROM users WHERE email = $1::varchar", wantSQL: "email__bidx = $1::varchar", client: 1,
			params: []ParamSource{{Src: 0, Kind: ParamBidx}},
		},
		{
			sql: "SELECT id FROM users WHERE email = $1 OR full_name = $1", wantSQL: "__never__", client: 1,
		},
		{
			sql: "UPDATE users SET email = $1, created_at = $2 WHERE email = $1", wantSQL: "SET email = $1, created_at = $2, email__bidx = $3 WHERE email__bidx = $3", client: 2,
			params: []ParamSource{{Src: 0, Kind: ParamEncrypt}, {Src: 1}, {Src: 0, Kind: ParamBidx}},
		},
		{
			sql: "SELECT id FROM users WHERE id = $1 AND email = $1", wantSQL: "id = $1 AND email__bidx = $2", client: 1,
			params: []ParamSource{{Src: 0}, {Src: 0, Kind: ParamBidx}},
		},
		{
			sql: "SELECT id FROM users WHERE email = $1", decl: 3, wantSQL: "email__bidx = $1", client: 3,
			params: []ParamSource{{Src: 0, Kind: ParamBidx}, {Src: 1}, {Src: 2}},
		},
		{
			sql: "INSERT INTO users (id, email) VALUES ($1, $2) ON CONFLICT (email) DO UPDATE SET email = excluded.email", client: 2,
			wantSQL: "VALUES ($1, $2, $3) ON CONFLICT (email__bidx) DO UPDATE SET email = excluded.email, email__bidx = excluded.email__bidx",
			params:  []ParamSource{{Src: 0}, {Src: 1, Kind: ParamEncrypt}, {Src: 1, Kind: ParamBidx}},
		},
		{
			sql: "SELECT id FROM users WHERE email IN ($1, $2)", wantSQL: "email__bidx IN ($1, $2)", client: 2,
			params: []ParamSource{{Src: 0, Kind: ParamBidx}, {Src: 1, Kind: ParamBidx}},
		},
	}
	for _, c := range cases {
		an := a.Analyze(c.sql, c.decl)
		if c.wantSQL == "__never__" {
			if an.Reject == "" {
				t.Errorf("%s: expected rejection, got %s", c.sql, an.SQL)
			}
			continue
		}
		if an.Reject != "" {
			t.Errorf("%s: rejected: %s", c.sql, an.Reject)
			continue
		}
		if !strings.Contains(an.SQL, c.wantSQL) {
			t.Errorf("%s\n  got  %s\n  want ...%s...", c.sql, an.SQL, c.wantSQL)
		}
		if an.ClientParams != c.client {
			t.Errorf("%s: client params = %d, want %d", c.sql, an.ClientParams, c.client)
		}
		if len(an.Params) != len(c.params) {
			t.Errorf("%s: params = %+v", c.sql, an.Params)
			continue
		}
		for i, p := range c.params {
			if an.Params[i].Src != p.Src || an.Params[i].Kind != p.Kind {
				t.Errorf("%s: param %d = %+v, want %+v", c.sql, i+1, an.Params[i], p)
			}
		}
		if !an.Cacheable {
			t.Errorf("%s: parameterised statements should be cacheable", c.sql)
		}
	}
}

func TestAnalyzeRejects(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	cases := []struct{ sql, want string }{
		{"SELECT id FROM users WHERE email LIKE 'a%'", "LIKE is not supported on protected column public.users.email"},
		// Found by FuzzAnalyze: $0 indexed the parameter plan at -1, and a huge
		// number would size it.
		{"UPDATE users SET email = 'x'WHERE email IN ('a', $0)", "parameter $0 is out of range"},
		{"SELECT id FROM users WHERE email = $2000000000", "parameter $2000000000 is out of range"},
		{"SELECT id FROM users WHERE plan = $65536", "out of range"},
		// Found by FuzzAnalyze in Phase 2: the blind-index copy of an
		// out-of-range parameter indexed the parameter list at -1.
		{"UPDATE users SET emAil=$0", "parameter $0 is out of range"},
		{"UPDATE users SET full_name = $1, email = $0", "parameter $0 is out of range"},
		{"SELECT id FROM users WHERE email ILIKE 'a%'", "LIKE"},
		{"SELECT id FROM users WHERE email > 'a'", "operator > is not supported on protected column public.users.email"},
		{"SELECT id FROM users WHERE email BETWEEN 'a' AND 'b'", "BETWEEN"},
		{"SELECT id FROM users ORDER BY email", "public.users.email cannot be used in ORDER BY"},
		{"SELECT email FROM users ORDER BY 1", "public.users.email cannot be used in ORDER BY"},
		{"SELECT email AS e FROM users ORDER BY e", "ORDER BY"},
		{"SELECT email, count(*) FROM users GROUP BY email", "GROUP BY"},
		{"SELECT DISTINCT email FROM users", "DISTINCT is not supported on protected column public.users.email"},
		{"SELECT * FROM users a JOIN users b ON a.email = b.email", "join condition"},
		{"SELECT * FROM users JOIN contacts USING (email)", "join"},
		{"SELECT lower(email) FROM users", "public.users.email cannot be used in a function argument"},
		{"SELECT email || 'x' FROM users", "public.users.email"},
		{"SELECT id FROM users WHERE lower(email) = 'a'", "function argument"},
		{"SELECT id FROM users WHERE email = other_col", "can only be compared with a literal or parameter"},
		{"SELECT id FROM users WHERE ssn = '123'", "has no blind index"},
		{"SELECT id FROM users WHERE email = ANY($1)", "ANY/ALL"},
		{"SELECT CASE WHEN email = 'a' THEN 1 END FROM users", "public.users.email"},
		{"COPY users TO STDOUT", "COPY is not supported on protected table public.users"},
		{"COPY (SELECT email FROM users) TO STDOUT", "COPY"},
		{"INSERT INTO users (email) SELECT email FROM other", "INSERT ... SELECT into protected column public.users.email"},
		{"INSERT INTO archive SELECT * FROM users", "copying protected column"},
		{"INSERT INTO users (email) VALUES (lower('A'))", "must be a literal or parameter"},
		{"UPDATE users SET email = upper(email)", "must be a literal or parameter"},
		{"UPDATE users SET full_name = email", "must be a literal or parameter"},
		{"SELECT (SELECT email FROM users LIMIT 1)", "subquery expression"},
		{"SELECT * FROM (SELECT email FROM users) s WHERE s.email = 'x'", "through a subquery or CTE"},
		{"SELECT email FROM users UNION SELECT email FROM users", "UNION"},
		{"CREATE TABLE copy AS SELECT * FROM users", "CREATE TABLE AS"},
		{"CREATE VIEW v AS SELECT email FROM users", "CREATE VIEW"},
		{"PREPARE p AS SELECT * FROM users WHERE email = $1", "PREPARE"},
		{"DO $$BEGIN INSERT INTO users(email) VALUES ('x'); END$$", "DO block"},
		{"SELECT email INTO tmp FROM users", "SELECT INTO"},
		{"SELECT * FROM users NATURAL JOIN profiles", "NATURAL JOIN"},
		{"SELECT id FROM users WHERE email SIMILAR TO 'a'", "SIMILAR TO"},
		{"SELECT id FROM users WHERE (email, id) = ('a', 1)", "public.users.email"},
		{"SELECT id FROM users WHERE email::text = 'a'", "type cast"},
		{"SELECT id FROM users WHERE email = 'a' OR email ~ 'b'", "operator ~"},
		{"SELECT max(email) FROM users", "function argument"},
		{"SELECT id FROM users WHERE email IN (SELECT e FROM t)", "subquery comparison"},
		{"SELECT row_to_json(users.*) FROM users", "public.users"},
		{"SELECT * FROM users WHERE email = 'a' GROUP BY 1", "GROUP BY"},
		{"SELECT * FROM users WHERE", "could not be parsed"},
	}
	for _, c := range cases {
		an := a.Analyze(c.sql, 0)
		if an.Reject == "" {
			t.Errorf("%s: not rejected; sent %s", c.sql, an.SQL)
			continue
		}
		if !strings.Contains(an.Reject, c.want) {
			t.Errorf("%s: reason %q does not contain %q", c.sql, an.Reject, c.want)
		}
		if !strings.HasPrefix(an.SQL, "DO $fpreject$") || !strings.Contains(an.SQL, "'0A000'") {
			t.Errorf("%s: SQL = %s", c.sql, an.SQL)
		}
		for _, v := range []string{"'a%'", "'123'"} {
			if strings.Contains(an.Reject, v) {
				t.Errorf("%s: reason echoes a value", c.sql)
			}
		}
	}
}

func TestAnalyzeMultiStatement(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	an := a.Analyze("BEGIN; SELECT id FROM users WHERE email LIKE 'x%'; COMMIT", 0)
	if an.Reject == "" || !strings.Contains(an.SQL, "BEGIN") || !strings.Contains(an.SQL, "RAISE EXCEPTION") || !strings.Contains(an.SQL, "COMMIT") {
		t.Fatalf("got %s", an.SQL)
	}
}

func TestAnalyzeCache(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	a.limit = 2
	x := a.Analyze("SELECT id FROM users WHERE email = $1", 0)
	if a.Analyze("SELECT id FROM users WHERE email = $1", 0) != x {
		t.Fatal("not cached")
	}
	a.Analyze("SELECT 1 FROM users", 0)
	a.Analyze("SELECT 2 FROM users", 0)
	if len(a.cache) != 2 || a.lru.Len() != 2 {
		t.Fatalf("cache size %d", len(a.cache))
	}
}

func TestRejectSQLQuoting(t *testing.T) {
	s := RejectSQL("0A000", "it's bad")
	if !strings.Contains(s, "it''s bad") {
		t.Fatal(s)
	}
}

func FuzzAnalyze(f *testing.F) {
	a, _, _ := newTestAnalyzer(f)
	for _, s := range []string{
		"SELECT * FROM users WHERE email = $1",
		"INSERT INTO users (email) VALUES ('x')",
		"UPDATE users SET email = 'x' WHERE email IN ('a', $2)",
		"WITH a AS (SELECT * FROM users) SELECT * FROM a, users WHERE users.email = 'b'",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		an := a.Analyze(sql, 0)
		if an.Params != nil && len(an.Params) < an.ClientParams {
			t.Fatalf("params shorter than client params")
		}
	})
}

// Phase 2 finding: an unqualified name that the session's search_path could
// resolve to a protected table in another schema was treated as public and
// forwarded unprotected.
func TestAnalyzeSchemaAmbiguity(t *testing.T) {
	src := strings.Replace(analyzePolicy, "    public.users:", "    crm.contacts:\n      primary_key: id\n      columns:\n        phone: { encrypt: true }\n    public.users:", 1)
	p, err := policy.Parse("p", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	kr, _ := crypto.NewKeyring(bytes.Repeat([]byte{9}, 32))
	a := NewAnalyzer(p, kr, func(string) []string { return nil })
	for _, sql := range []string{
		"INSERT INTO contacts (id, phone) VALUES (1, '555-0100')",
		"SELECT phone FROM contacts",
		"UPDATE contacts SET phone = '1'",
		"COPY contacts FROM STDIN",
		"SELECT * FROM users WHERE id IN (SELECT id FROM contacts)",
	} {
		an := a.Analyze(sql, 0)
		if an.Reject == "" || !strings.Contains(an.Reject, "crm.contacts") {
			t.Errorf("%s: not refused (reject=%q)", sql, an.Reject)
		}
	}
	// Qualified names still work, and public tables still resolve.
	if an := a.Analyze("INSERT INTO crm.contacts (id, phone) VALUES (1, '555-0100')", 0); an.Reject != "" || strings.Contains(an.SQL, "555-0100") {
		t.Errorf("qualified insert: reject=%q sql=%s", an.Reject, an.SQL)
	}
	if an := a.Analyze("INSERT INTO users (id, email) VALUES (1, 'a@b.c')", 0); an.Reject != "" || strings.Contains(an.SQL, "a@b.c") {
		t.Errorf("public insert: reject=%q", an.Reject)
	}
}

// Phase 2 finding: a view, rule or inheritance child created on the server
// could carry plaintext into a protected table under another name.
func TestAnalyzeDependents(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	gen := uint64(1)
	deps := map[string]string{}
	a.Dependents = func() map[string]string { return deps }
	a.Generation = func() uint64 { return gen }

	sql := "INSERT INTO users_v (email) VALUES ('plain@example.com')"
	if an := a.Analyze(sql, 0); an.Reject != "" {
		t.Fatalf("before the view exists: %q", an.Reject)
	}
	// The catalog reloads and finds the view: the cached analysis must not
	// be reused.
	deps = map[string]string{"public.users_v": "public.users", "archive.users_2024": "public.users"}
	gen++
	for _, q := range []string{
		sql,
		"UPDATE users_v SET email = 'x'",
		"SELECT * FROM users_v",
		"INSERT INTO archive.users_2024 (email) VALUES ('p@example.com')",
		"INSERT INTO users_2024 (email) VALUES ('p@example.com')",
	} {
		if an := a.Analyze(q, 0); !strings.Contains(an.Reject, "through a view, rule or inheritance") {
			t.Errorf("%s: reject=%q", q, an.Reject)
		}
	}
	if an := a.Analyze("SELECT 1 FROM other", 0); an.Reject != "" {
		t.Errorf("unrelated: %q", an.Reject)
	}
}

// Review check: a protected write hidden after another statement in one
// simple query, or in a writable CTE, is still rewritten or refused.
func TestAnalyzeIndirectWrites(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	const v = "smuggled@example.com"
	for _, sql := range []string{
		"SELECT 1; INSERT INTO users (email) VALUES ('" + v + "')",
		"WITH x AS (INSERT INTO users (email) VALUES ('" + v + "') RETURNING id) SELECT * FROM x",
		"WITH x AS (UPDATE users SET email = '" + v + "' RETURNING id) SELECT 1",
		"INSERT INTO users (email) SELECT '" + v + "'",
		"INSERT INTO users (email) VALUES ('" + v + "') ON CONFLICT (id) DO UPDATE SET email = '" + v + "'",
		"PREPARE p AS INSERT INTO users (email) VALUES ('" + v + "')",
		"CREATE FUNCTION f() RETURNS void AS $$ INSERT INTO users (email) VALUES ('" + v + "') $$ LANGUAGE sql",
		"DO $$BEGIN INSERT INTO users (email) VALUES ('" + v + "'); END$$",
		"MERGE INTO users u USING (SELECT 1 AS id) s ON u.id = s.id WHEN NOT MATCHED THEN INSERT (email) VALUES ('" + v + "')",
		"COPY users (email) FROM STDIN",
		"CREATE TABLE t AS SELECT email FROM users",
		"CREATE RULE r AS ON INSERT TO orders DO ALSO INSERT INTO users (email) VALUES ('" + v + "')",
		"CREATE VIEW vv AS SELECT * FROM users",
		"CREATE TRIGGER t BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION f()",
	} {
		an := a.Analyze(sql, 0)
		if an.Reject == "" && strings.Contains(an.SQL, v) {
			t.Errorf("plaintext forwarded: %s\n  -> %s", sql, an.SQL)
		}
	}
}

// Phase 2 finding: DO blocks and functions running dynamic SQL could write
// plaintext into a protected table without naming it, and the prefilter
// skipped them without parsing.
func TestAnalyzeDynamicSQL(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	for _, sql := range []string{
		"DO $$BEGIN EXECUTE 'INSERT INTO us' || 'ers (email) VALUES (''x@y.z'')'; END$$",
		"/* c */ do 'begin execute ''select 1''; end'",
		"CREATE FUNCTION f(e text) RETURNS void AS $$BEGIN EXECUTE format('INSERT INTO %I (email) VALUES ($1)', 'us'||'ers') USING e; END$$ LANGUAGE plpgsql",
		"CREATE OR REPLACE PROCEDURE p() AS $$ SELECT dblink_exec('dbname=x', 'insert into us' || 'ers values (1)') $$ LANGUAGE sql",
	} {
		if an := a.Analyze(sql, 0); !strings.Contains(an.Reject, "dynamic SQL") {
			t.Errorf("%s: reject=%q", sql, an.Reject)
		}
	}
	// Code without dynamic SQL that does not mention a protected table is
	// still allowed, and ordinary statements are not parsed needlessly.
	for _, sql := range []string{
		"DO $$BEGIN RAISE NOTICE 'hi'; END$$",
		"CREATE FUNCTION add(a int, b int) RETURNS int AS 'SELECT a + b' LANGUAGE sql",
	} {
		if an := a.Analyze(sql, 0); an.Reject != "" {
			t.Errorf("%s: reject=%q", sql, an.Reject)
		}
	}
	if !hasWord("select 1; do $$x$$", "do") || hasWord("select done, todo from t", "do") || hasWord("select dofoo", "do") {
		t.Error("hasWord")
	}
}

// TestCountParams: the highest $n, ignoring $n inside strings, comments and
// dollar quotes.
func TestCountParams(t *testing.T) {
	cases := map[string]int{
		"SELECT 1":                                 0,
		"SELECT * FROM t LIMIT $1 OFFSET $2":       2,
		"SELECT $3, $1":                            3,
		"SELECT '$9' || $1 -- $8\n":                1,
		"SELECT $$ $7 $$, $2":                      2,
		"SELECT * FROM t WHERE a = $1 AND b = $12": 12,
		"not sql at all $4":                        4, // the scanner is lexical
	}
	for sql, want := range cases {
		if got := countParams(sql); got != want {
			t.Errorf("countParams(%q) = %d, want %d", sql, got, want)
		}
	}
}

// TestAnalyzeRejectUndeclaredParams: lib/pq declares no parameter types in
// Parse. A refused statement must still report the client's parameter count,
// so the client gets the refusal rather than a driver-side count mismatch.
func TestAnalyzeRejectUndeclaredParams(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	for sql, want := range map[string]int{
		"SELECT id FROM users ORDER BY email LIMIT $1 OFFSET $2": 2,
		"SELECT id FROM users WHERE email LIKE $1":               1,
		"SELECT id FROM users WHERE email = $1 AND (":            1, // unparsable
	} {
		an := a.Analyze(sql, 0)
		if an.Reject == "" {
			t.Fatalf("%s: expected rejection", sql)
		}
		if an.ClientParams != want {
			t.Errorf("%s: client params = %d, want %d", sql, an.ClientParams, want)
		}
	}
}

// TestAnalyzeUndecryptableShapes: result columns PostgreSQL reports without a
// source table, so the proxy could not decrypt them, nor alert on canaries,
// apply the decrypt limit or audit the read. Found by an external review; an
// integration probe showed UNION ALL returning envelopes to a plaintext caller.
func TestAnalyzeUndecryptableShapes(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	for _, sql := range []string{
		"SELECT email FROM users UNION ALL SELECT email FROM users",
		"SELECT note FROM orders UNION ALL SELECT email FROM users",
		"SELECT id FROM orders UNION ALL SELECT id, email FROM users",
		"SELECT email FROM users INTERSECT ALL SELECT email FROM users",
		"SELECT u FROM users u",
		"SELECT users FROM users",
		"SELECT to_json(u) FROM users u",
		"SELECT row_to_json(x) FROM (SELECT email FROM users) x",
		"SELECT to_json(u.*) FROM users u",
		"WITH x AS (SELECT email FROM users) SELECT x FROM x",
	} {
		if an := a.Analyze(sql, 0); an.Reject == "" {
			t.Errorf("%s: expected rejection, got %s", sql, an.SQL)
		}
	}
}

// TestAnalyzeDefaultDeny: statement types the walker does not model are
// refused when they name a protected table, unless they cannot move values.
func TestAnalyzeDefaultDeny(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	for _, sql := range []string{
		"CREATE TRIGGER t BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION f()",
		"ALTER TABLE users SET SCHEMA archive",
		"ALTER TABLE users RENAME TO people",
		"ALTER TABLE users RENAME COLUMN email TO mail",
		"ALTER TABLE users ALTER COLUMN email SET DEFAULT 'plain@example.com'",
		"ALTER TABLE users ALTER COLUMN ssn TYPE varchar(20)",
		"ALTER TABLE users DROP COLUMN email",
		"ALTER TABLE users INHERIT people",
		"CREATE POLICY p ON users USING (email = current_user)",
		"CREATE STATISTICS s ON email, ssn FROM users",
	} {
		if an := a.Analyze(sql, 0); an.Reject == "" {
			t.Errorf("%s: expected rejection", sql)
		}
	}
	for _, sql := range []string{
		"ALTER TABLE users ADD COLUMN nickname text",
		"ALTER TABLE users ALTER COLUMN plan SET DEFAULT 'pro'",
		"ALTER TABLE users RENAME COLUMN plan TO tier",
		"CREATE INDEX ON users (created_at)",
		"TRUNCATE users",
		"LOCK TABLE users IN SHARE MODE",
		"GRANT SELECT ON users TO analytics",
		"VACUUM ANALYZE users",
		"COMMENT ON TABLE users IS 'people'",
		"DROP TABLE users",
		"CREATE TRIGGER t BEFORE INSERT ON orders FOR EACH ROW EXECUTE FUNCTION f()",
		"ALTER TABLE orders RENAME TO purchases",
	} {
		if an := a.Analyze(sql, 0); an.Reject != "" {
			t.Errorf("%s: rejected: %s", sql, an.Reject)
		}
	}
}

func TestAnalyzeCacheSkipsLargeStatements(t *testing.T) {
	a, _, _ := newTestAnalyzer(t)
	big := "SELECT email FROM users WHERE id IN (" + strings.Repeat("1,", maxCachedSQL/2) + "1)"
	a.Analyze(big, 0)
	a.Analyze("SELECT email FROM users WHERE id = 1", 0)
	if a.lru.Len() != 1 {
		t.Fatalf("cache holds %d entries, want only the small statement", a.lru.Len())
	}
}
