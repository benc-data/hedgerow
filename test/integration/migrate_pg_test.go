//go:build integration

package integration

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/decoy"
	"github.com/benc-data/hedgerow/internal/migrate"
)

const plainUsersDDL = `
CREATE TABLE users (
  id serial PRIMARY KEY,
  email varchar(255) CONSTRAINT users_email_key UNIQUE,
  ssn varchar(11),
  full_name varchar(100),
  plan text NOT NULL DEFAULT 'free',
  created_at timestamptz NOT NULL DEFAULT now()
);`

func seedEmail(i int) string { return fmt.Sprintf("User%06d@Example.com", i) }
func seedSSN(i int) string {
	return fmt.Sprintf("900-%02d-%04d", i%100, i%10000) // area 900 is never issued
}
func seedName(i int) string { return fmt.Sprintf("Person %d Example", i) }

func seedRows(t *testing.T, db *pgDB, n int) {
	ctx := context.Background()
	admin := db.admin(t)
	defer admin.Close(ctx)
	rows := make([][]any, n)
	for i := range rows {
		rows[i] = []any{seedEmail(i + 1), seedSSN(i + 1), seedName(i + 1)}
	}
	if _, err := admin.CopyFrom(ctx, pgx.Identifier{"users"}, []string{"email", "ssn", "full_name"}, pgx.CopyFromRows(rows)); err != nil {
		t.Fatal(err)
	}
}

func rowCount() int {
	if s := os.Getenv("HEDGEROW_TEST_ROWS"); s != "" {
		n, _ := strconv.Atoi(s)
		return n
	}
	return 100_000
}

func TestPGMigrationLifecycle(t *testing.T) {
	n := rowCount()
	db := newPGDB(t, plainUsersDDL)
	seedRows(t, db, n)
	ctx := context.Background()
	admin := db.admin(t)
	defer admin.Close(ctx)

	// scan flags the personal-data columns from samples.
	findings, pks, err := migrate.PGScan(ctx, admin, 1000)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, f := range findings {
		kinds[f.Field] = f.Kind
	}
	if kinds["email"] != "email" || kinds["ssn"] != "ssn" || kinds["full_name"] != "name" || pks["public.users"] != "id" {
		t.Fatalf("scan findings = %v pks=%v", kinds, pks)
	}
	var draft bytes.Buffer
	_ = migrate.WriteDraftPolicy(&draft, migrate.DraftInput{PGFindings: findings, PGPrimaryKeys: pks})
	if strings.Contains(draft.String(), "Example.com") || !strings.Contains(draft.String(), "public.users:") {
		t.Fatalf("draft policy:\n%s", draft.String())
	}

	// prepare is idempotent.
	var out bytes.Buffer
	pre := &migrate.Env{Policy: mustPolicyForPrepare(t), Out: &out}
	for i := 0; i < 2; i++ {
		if err := migrate.PGPrepare(ctx, pre, admin, ""); err != nil {
			t.Fatalf("prepare #%d: %v\n%s", i+1, err, out.String())
		}
	}
	var conUnique bool
	_ = admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_email_key')`).Scan(&conUnique)
	if conUnique {
		t.Fatal("unique constraint not moved off the email column")
	}

	p := startProxy(t, db, proxyOpts{})
	env := &migrate.Env{Policy: p.policy, Keys: p.ring, Out: &out}

	// The app keeps writing through the proxy while backfill runs.
	app := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	var mu sync.Mutex
	lastName := map[int]string{}
	inserted := map[string]string{}
	stop := make(chan struct{})
	writerDone := make(chan error, 1)
	go func() {
		i := 0
		for {
			select {
			case <-stop:
				writerDone <- nil
				return
			default:
			}
			i++
			id := 1 + (i*7919)%n
			name := fmt.Sprintf("Updated %d-%d", id, i)
			if _, err := app.Exec(ctx, "UPDATE users SET full_name = $1 WHERE id = $2", name, id); err != nil {
				writerDone <- err
				return
			}
			email := fmt.Sprintf("new%06d@example.org", i)
			if _, err := app.Exec(ctx, "INSERT INTO users (email, ssn, full_name) VALUES ($1, $2, $3)", email, "000-00-0000", "New Person"); err != nil {
				writerDone <- err
				return
			}
			// Lookups by email find rows written through the proxy at once;
			// rows still waiting for backfill have no blind index yet.
			var got string
			if err := app.QueryRow(ctx, "SELECT full_name FROM users WHERE email = $1", strings.ToUpper(email)).Scan(&got); err != nil || got != "New Person" {
				writerDone <- fmt.Errorf("lookup during backfill: %q %w", got, err)
				return
			}
			mu.Lock()
			lastName[id] = name
			inserted[email] = "New Person"
			mu.Unlock()
		}
	}()

	start := time.Now()
	if err := migrate.PGBackfill(ctx, env, admin, "", migrate.BackfillOptions{Batch: 500}); err != nil {
		t.Fatalf("backfill: %v\n%s", err, out.String())
	}
	time.Sleep(200 * time.Millisecond)
	close(stop)
	if err := <-writerDone; err != nil {
		t.Fatalf("app writer: %v", err)
	}
	t.Logf("backfill of %d rows took %v with %d concurrent updates", n, time.Since(start), len(lastName))
	if !strings.Contains(out.String(), "rows done") && !strings.Contains(out.String(), "finished") {
		t.Fatalf("no progress output:\n%s", out.String())
	}

	reps, err := migrate.PGVerify(ctx, env, admin, "", 500)
	if err != nil || len(reps) != 1 || !reps[0].OK() {
		t.Fatalf("verify: %+v %v\n%s", reps, err, out.String())
	}

	// No concurrent update was lost, and seeded values read back intact.
	for id, name := range lastName {
		var got string
		if err := app.QueryRow(ctx, "SELECT full_name FROM users WHERE id = $1", id).Scan(&got); err != nil || got != name {
			t.Fatalf("lost update for id %d: got %q want %q (%v)", id, got, name, err)
		}
	}
	for _, i := range []int{1, n / 2, n} {
		var email, ssn string
		if err := app.QueryRow(ctx, "SELECT email, ssn FROM users WHERE email = $1", seedEmail(i)).Scan(&email, &ssn); err != nil || email != seedEmail(i) || ssn != seedSSN(i) {
			t.Fatalf("row %d after backfill: %q %q %v", i, email, ssn, err)
		}
	}

	// Decoys: plant, detect through the proxy, list, remove.
	denv := &decoy.Env{Policy: p.policy, Keys: p.ring, Out: &out}
	planted, err := decoy.PGPlant(ctx, denv, admin, "public.users", 5)
	if err != nil || len(planted) != 5 {
		t.Fatalf("plant: %v", err)
	}
	listed, err := decoy.PGList(ctx, denv, admin, "public.users")
	if err != nil || len(listed) != 5 {
		t.Fatalf("list: %d %v", len(listed), err)
	}
	var canaryEmail string
	if err := app.QueryRow(ctx, "SELECT email FROM users WHERE id = $1", planted[0]).Scan(&canaryEmail); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(canaryEmail, "@canary.example.org") {
		t.Fatalf("canary email %q", canaryEmail)
	}
	if _, _, ok := p.alerts.waitFor("canary_read", time.Second); !ok {
		t.Fatal("reading a canary did not alert within one second")
	}
	var ssn string
	_ = app.QueryRow(ctx, "SELECT ssn FROM users WHERE id = $1", planted[1]).Scan(&ssn)
	if !strings.HasPrefix(ssn, "666-") {
		t.Fatalf("canary ssn %q should use area 666", ssn)
	}
	// Canaries look like any other row at rest.
	var raw, rawBidx string
	_ = admin.QueryRow(ctx, "SELECT email, email__bidx FROM users WHERE id = $1", planted[0]).Scan(&raw, &rawBidx)
	if !crypto.IsEnvelope(raw) || len(rawBidx) != 32 {
		t.Fatal("canary row differs at rest")
	}
	if removed, err := decoy.PGRemove(ctx, denv, admin, "public.users"); err != nil || removed != 5 {
		t.Fatalf("remove: %d %v", removed, err)
	}
	_, _ = decoy.PGPlant(ctx, denv, admin, "public.users", 2) // rollback deletes these

	// Rollback restores every value, type and constraint.
	if err := migrate.PGRollback(ctx, env, admin, "", migrate.RollbackOptions{BackfillOptions: migrate.BackfillOptions{Batch: 1000}}); err != nil {
		t.Fatalf("rollback: %v\n%s", err, out.String())
	}
	types := map[string]string{}
	rows, _ := admin.Query(ctx, `SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = 'users'::regclass AND attnum > 0 AND NOT attisdropped`)
	for rows.Next() {
		var c, ty string
		_ = rows.Scan(&c, &ty)
		types[c] = ty
	}
	rows.Close()
	if types["email"] != "character varying(255)" || types["ssn"] != "character varying(11)" || types["full_name"] != "character varying(100)" {
		t.Fatalf("types not restored: %v", types)
	}
	if _, ok := types["email__bidx"]; ok {
		t.Fatal("blind-index column not dropped")
	}
	_ = admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_email_key' AND contype = 'u')`).Scan(&conUnique)
	if !conUnique {
		t.Fatal("unique constraint not restored")
	}
	var metaLeft bool
	_ = admin.QueryRow(ctx, `SELECT to_regclass('field_protection_meta') IS NOT NULL`).Scan(&metaLeft)
	if metaLeft {
		t.Fatal("field_protection_meta not cleaned up")
	}
	var envelopes, canaries int
	_ = admin.QueryRow(ctx, `SELECT count(*) FROM users WHERE email LIKE 'enc:v1:%' OR ssn LIKE 'enc:v1:%' OR full_name LIKE 'enc:v1:%'`).Scan(&envelopes)
	_ = admin.QueryRow(ctx, `SELECT count(*) FROM users WHERE email LIKE '%@canary.example.org'`).Scan(&canaries)
	if envelopes != 0 || canaries != 0 {
		t.Fatalf("after rollback: %d encrypted rows, %d canaries", envelopes, canaries)
	}
	for id, name := range lastName {
		var got string
		_ = admin.QueryRow(ctx, "SELECT full_name FROM users WHERE id = $1", id).Scan(&got)
		if got != name {
			t.Fatalf("id %d after rollback: %q want %q", id, got, name)
		}
	}
	var mismatches int
	_ = admin.QueryRow(ctx, `SELECT count(*) FROM users WHERE id <= $1 AND (email <> format('User%s@Example.com', lpad(id::text, 6, '0')))`, n).Scan(&mismatches)
	if mismatches != 0 {
		t.Fatalf("%d seeded emails differ after rollback", mismatches)
	}
	var total int
	_ = admin.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&total)
	if total != n+len(inserted) {
		t.Fatalf("row count %d, want %d", total, n+len(inserted))
	}
	// A second rollback is a no-op.
	if err := migrate.PGRollback(ctx, env, admin, "", migrate.RollbackOptions{}); err != nil {
		t.Fatalf("second rollback: %v", err)
	}
	if strings.Contains(out.String(), "Example.com") || strings.Contains(out.String(), "Person ") {
		t.Fatal("CLI output contains a protected value")
	}
}

// mustPolicyForPrepare parses the test policy without starting a proxy.
func mustPolicyForPrepare(t *testing.T) *policyT {
	return parseTestPolicy(t)
}
