//go:build integration

package integration

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"go.mongodb.org/mongo-driver/v2/bson"
)

const sentinel = "LEAKCHECK-7f3a"

// checkNoSentinel fails if any artefact contains the sentinel.
func checkNoSentinel(t *testing.T, what, s string) {
	t.Helper()
	if strings.Contains(s, sentinel) || strings.Contains(strings.ToLower(s), strings.ToLower(sentinel)) {
		i := strings.Index(strings.ToLower(s), strings.ToLower(sentinel))
		lo, hi := max(0, i-120), min(len(s), i+60)
		t.Errorf("sentinel found in %s: ...%s...", what, s[lo:hi])
	}
}

func TestLeakPostgres(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{limit: 40})
	ctx := context.Background()
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeCacheStatement)
	simple := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeSimpleProtocol)
	an := connect(t, p.pgDSN(db, "analytics", "analytics"), pgx.QueryExecModeCacheStatement)

	// Plant a canary whose value carries the sentinel.
	fe := p.fieldKeys(t, "public.users", "email", "lower_trim")
	canary := sentinel + "-canary@canary.example.org"
	env, _ := fe.EncryptCanary(canary)
	admin := db.admin(t)
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, "INSERT INTO users (email, email__bidx) VALUES ($1, $2)", env, fe.BlindIndex(canary)); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 5; i++ {
		v := sentinel + "-" + string(rune('a'+i))
		if _, err := c.Exec(ctx, "INSERT INTO users (email, ssn, full_name) VALUES ($1, $2, $3)", v+"@example.com", v, v+" Name"); err != nil {
			t.Fatal(err)
		}
		if _, err := simple.Exec(ctx, "INSERT INTO users (email, ssn, full_name) VALUES ('"+v+"@lit.example.com', '"+v+"', '"+v+" Lit')"); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = c.Exec(ctx, "SELECT * FROM users WHERE email = $1", sentinel+"-a@example.com")
	_, _ = simple.Exec(ctx, "SELECT * FROM users WHERE email = '"+sentinel+"-a@example.com'")
	_, _ = c.Exec(ctx, "SELECT id FROM users WHERE email LIKE $1", sentinel+"%")
	_, _ = simple.Exec(ctx, "SELECT id FROM users WHERE email LIKE '"+sentinel+"%'")
	_, _ = simple.Exec(ctx, "SELECT id FROM users WHERE ssn = '"+sentinel+"'")
	_, _ = c.Exec(ctx, "UPDATE users SET full_name = $1 WHERE email = $2", sentinel+" Updated", sentinel+"-b@example.com")
	_, _ = c.Exec(ctx, "SELECT email FROM users WHERE email = $1", canary)
	_, _ = an.Exec(ctx, "SELECT email, ssn, full_name FROM users")
	_, _ = c.Exec(ctx, "SELECT email, ssn, full_name FROM users") // exceeds the limit of 40
	_, _ = simple.Exec(ctx, "SELECT email FROM users")

	time.Sleep(300 * time.Millisecond) // let alerts flush
	checkNoSentinel(t, "proxy logs", p.logs.String())
	audit, _ := os.ReadFile(p.auditPath)
	checkNoSentinel(t, "audit log", string(audit))
	if len(audit) == 0 {
		t.Error("audit log is empty")
	}
	alerts := strings.Join(p.alerts.all(), "\n")
	checkNoSentinel(t, "alert payloads", alerts)
	if !strings.Contains(alerts, "canary_read") {
		t.Error("canary alert missing")
	}

	// Direct dump of the database.
	if _, err := exec.LookPath("pg_dump"); err == nil {
		out, err := exec.Command("pg_dump", "--data-only", db.adminDSN).CombinedOutput()
		if err != nil {
			t.Fatalf("pg_dump: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "enc:v1:") {
			t.Fatal("pg_dump shows no ciphertext")
		}
		checkNoSentinel(t, "pg_dump", string(out))
	} else {
		rows, _ := admin.Query(ctx, "SELECT u::text FROM users u")
		var all strings.Builder
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			all.WriteString(s)
		}
		checkNoSentinel(t, "table contents", all.String())
	}
}

func TestLeakMongo(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name, limit: 40})
	ctx := context.Background()
	coll := p.mongoClient(t, name, "app_rw").Database(name).Collection("customers")
	fe := p.fieldKeys(t, name+".customers", "email", "lower_trim")
	canary := sentinel + "-canary@canary.example.org"
	env, _ := fe.EncryptCanary(canary)
	_, _ = mongoAdmin(t).Database(name).Collection("customers").InsertOne(ctx, bson.D{{Key: "email", Value: env}})
	for i := 0; i < 5; i++ {
		v := fmt.Sprintf("%s-%d", sentinel, i)
		if _, err := coll.InsertOne(ctx, bson.D{{Key: "email", Value: v + "@example.com"}, {Key: "address", Value: bson.D{{Key: "street", Value: v + " St"}}}}); err != nil {
			t.Fatal(err)
		}
	}
	_ = coll.FindOne(ctx, bson.D{{Key: "email", Value: bson.Regex{Pattern: sentinel}}}).Err()
	_ = coll.FindOne(ctx, bson.D{{Key: "address.street", Value: sentinel + "-1 St"}}).Err()
	_, _ = coll.UpdateOne(ctx, bson.D{{Key: "email", Value: sentinel + "-2@example.com"}}, bson.D{{Key: "$push", Value: bson.D{{Key: "email", Value: sentinel}}}})
	_ = p.mongoClient(t, name, "analytics").Database(name).Collection("customers").FindOne(ctx, bson.D{}).Err()
	for i := 0; i < 60; i++ { // exhaust the decrypt limit
		_ = coll.FindOne(ctx, bson.D{{Key: "email", Value: fmt.Sprintf("%s-%d@example.com", sentinel, i%5)}}).Err()
	}
	time.Sleep(300 * time.Millisecond)
	checkNoSentinel(t, "proxy logs", p.logs.String())
	b, _ := os.ReadFile(p.auditPath)
	checkNoSentinel(t, "audit log", string(b))
	checkNoSentinel(t, "alerts", strings.Join(p.alerts.all(), "\n"))
	if _, err := exec.LookPath("mongodump"); err != nil {
		t.Skip("mongodump not installed")
	}
	// With --db, mongodump authenticates against that database unless the URI
	// names an authSource; the admin credentials live in admin.
	dumpURI := mongoURI
	if !strings.Contains(dumpURI, "authSource=") {
		sep := "?"
		if strings.Contains(dumpURI, "?") {
			sep = "&"
		} else if !strings.HasSuffix(dumpURI, "/") {
			sep = "/?"
		}
		dumpURI += sep + "authSource=admin"
	}
	var stderr strings.Builder
	cmd := exec.Command("mongodump", "--uri", dumpURI, "--db", name, "--archive")
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("mongodump: %v\n%s", err, stderr.String())
	}
	if !strings.Contains(string(out), "enc:v1:") {
		t.Fatal("mongodump contains no ciphertext; wrong database?")
	}
	checkNoSentinel(t, "mongodump", string(out))
}
