//go:build integration

package integration

// Regression tests for the Phase 2 security review (docs/security-review.md).

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"go.mongodb.org/mongo-driver/v2/bson"
)

const hSentinel = "hardening-sentinel@example.com"

func withLimits(limits string) func(string) string {
	return func(src string) string { return src + "limits:\n" + limits }
}

// expectClosed asserts the peer closes c within d.
func expectClosed(t *testing.T, c net.Conn, d time.Duration, what string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 4096)
	for {
		_, err := c.Read(buf)
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("%s: connection still open after %v", what, d)
		}
		return
	}
}

// H-1: views, rules and inheritance children reach a protected table under
// another name.
func TestPGHardeningDependents(t *testing.T) {
	db := newPGDB(t, usersDDL+`
CREATE VIEW users_v AS SELECT * FROM users;
CREATE VIEW users_vv AS SELECT id, email FROM users_v;
CREATE TABLE users_child () INHERITS (users);
CREATE TABLE signups (email text);
CREATE RULE copy_signup AS ON INSERT TO signups DO ALSO INSERT INTO users (email) VALUES (NEW.email);
`)
	p := startProxy(t, db, proxyOpts{})
	ctx := context.Background()
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeExec)
	for _, sql := range []string{
		"INSERT INTO users_v (email) VALUES ('" + hSentinel + "')",
		"INSERT INTO users_vv (email) VALUES ('" + hSentinel + "')",
		"INSERT INTO users_child (email) VALUES ('" + hSentinel + "')",
		"INSERT INTO public.signups (email) VALUES ('" + hSentinel + "')",
		"UPDATE users_v SET email = '" + hSentinel + "'",
		"SELECT email FROM users_v",
	} {
		_, err := c.Exec(ctx, sql)
		if sqlstate(err) != "0A000" {
			t.Errorf("%s: got %v", sql, err)
		}
		var one int
		if err := c.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
			t.Fatalf("session unusable: %v", err)
		}
	}
	// The protected table itself still works.
	if _, err := c.Exec(ctx, "INSERT INTO users (email) VALUES ($1)", "ok@example.com"); err != nil {
		t.Fatal(err)
	}
	assertNoSentinel(t, db)
}

// H-2: an unqualified name could resolve, through search_path, to a
// protected table outside public.
func TestPGHardeningSearchPath(t *testing.T) {
	db := newPGDB(t, usersDDL+`
CREATE SCHEMA crm;
CREATE TABLE crm.contacts (id int PRIMARY KEY, phone text);
GRANT USAGE ON SCHEMA crm TO app_rw;
GRANT ALL ON crm.contacts TO app_rw;
`)
	p := startProxy(t, db, proxyOpts{policyEdit: func(src string) string {
		return strings.Replace(src, "    public.users:\n", "    crm.contacts:\n      primary_key: id\n      columns:\n        phone: { encrypt: true }\n    public.users:\n", 1)
	}})
	ctx := context.Background()
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeSimpleProtocol)
	if _, err := c.Exec(ctx, "SET search_path = crm, public"); err != nil {
		t.Fatal(err)
	}
	_, err := c.Exec(ctx, "INSERT INTO contacts (id, phone) VALUES (1, '"+hSentinel+"')")
	if sqlstate(err) != "0A000" || !strings.Contains(err.Error(), "crm.contacts") {
		t.Fatalf("unqualified insert: %v", err)
	}
	if _, err := c.Exec(ctx, "INSERT INTO crm.contacts (id, phone) VALUES (2, '555-0100')"); err != nil {
		t.Fatalf("qualified insert: %v", err)
	}
	var phone string
	if err := db.admin(t).QueryRow(ctx, "SELECT phone FROM crm.contacts WHERE id = 2").Scan(&phone); err != nil || !strings.HasPrefix(phone, "enc:v1:") {
		t.Fatalf("stored %q, %v", phone, err)
	}
	assertNoSentinel(t, db)
}

func assertNoSentinel(t *testing.T, db *pgDB) {
	t.Helper()
	a := db.admin(t)
	defer a.Close(context.Background())
	var n int
	if err := a.QueryRow(context.Background(), "SELECT count(*) FROM users WHERE email = $1", hSentinel).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("plaintext sentinel stored in users (%d rows)", n)
	}
}

// H-3: connection limit, handshake timeout and message size cap.
func TestPGHardeningLimits(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{policyEdit: withLimits("  max_connections: 2\n  handshake_timeout: 1s\n  max_message_bytes: 1048576\n")})
	ctx := context.Background()

	// A client that connects and says nothing is dropped after the
	// handshake timeout.
	idle, err := net.Dial("tcp", p.pgAddr)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	expectClosed(t, idle, 5*time.Second, "silent client")
	if el := time.Since(start); el > 4*time.Second {
		t.Fatalf("closed after %v", el)
	}

	// Two connections fill the limit; a third is refused; closing one
	// frees a slot.
	c1 := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeExec)
	c2 := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeExec)
	if c3, err := pgx.Connect(ctx, p.pgDSN(db, "app_rw", "app_rw")); err == nil {
		c3.Close(ctx)
		t.Fatal("third connection accepted over max_connections 2")
	}
	c2.Close(ctx)
	time.Sleep(200 * time.Millisecond)
	c3 := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeExec)

	// A message over max_message_bytes closes that connection only.
	_, err = c1.Exec(ctx, "SELECT '"+strings.Repeat("x", 2<<20)+"'")
	if err == nil {
		t.Fatal("2 MiB query accepted over a 1 MiB limit")
	}
	var one int
	if err := c3.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
		t.Fatalf("other session affected: %v", err)
	}
}

// H-4 and H-5: MongoDB commands that reach a protected collection outside
// their first field, explain, and duplicate keys.
func TestMongoHardeningRejections(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name})
	ctx := context.Background()
	client := p.mongoClient(t, name, "app_rw")
	db := client.Database(name)
	if _, err := db.Collection("plain").InsertOne(ctx, bson.D{{Key: "email", Value: hSentinel}}); err != nil {
		t.Fatal(err)
	}
	cmds := map[string]bson.D{
		"$merge string": {{Key: "aggregate", Value: "plain"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$merge", Value: "customers"}}}}, {Key: "cursor", Value: bson.D{}}},
		"$out other db": {{Key: "aggregate", Value: "plain"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$out", Value: bson.D{{Key: "db", Value: name}, {Key: "coll", Value: "customers"}}}}}}, {Key: "cursor", Value: bson.D{}}},
		"mapReduce out": {{Key: "mapReduce", Value: "plain"}, {Key: "map", Value: "function(){emit(this._id,this.email)}"}, {Key: "reduce", Value: "function(k,v){return v[0]}"}, {Key: "out", Value: bson.D{{Key: "replace", Value: "customers"}}}},
		"explain find":  {{Key: "explain", Value: bson.D{{Key: "find", Value: "customers"}, {Key: "filter", Value: bson.D{{Key: "email", Value: hSentinel}}}}}},
		"duplicate u": {{Key: "update", Value: "customers"}, {Key: "updates", Value: bson.A{bson.D{
			{Key: "q", Value: bson.D{}}, {Key: "u", Value: bson.D{{Key: "$set", Value: bson.D{{Key: "x", Value: 1}}}}},
			{Key: "u", Value: bson.D{{Key: "$set", Value: bson.D{{Key: "email", Value: hSentinel}}}}},
		}}}},
		"create view": {{Key: "create", Value: "v"}, {Key: "viewOn", Value: "customers"}, {Key: "pipeline", Value: bson.A{}}},
	}
	for label, cmd := range cmds {
		err := db.RunCommand(ctx, cmd).Err()
		if !isBadValue(err) {
			t.Errorf("%s: got %v", label, err)
		}
	}
	// renameCollection runs against admin; the proxy refuses it first.
	err := client.Database("admin").RunCommand(ctx, bson.D{
		{Key: "renameCollection", Value: name + ".plain"}, {Key: "to", Value: name + ".customers"},
	}).Err()
	if !isBadValue(err) {
		t.Errorf("renameCollection: got %v", err)
	}
	// The session stays usable and nothing reached the protected collection.
	n, err := db.Collection("customers").CountDocuments(ctx, bson.D{})
	if err == nil {
		t.Logf("count on protected collection unexpectedly allowed (%d)", n)
	}
	raw := mongoAdmin(t).Database(name).Collection("customers")
	if c, err := raw.CountDocuments(ctx, bson.D{{Key: "email", Value: hSentinel}}); err != nil || c != 0 {
		t.Fatalf("plaintext reached customers: %d %v", c, err)
	}
}

// H-6: legacy opcodes and OP_QUERY commands bypassed the rewriter.
func TestMongoHardeningLegacyOpcodes(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name, policyEdit: withLimits("  max_message_bytes: 1048576\n")})
	msg := func(opcode int32, body []byte) []byte {
		b := make([]byte, 16, 16+len(body))
		binary.LittleEndian.PutUint32(b[0:], uint32(16+len(body)))
		binary.LittleEndian.PutUint32(b[4:], 7)
		binary.LittleEndian.PutUint32(b[12:], uint32(opcode))
		return append(b, body...)
	}
	cstr := func(s string) []byte { return append([]byte(s), 0) }
	doc, _ := bson.Marshal(bson.D{{Key: "email", Value: hSentinel}})
	insertCmd, _ := bson.Marshal(bson.D{{Key: "insert", Value: "customers"}, {Key: "documents", Value: bson.A{bson.D{{Key: "email", Value: hSentinel}}}}})

	opQuery := append([]byte{0, 0, 0, 0}, cstr(name+".$cmd")...)
	opQuery = append(opQuery, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)
	opQuery = append(opQuery, insertCmd...)
	opInsert := append([]byte{0, 0, 0, 0}, cstr(name+".customers")...)
	opInsert = append(opInsert, doc...)

	for label, m := range map[string][]byte{
		"OP_QUERY insert":  msg(2004, opQuery),
		"OP_INSERT":        msg(2002, opInsert),
		"oversized OP_MSG": msg(2013, make([]byte, 2<<20)),
	} {
		c, err := net.Dial("tcp", p.mongoAddr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(m); err != nil && !errors.Is(err, io.EOF) {
			t.Logf("%s: write: %v", label, err)
		}
		expectClosed(t, c, 5*time.Second, label)
		_ = c.Close()
	}
	raw := mongoAdmin(t).Database(name).Collection("customers")
	if c, err := raw.CountDocuments(context.Background(), bson.D{}); err != nil || c != 0 {
		t.Fatalf("legacy write reached customers: %d %v", c, err)
	}
	// Normal clients still work.
	if _, err := p.mongoClient(t, name, "app_rw").Database(name).Collection("customers").InsertOne(context.Background(), bson.D{{Key: "email", Value: "ok@example.com"}}); err != nil {
		t.Fatal(err)
	}
}

// H-7: DO blocks and functions with dynamic SQL can write into a
// protected table without naming it.
func TestPGHardeningDynamicSQL(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	ctx := context.Background()
	c := connect(t, p.pgDSN(db, "app_rw", "app_rw"), pgx.QueryExecModeSimpleProtocol)
	for _, sql := range []string{
		"DO $$BEGIN EXECUTE 'INSERT INTO us' || 'ers (email) VALUES (''" + hSentinel + "'')'; END$$",
		"DO 'BEGIN EXECUTE format(''INSERT INTO %I (email) VALUES (%L)'', ''us''||''ers'', ''" + hSentinel + "''); END'",
	} {
		_, err := c.Exec(ctx, sql)
		if sqlstate(err) != "0A000" || !strings.Contains(err.Error(), "dynamic SQL") {
			t.Errorf("%s: got %v", sql, err)
		}
	}
	// A DO block without dynamic SQL still runs.
	if _, err := c.Exec(ctx, "DO $$BEGIN RAISE NOTICE 'ok'; END$$"); err != nil {
		t.Fatal(err)
	}
	assertNoSentinel(t, db)
}
