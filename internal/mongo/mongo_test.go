package mongo

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/policy"
	"github.com/benc-data/hedgerow/internal/protect"
)

const mongoPolicy = `version: 1
mode: enforce
keys: { provider: local, local: { root_key_file: x } }
canary: { email_domain: canary.example.org }
mongo:
  listen: x
  upstream: y
  collections:
    app.customers:
      fields:
        email:          { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        address.street: { encrypt: true, mask: redact }
`

func setup(t testing.TB) (*rewriter, *collInfo, *crypto.Keyring) {
	t.Helper()
	p, err := policy.Parse("p", []byte(mongoPolicy))
	if err != nil {
		t.Fatal(err)
	}
	kr, _ := crypto.NewKeyring(bytes.Repeat([]byte{4}, 32))
	return &rewriter{keys: kr}, newCollInfo("app.customers", p.Mongo.Collections["app.customers"]), kr
}

func hash(t testing.TB, kr *crypto.Keyring, v string) string {
	fk, _ := kr.For("app.customers", "email", "lower_trim")
	return fk.BlindIndex(v)
}

func isReject(err error) bool {
	var re *rejectError
	return errors.As(err, &re)
}

func TestClassify(t *testing.T) {
	_, ci, _ := setup(t)
	cases := map[string]relation{
		"email": relExact, "address.street": relExact, "address": relParent, "email__bidx": relBidx,
		"email.x": relInside, "address.0.street": relInside, "name": relNone, "address.city": relNone,
	}
	for p, want := range cases {
		if _, got := ci.classify(p); got != want {
			t.Errorf("classify(%q) = %d, want %d", p, got, want)
		}
	}
}

func TestRewriteFilter(t *testing.T) {
	rw, ci, kr := setup(t)
	h := hash(t, kr, "a@b.com")
	f := bson.D{
		{Key: "email", Value: " A@B.com"},
		{Key: "age", Value: int32(3)},
		{Key: "$or", Value: bson.A{
			bson.D{{Key: "email", Value: bson.D{{Key: "$in", Value: bson.A{"a@b.com", nil}}}}},
			bson.D{{Key: "email", Value: bson.D{{Key: "$ne", Value: "a@b.com"}}}},
		}},
		{Key: "email2", Value: "x"},
	}
	out, err := rw.rewriteFilter(ci, f)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := bson.MarshalExtJSON(out, false, false)
	s := string(b)
	if strings.Contains(s, "a@b.com") || strings.Contains(s, "A@B") {
		t.Fatalf("plaintext in filter: %s", s)
	}
	if !strings.Contains(s, `"email__bidx":"`+h+`"`) || !strings.Contains(s, `"$in":["`+h+`",null]`) || !strings.Contains(s, `"$ne":"`+h+`"`) {
		t.Fatalf("filter = %s", s)
	}
	// null equality stays on the field itself.
	out, _ = rw.rewriteFilter(ci, bson.D{{Key: "email", Value: nil}})
	if out[0].Key != "email" {
		t.Fatalf("null filter moved: %v", out)
	}
}

func TestRewriteFilterRejects(t *testing.T) {
	rw, ci, _ := setup(t)
	for name, f := range map[string]bson.D{
		"regex":        {{Key: "email", Value: bson.Regex{Pattern: "^a"}}},
		"$regex":       {{Key: "email", Value: bson.D{{Key: "$regex", Value: "^a"}}}},
		"$gt":          {{Key: "email", Value: bson.D{{Key: "$gt", Value: "a"}}}},
		"$exists":      {{Key: "email", Value: bson.D{{Key: "$exists", Value: true}}}},
		"number":       {{Key: "email", Value: int32(5)}},
		"no bidx":      {{Key: "address.street", Value: "Main St"}},
		"subdoc":       {{Key: "address", Value: bson.D{{Key: "street", Value: "x"}}}},
		"array path":   {{Key: "address.0.street", Value: "x"}},
		"$where":       {{Key: "$where", Value: "this.email == 'x'"}},
		"$expr":        {{Key: "$expr", Value: bson.D{}}},
		"bidx direct":  {{Key: "email__bidx", Value: "abc"}},
		"inside":       {{Key: "email.x", Value: "y"}},
		"nested $and":  {{Key: "$and", Value: bson.A{bson.D{{Key: "email", Value: bson.D{{Key: "$lt", Value: "z"}}}}}}},
		"$in non-str":  {{Key: "email", Value: bson.D{{Key: "$in", Value: bson.A{int32(1)}}}}},
		"$in non-arr":  {{Key: "email", Value: bson.D{{Key: "$in", Value: "x"}}}},
		"$or non-docs": {{Key: "$or", Value: bson.A{"x"}}},
	} {
		_, err := rw.rewriteFilter(ci, f)
		if !isReject(err) {
			t.Errorf("%s: expected rejection, got %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), "Main St") || strings.Contains(err.Error(), "^a") {
			t.Errorf("%s: error echoes a value: %v", name, err)
		}
	}
	if _, err := rw.rewriteFilter(ci, bson.D{{Key: "address", Value: bson.D{{Key: "$exists", Value: true}}}}); err != nil {
		t.Errorf("$exists on a parent should be allowed: %v", err)
	}
}

func TestTransformDoc(t *testing.T) {
	rw, ci, kr := setup(t)
	doc := bson.D{
		{Key: "_id", Value: int32(1)},
		{Key: "email", Value: "Jane@X.org"},
		{Key: "address", Value: bson.D{{Key: "street", Value: "1 Main St"}, {Key: "city", Value: "Springfield"}}},
	}
	out, err := rw.transformDoc(ci, doc, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := bson.MarshalExtJSON(out, false, false)
	s := string(b)
	if strings.Contains(s, "Jane") || strings.Contains(s, "Main St") || !strings.Contains(s, "Springfield") {
		t.Fatalf("doc = %s", s)
	}
	if !strings.Contains(s, `"email__bidx":"`+hash(t, kr, "jane@x.org")+`"`) {
		t.Fatalf("missing bidx: %s", s)
	}
	if strings.Contains(s, "street__bidx") {
		t.Fatal("bidx added for a field without blind_index")
	}
	for name, d := range map[string]bson.D{
		"number":   {{Key: "email", Value: int64(1)}},
		"array":    {{Key: "address", Value: bson.A{bson.D{{Key: "street", Value: "x"}}}}},
		"set bidx": {{Key: "email__bidx", Value: "x"}},
	} {
		if _, err := rw.transformDoc(ci, d, ""); !isReject(err) {
			t.Errorf("%s: expected rejection, got %v", name, err)
		}
	}
}

func TestRewriteUpdate(t *testing.T) {
	rw, ci, _ := setup(t)
	u := bson.D{
		{Key: "$set", Value: bson.D{{Key: "email", Value: "new@x.org"}, {Key: "address.street", Value: "2 Elm"}, {Key: "name", Value: "N"}}},
		{Key: "$inc", Value: bson.D{{Key: "visits", Value: int32(1)}}},
	}
	out, err := rw.rewriteUpdate(ci, u, bson.D{{Key: "email", Value: "old@x.org"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := bson.MarshalExtJSON(out, false, false)
	s := string(b)
	if strings.Contains(s, "new@x.org") || strings.Contains(s, "2 Elm") || !strings.Contains(s, "email__bidx") {
		t.Fatalf("update = %s", s)
	}
	if strings.Contains(s, "$setOnInsert") {
		t.Fatal("$setOnInsert added although $set already sets email")
	}
	// Upsert keyed only by a protected field gets the encrypted value.
	out, err = rw.rewriteUpdate(ci, bson.D{{Key: "$set", Value: bson.D{{Key: "name", Value: "N"}}}}, bson.D{{Key: "email", Value: "up@x.org"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = bson.MarshalExtJSON(out, false, false)
	if !strings.Contains(string(b), `"$setOnInsert":{"email":"enc:v1:`) {
		t.Fatalf("upsert = %s", b)
	}
	// $unset also unsets the blind index; setting null unsets it too.
	out, _ = rw.rewriteUpdate(ci, bson.D{{Key: "$unset", Value: bson.D{{Key: "email", Value: ""}}}}, nil, false)
	b, _ = bson.MarshalExtJSON(out, false, false)
	if !strings.Contains(string(b), "email__bidx") {
		t.Fatalf("$unset = %s", b)
	}
	out, _ = rw.rewriteUpdate(ci, bson.D{{Key: "$set", Value: bson.D{{Key: "email", Value: nil}}}}, nil, false)
	b, _ = bson.MarshalExtJSON(out, false, false)
	if !strings.Contains(string(b), `"$unset":{"email__bidx"`) {
		t.Fatalf("$set null = %s", b)
	}
	// Replacement documents are transformed like inserts.
	out, _ = rw.rewriteUpdate(ci, bson.D{{Key: "email", Value: "r@x.org"}}, nil, false)
	if d := out.(bson.D); d[0].Value == "r@x.org" {
		t.Fatal("replacement not encrypted")
	}
	for name, upd := range map[string]any{
		"pipeline": bson.A{bson.D{{Key: "$set", Value: bson.D{}}}},
		"$push":    bson.D{{Key: "$push", Value: bson.D{{Key: "email", Value: "x"}}}},
		"$rename":  bson.D{{Key: "$rename", Value: bson.D{{Key: "old", Value: "email"}}}},
		"inside":   bson.D{{Key: "$set", Value: bson.D{{Key: "email.x", Value: "y"}}}},
		"number":   bson.D{{Key: "$set", Value: bson.D{{Key: "email", Value: int32(3)}}}},
		"bidx":     bson.D{{Key: "$set", Value: bson.D{{Key: "email__bidx", Value: "x"}}}},
	} {
		if _, err := rw.rewriteUpdate(ci, upd, nil, false); !isReject(err) {
			t.Errorf("%s: expected rejection, got %v", name, err)
		}
	}
}

func TestOpMsgRoundTrip(t *testing.T) {
	body, _ := bson.Marshal(bson.D{{Key: "insert", Value: "customers"}, {Key: "$db", Value: "app"}})
	d1, _ := bson.Marshal(bson.D{{Key: "a", Value: int32(1)}})
	d2, _ := bson.Marshal(bson.D{{Key: "b", Value: "x"}})
	m := &opMsgData{flags: flagChecksumPresent, body: body, seqs: []docSeq{{id: "documents", docs: []bson.Raw{d1, d2}}}}
	enc := m.encode()
	got, err := parseOpMsg(enc)
	if err != nil {
		t.Fatal(err)
	}
	if got.flags&flagChecksumPresent != 0 {
		t.Fatal("checksum flag must be cleared on re-encode")
	}
	if !bytes.Equal(got.body, body) || len(got.seqs) != 1 || got.seqs[0].id != "documents" || len(got.seqs[0].docs) != 2 {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	for _, bad := range [][]byte{nil, {0, 0, 0, 0}, {0, 0, 0, 0, 2}, append([]byte{0, 0, 0, 0, 0}, 99, 0, 0, 0)} {
		if _, err := parseOpMsg(bad); err == nil {
			t.Errorf("parsed malformed message %v", bad)
		}
	}
}

func TestOpQueryRoundTrip(t *testing.T) {
	q, _ := bson.Marshal(bson.D{{Key: "isMaster", Value: int32(1)}, {Key: "compression", Value: bson.A{"zstd"}}})
	in := &opQueryData{coll: "admin.$cmd", ret: -1, query: q}
	out, err := parseOpQuery(in.encode())
	if err != nil || out.coll != "admin.$cmd" || out.ret != -1 || !bytes.Equal(out.query, q) {
		t.Fatalf("round trip: %+v %v", out, err)
	}
}

func FuzzParseOpMsg(f *testing.F) {
	body, _ := bson.Marshal(bson.D{{Key: "find", Value: "customers"}, {Key: "$db", Value: "app"}})
	f.Add((&opMsgData{body: body}).encode())
	d1, _ := bson.Marshal(bson.D{{Key: "email", Value: "x"}})
	f.Add((&opMsgData{body: body, seqs: []docSeq{{id: "documents", docs: []bson.Raw{d1}}}}).encode())
	rw, ci, _ := setup(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseOpMsg(b)
		if err != nil {
			return
		}
		if _, err := parseOpMsg(m.encode()); err != nil {
			t.Fatalf("re-encoded message does not parse: %v", err)
		}
		var d bson.D
		if bson.Unmarshal(m.body, &d) == nil {
			_, _ = rw.rewriteFilter(ci, d)
			_, _ = rw.transformDoc(ci, d, "")
			_, _ = rw.rewriteUpdate(ci, d, d, true)
		}
	})
}

// Phase 2 findings: commands that name a protected collection outside their
// first field, including in another database and through $merge's string
// form, must be recognised.
func TestMentionsCollection(t *testing.T) {
	p, _ := policy.Parse("p", []byte(mongoPolicy))
	names := protectedNames(p)
	hits := []bson.D{
		{{Key: "aggregate", Value: "plain"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$merge", Value: "customers"}}}}},
		{{Key: "aggregate", Value: "plain"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$out", Value: bson.D{{Key: "db", Value: "app"}, {Key: "coll", Value: "customers"}}}}}}, {Key: "$db", Value: "other"}},
		{{Key: "renameCollection", Value: "app.customers"}, {Key: "to", Value: "app.moved"}},
		{{Key: "renameCollection", Value: "app.plain"}, {Key: "to", Value: "app.customers"}, {Key: "dropTarget", Value: true}},
		{{Key: "applyOps", Value: bson.A{bson.D{{Key: "op", Value: "i"}, {Key: "ns", Value: "app.customers"}, {Key: "o", Value: bson.D{{Key: "email", Value: "x"}}}}}}},
		{{Key: "mapReduce", Value: "plain"}, {Key: "out", Value: bson.D{{Key: "replace", Value: "customers"}}}},
		{{Key: "mapReduce", Value: "plain"}, {Key: "out", Value: "customers"}},
		{{Key: "cloneCollectionAsCapped", Value: "plain"}, {Key: "toCollection", Value: "customers"}},
		{{Key: "create", Value: "v"}, {Key: "viewOn", Value: "customers"}},
	}
	for i, cmd := range hits {
		if got := mentionsCollection(cmd, names); got != "app.customers" {
			t.Errorf("case %d (%s): got %q", i, cmd[0].Key, got)
		}
	}
	misses := []bson.D{
		{{Key: "aggregate", Value: "plain"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$match", Value: bson.D{{Key: "kind", Value: "customers"}}}}}}},
		{{Key: "renameCollection", Value: "app.a"}, {Key: "to", Value: "app.b"}},
	}
	for i, cmd := range misses {
		if got := mentionsCollection(cmd, names); got != "" {
			t.Errorf("miss %d: got %q", i, got)
		}
	}
	if !crossCollection["renamecollection"] || !crossCollection["applyops"] || !crossCollection["mapreduce"] {
		t.Error("cross-collection commands missing")
	}
}

func TestDupKey(t *testing.T) {
	if k := dupKey(bson.D{{Key: "q", Value: 1}, {Key: "u", Value: 2}, {Key: "q", Value: 3}}); k != "q" {
		t.Fatalf("got %q", k)
	}
	if k := dupKey(bson.D{{Key: "a", Value: 1}, {Key: "b", Value: 2}}); k != "" {
		t.Fatalf("got %q", k)
	}
}

// Phase 2 finding: OP_QUERY commands other than the handshake, and legacy
// write opcodes, were forwarded without inspection. MongoDB 5.0 and older
// execute them.
func TestLegacyQueryOnlyHandshake(t *testing.T) {
	s := &session{}
	enc := func(coll string, d bson.D) []byte {
		q, _ := bson.Marshal(d)
		return (&opQueryData{coll: coll, ret: -1, query: q}).encode()
	}
	for _, d := range []bson.D{
		{{Key: "isMaster", Value: int32(1)}},
		{{Key: "hello", Value: int32(1)}, {Key: "compression", Value: bson.A{"zstd"}}},
		{{Key: "$query", Value: bson.D{{Key: "ismaster", Value: int32(1)}}}},
	} {
		if _, ok := s.handleLegacyQuery(enc("admin.$cmd", d)); !ok {
			t.Errorf("handshake refused: %v", d)
		}
	}
	// compression is stripped from a $query-wrapped handshake too.
	out, ok := s.handleLegacyQuery(enc("admin.$cmd", bson.D{{Key: "$query", Value: bson.D{{Key: "isMaster", Value: int32(1)}, {Key: "compression", Value: bson.A{"zstd"}}}}}))
	if !ok {
		t.Fatal("wrapped handshake refused")
	}
	q, _ := parseOpQuery(out)
	if bytes.Contains(q.query, []byte("compression")) {
		t.Fatal("compression not stripped from wrapped handshake")
	}
	for name, body := range map[string][]byte{
		"insert command": enc("app.$cmd", bson.D{{Key: "insert", Value: "customers"}, {Key: "documents", Value: bson.A{bson.D{{Key: "email", Value: "plain@example.com"}}}}}),
		"wrapped insert": enc("app.$cmd", bson.D{{Key: "$query", Value: bson.D{{Key: "insert", Value: "customers"}}}}),
		"legacy find":    enc("app.customers", bson.D{{Key: "email", Value: "x"}}),
		"garbage":        {1, 2, 3},
	} {
		if _, ok := s.handleLegacyQuery(body); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func FuzzLegacyQuery(f *testing.F) {
	q, _ := bson.Marshal(bson.D{{Key: "isMaster", Value: int32(1)}, {Key: "compression", Value: bson.A{"zstd"}}})
	f.Add((&opQueryData{coll: "admin.$cmd", ret: -1, query: q}).encode())
	ins, _ := bson.Marshal(bson.D{{Key: "insert", Value: "customers"}})
	f.Add((&opQueryData{coll: "app.$cmd", ret: -1, query: ins}).encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		s := &session{}
		out, ok := s.handleLegacyQuery(b)
		if !ok {
			return
		}
		// Anything accepted must be a hello/isMaster command, possibly
		// wrapped in $query.
		q, err := parseOpQuery(out)
		if err != nil {
			t.Fatalf("accepted output does not parse: %v", err)
		}
		var d bson.D
		if err := bson.Unmarshal(q.query, &d); err != nil || len(d) == 0 {
			t.Fatalf("accepted output has no command: %v", err)
		}
		if d[0].Key == "$query" {
			inner, _ := d[0].Value.(bson.D)
			if len(inner) == 0 {
				t.Fatal("empty $query accepted")
			}
			d = inner
		}
		if n := strings.ToLower(d[0].Key); n != "hello" && n != "ismaster" {
			t.Fatalf("accepted command %q", d[0].Key)
		}
	})
}

func TestAuthConversation(t *testing.T) {
	s := &session{ps: &protect.Session{}, log: slog.New(slog.DiscardHandler)}
	ok := func(done bool) bson.D { return bson.D{{Key: "done", Value: done}, {Key: "ok", Value: 1.0}} }
	fail := bson.D{{Key: "ok", Value: 0.0}, {Key: "errmsg", Value: "Authentication failed."}}

	s.setCandidate("app_rw")
	if s.authReply(ok(false)) || s.ps.UserName() != "" {
		t.Fatal("caller set before the conversation finished")
	}
	s.authReply(fail)
	s.authReply(ok(true)) // a stray done:true with no candidate
	if s.ps.UserName() != "" {
		t.Fatalf("failed conversation set caller %q", s.ps.UserName())
	}

	s.setCandidate("analytics")
	s.authReply(ok(false))
	if s.authReply(ok(true)) || s.ps.UserName() != "analytics" {
		t.Fatalf("caller = %q, want analytics", s.ps.UserName())
	}
	s.setCandidate("analytics") // re-authenticating as the same user is harmless
	if s.authReply(ok(true)) {
		t.Fatal("same user closed the connection")
	}
	s.setCandidate("app_rw")
	if !s.authReply(ok(true)) {
		t.Fatal("a second, different user must close the connection")
	}
	if s.ps.UserName() != "analytics" {
		t.Fatalf("caller changed to %q", s.ps.UserName())
	}
	s.logoutReply(bson.D{{Key: "ok", Value: 1.0}})
	if s.ps.UserName() != "" {
		t.Fatal("logout kept the caller")
	}
}

func TestScramUser(t *testing.T) {
	for payload, want := range map[string]string{
		"n,,n=app_rw,r=abc":     "app_rw",
		"n,,n=we=2Cird=3Dx,r=1": "we,ird=x",
		"garbage":               "",
	} {
		if got := scramUser(bson.D{{Key: "payload", Value: bson.Binary{Data: []byte(payload)}}}); got != want {
			t.Errorf("scramUser(%q) = %q, want %q", payload, got, want)
		}
	}
}
