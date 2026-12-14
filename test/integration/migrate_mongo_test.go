//go:build integration

package integration

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/decoy"
	"github.com/benc-data/hedgerow/internal/migrate"
)

func seedStreet(i int) string { return fmt.Sprintf("%d Elm Street", i) }

func TestMongoMigrationLifecycle(t *testing.T) {
	n := rowCount()
	name := newMongoDB(t)
	ctx := context.Background()
	admin := mongoAdmin(t)
	coll := admin.Database(name).Collection("customers")
	if _, err := coll.Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "email", Value: 1}}, Options: options.Index().SetUnique(true).SetName("email_unique")}); err != nil {
		t.Fatal(err)
	}
	docs := make([]any, 0, 10_000)
	for i := 1; i <= n; i++ {
		docs = append(docs, bson.D{{Key: "_id", Value: i}, {Key: "email", Value: seedEmail(i)}, {Key: "full_name", Value: seedName(i)},
			{Key: "address", Value: bson.D{{Key: "street", Value: seedStreet(i)}, {Key: "city", Value: "Springfield"}}}, {Key: "plan", Value: "free"}})
		if len(docs) == cap(docs) || i == n {
			if _, err := coll.InsertMany(ctx, docs, options.InsertMany().SetOrdered(false)); err != nil {
				t.Fatal(err)
			}
			docs = docs[:0]
		}
	}

	// scan flags the personal-data fields.
	findings, err := migrate.MongoScan(ctx, admin, 1000)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, f := range findings {
		if f.Namespace == name+".customers" {
			kinds[f.Field] = f.Kind
		}
	}
	if kinds["email"] != "email" || kinds["full_name"] != "name" {
		t.Fatalf("scan findings = %v", kinds)
	}
	var draft bytes.Buffer
	_ = migrate.WriteDraftPolicy(&draft, migrate.DraftInput{MongoFindings: findings})
	if strings.Contains(draft.String(), "Example.com") || !strings.Contains(draft.String(), name+".customers:") {
		t.Fatalf("draft policy:\n%s", draft.String())
	}

	p := startProxy(t, nil, proxyOpts{mongoDB: name})
	var out bytes.Buffer
	env := &migrate.Env{Policy: p.policy, Keys: p.ring, Out: &out}
	for i := 0; i < 2; i++ { // idempotent
		if err := migrate.MongoPrepare(ctx, env, admin, ""); err != nil {
			t.Fatalf("prepare #%d: %v\n%s", i+1, err, out.String())
		}
	}
	idx := indexNames(t, coll)
	if idx["email_unique"] || !idx["fv_email_bidx"] {
		t.Fatalf("indexes after prepare: %v", idx)
	}
	// Lookups by blind index must use the index, not scan the collection.
	var plan bson.M
	if err := admin.Database(name).RunCommand(ctx, bson.D{{Key: "explain", Value: bson.D{{Key: "find", Value: "customers"},
		{Key: "filter", Value: bson.D{{Key: "email__bidx", Value: "0123456789abcdef0123456789abcdef"}}}}}}).Decode(&plan); err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(plan["queryPlanner"]); !strings.Contains(s, "IXSCAN") || !strings.Contains(s, "fv_email_bidx") {
		t.Fatalf("blind-index lookup does not use fv_email_bidx: %s", s)
	}

	// The app keeps writing through the proxy while backfill runs.
	app := p.mongoClient(t, name, "app_rw").Database(name).Collection("customers")
	var mu sync.Mutex
	lastPlan := map[int]string{}
	inserted := 0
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
			plan := fmt.Sprintf("plan-%d", i)
			// An update by a non-protected key on a not-yet-backfilled document.
			if _, err := app.UpdateOne(ctx, bson.D{{Key: "_id", Value: id}}, bson.D{{Key: "$set", Value: bson.D{{Key: "plan", Value: plan}}}}); err != nil {
				writerDone <- err
				return
			}
			email := fmt.Sprintf("new%06d@example.org", i)
			if _, err := app.InsertOne(ctx, bson.D{{Key: "_id", Value: n + i}, {Key: "email", Value: email}, {Key: "full_name", Value: "New Person"}}); err != nil {
				writerDone <- err
				return
			}
			var got bson.M
			if err := app.FindOne(ctx, bson.D{{Key: "email", Value: strings.ToUpper(email)}}).Decode(&got); err != nil || got["full_name"] != "New Person" {
				writerDone <- fmt.Errorf("lookup during backfill: %v %w", got, err)
				return
			}
			mu.Lock()
			lastPlan[id] = plan
			inserted++
			mu.Unlock()
		}
	}()
	start := time.Now()
	if err := migrate.MongoBackfill(ctx, env, admin, "", migrate.BackfillOptions{Batch: 500}); err != nil {
		t.Fatalf("backfill: %v\n%s", err, out.String())
	}
	time.Sleep(200 * time.Millisecond)
	close(stop)
	if err := <-writerDone; err != nil {
		t.Fatalf("app writer: %v", err)
	}
	t.Logf("backfill of %d documents took %v with %d concurrent updates", n, time.Since(start), len(lastPlan))

	reps, err := migrate.MongoVerify(ctx, env, admin, "", 500)
	if err != nil || len(reps) != 1 || !reps[0].OK() {
		t.Fatalf("verify: %+v %v\n%s", reps, err, out.String())
	}
	for id, plan := range lastPlan {
		var got bson.M
		if err := app.FindOne(ctx, bson.D{{Key: "_id", Value: id}}).Decode(&got); err != nil || got["plan"] != plan || got["email"] != seedEmail(id) {
			t.Fatalf("lost update for id %d: %v (%v)", id, got, err)
		}
	}
	for _, i := range []int{1, n / 2, n} {
		var got bson.M
		if err := app.FindOne(ctx, bson.D{{Key: "email", Value: seedEmail(i)}}).Decode(&got); err != nil || toM(got["address"])["street"] != seedStreet(i) {
			t.Fatalf("document %d after backfill: %v %v", i, got, err)
		}
	}
	// The unique blind index enforces email uniqueness.
	if _, err := app.InsertOne(ctx, bson.D{{Key: "email", Value: strings.ToLower(seedEmail(1))}}); !mongo.IsDuplicateKeyError(err) {
		t.Fatalf("duplicate email accepted: %v", err)
	}

	// Decoys: plant, detect through the proxy, list, remove.
	denv := &decoy.Env{Policy: p.policy, Keys: p.ring, Out: &out}
	ns := name + ".customers"
	planted, err := decoy.MongoPlant(ctx, denv, admin, ns, 5)
	if err != nil || len(planted) != 5 {
		t.Fatalf("plant: %v", err)
	}
	listed, err := decoy.MongoList(ctx, denv, admin, ns)
	if err != nil || len(listed) != 5 {
		t.Fatalf("list: %d %v", len(listed), err)
	}
	var cd bson.M
	if err := app.FindOne(ctx, bson.D{{Key: "_id", Value: planted[0]}}).Decode(&cd); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(fmt.Sprint(cd["email"]), "@canary.example.org") || toM(cd["address"])["city"] == nil {
		t.Fatalf("canary document: %v", cd)
	}
	if _, _, ok := p.alerts.waitFor("canary_read", time.Second); !ok {
		t.Fatal("reading a canary did not alert within one second")
	}
	var raw bson.M
	_ = coll.FindOne(ctx, bson.D{{Key: "_id", Value: planted[0]}}).Decode(&raw)
	if !crypto.IsEnvelope(fmt.Sprint(raw["email"])) || len(fmt.Sprint(raw["email__bidx"])) != 32 {
		t.Fatalf("canary differs at rest: %v", raw)
	}
	if removed, err := decoy.MongoRemove(ctx, denv, admin, ns); err != nil || removed != 5 {
		t.Fatalf("remove: %d %v", removed, err)
	}
	_, _ = decoy.MongoPlant(ctx, denv, admin, ns, 2) // rollback deletes these

	if err := migrate.MongoRollback(ctx, env, admin, "", migrate.RollbackOptions{BackfillOptions: migrate.BackfillOptions{Batch: 1000}}); err != nil {
		t.Fatalf("rollback: %v\n%s", err, out.String())
	}
	// Canaries have ObjectId _ids and seeded documents have ints; MongoDB
	// brackets _id comparisons by type, and rollback must still finish in
	// one pass with nothing blamed on concurrent writes.
	if strings.Contains(out.String(), "rollback "+ns+": pass") {
		t.Fatalf("rollback needed extra passes with no concurrent writers:\n%s", out.String())
	}
	idx = indexNames(t, coll)
	if !idx["email_unique"] || idx["fv_email_bidx"] {
		t.Fatalf("indexes after rollback: %v", idx)
	}
	if c, _ := admin.Database(name).ListCollectionNames(ctx, bson.D{{Key: "name", Value: migrate.MetaCollection}}); len(c) != 0 {
		t.Fatal("meta collection not cleaned up")
	}
	cnt := func(f bson.D) int64 {
		x, err := coll.CountDocuments(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	if e := cnt(bson.D{{Key: "$or", Value: bson.A{
		bson.D{{Key: "email", Value: bson.Regex{Pattern: "^enc:v1:"}}},
		bson.D{{Key: "address.street", Value: bson.Regex{Pattern: "^enc:v1:"}}},
		bson.D{{Key: "email__bidx", Value: bson.D{{Key: "$exists", Value: true}}}},
	}}}); e != 0 {
		t.Fatalf("%d documents still encrypted after rollback", e)
	}
	if c := cnt(bson.D{{Key: "email", Value: bson.Regex{Pattern: "@canary\\.example\\.org$"}}}); c != 0 {
		t.Fatalf("%d canaries left", c)
	}
	if total := cnt(bson.D{}); total != int64(n+inserted) {
		t.Fatalf("document count %d, want %d", total, n+inserted)
	}
	for _, i := range []int{1, 2, n / 3, n} {
		var d bson.M
		_ = coll.FindOne(ctx, bson.D{{Key: "_id", Value: i}}).Decode(&d)
		if d["email"] != seedEmail(i) || toM(d["address"])["street"] != seedStreet(i) {
			t.Fatalf("document %d after rollback: %v", i, d)
		}
	}
	for id, plan := range lastPlan {
		var d bson.M
		_ = coll.FindOne(ctx, bson.D{{Key: "_id", Value: id}}).Decode(&d)
		if d["plan"] != plan {
			t.Fatalf("id %d after rollback: %v", id, d)
		}
	}
	if err := migrate.MongoRollback(ctx, env, admin, "", migrate.RollbackOptions{}); err != nil {
		t.Fatalf("second rollback: %v", err)
	}
	if strings.Contains(out.String(), "Example.com") || strings.Contains(out.String(), "Elm Street") {
		t.Fatal("CLI output contains a protected value")
	}
}

func indexNames(t *testing.T, c *mongo.Collection) map[string]bool {
	specs, err := c.Indexes().ListSpecifications(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, s := range specs {
		out[s.Name] = true
	}
	return out
}
