//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
)

// newMongoDB creates a random database with users app_rw, analytics and
// stranger (password equals the name), dropped at cleanup.
func newMongoDB(t *testing.T) string {
	t.Helper()
	if mongoURI == "" {
		t.Skip("no MongoDB (set HEDGEROW_TEST_MONGO_URI or run Docker)")
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	name := "fv_" + hex.EncodeToString(b)
	admin := mongoAdmin(t)
	db := admin.Database(name)
	for _, u := range []string{"app_rw", "analytics", "stranger"} {
		if err := db.RunCommand(context.Background(), bson.D{
			{Key: "createUser", Value: u}, {Key: "pwd", Value: u},
			{Key: "roles", Value: bson.A{bson.D{{Key: "role", Value: "readWrite"}, {Key: "db", Value: name}}}},
		}).Err(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = db.Drop(context.Background()) })
	return name
}

func mongoAdmin(t *testing.T) *mongo.Client {
	t.Helper()
	c, err := mongo.Connect(options.Client().ApplyURI(mongoURI).SetDirect(true))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	return c
}

func (p *proxy) mongoURL(db, user string) string {
	return fmt.Sprintf("mongodb://%s:%s@%s/%s?authSource=%s&directConnection=true", user, user, p.mongoAddr, db, db)
}

func (p *proxy) mongoClient(t *testing.T, db, user string) *mongo.Client {
	t.Helper()
	c, err := mongo.Connect(options.Client().ApplyURI(p.mongoURL(db, user)).SetTimeout(10 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	return c
}

func isBadValue(err error) bool {
	var ce mongo.CommandError
	return errors.As(err, &ce) && ce.Code == 2
}

// toM converts a nested document, which v2 decodes as bson.D.
func toM(v any) bson.M {
	m := bson.M{}
	switch d := v.(type) {
	case bson.D:
		for _, e := range d {
			m[e.Key] = e.Value
		}
	case bson.M:
		return d
	}
	return m
}

func writeConcernW0() *writeconcern.WriteConcern { return writeconcern.Unacknowledged() }

func TestMongoCrud(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name})
	ctx := context.Background()
	coll := p.mongoClient(t, name, "app_rw").Database(name).Collection("customers")
	direct := mongoAdmin(t).Database(name).Collection("customers")

	if _, err := coll.InsertOne(ctx, bson.D{
		{Key: "_id", Value: 1}, {Key: "email", Value: "Jane.Doe@Example.com"}, {Key: "name", Value: "Jane"},
		{Key: "address", Value: bson.D{{Key: "street", Value: "1 Main St"}, {Key: "city", Value: "Springfield"}}},
	}); err != nil {
		t.Fatal(err)
	}
	// InsertMany sends a kind-1 document sequence.
	var many []any
	for i := 2; i <= 300; i++ {
		many = append(many, bson.D{{Key: "_id", Value: i}, {Key: "email", Value: fmt.Sprintf("user%d@example.com", i)}, {Key: "n", Value: i}})
	}
	if _, err := coll.InsertMany(ctx, many); err != nil {
		t.Fatal(err)
	}

	// Stored form is ciphertext with a blind index.
	var raw bson.M
	if err := direct.FindOne(ctx, bson.D{{Key: "_id", Value: 1}}).Decode(&raw); err != nil {
		t.Fatal(err)
	}
	addr := toM(raw["address"])
	if !strings.HasPrefix(raw["email"].(string), "enc:v1:") || !strings.HasPrefix(addr["street"].(string), "enc:v1:") || raw["email__bidx"] == nil || addr["city"] != "Springfield" {
		t.Fatalf("stored document: %v", raw)
	}
	var raw2 bson.M
	_ = direct.FindOne(ctx, bson.D{{Key: "_id", Value: 77}}).Decode(&raw2)
	if !strings.HasPrefix(raw2["email"].(string), "enc:v1:") {
		t.Fatalf("insertMany document not encrypted: %v", raw2)
	}

	// Lookup by email (normalised) decrypts and hides the blind index.
	var got bson.M
	if err := coll.FindOne(ctx, bson.D{{Key: "email", Value: "  jane.doe@example.COM"}}).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got["email"] != "Jane.Doe@Example.com" || toM(got["address"])["street"] != "1 Main St" || got["email__bidx"] != nil {
		t.Fatalf("find: %v", got)
	}
	// $in and $or.
	cur, err := coll.Find(ctx, bson.D{{Key: "$or", Value: bson.A{
		bson.D{{Key: "email", Value: bson.D{{Key: "$in", Value: bson.A{"user5@example.com", "user6@example.com"}}}}},
		bson.D{{Key: "n", Value: 7}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var res []bson.M
	if err := cur.All(ctx, &res); err != nil || len(res) != 3 {
		t.Fatalf("$or/$in: %d results, %v", len(res), err)
	}

	// getMore batches are decrypted.
	cur, err = coll.Find(ctx, bson.D{}, options.Find().SetBatchSize(25))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for cur.Next(ctx) {
		var d bson.M
		_ = cur.Decode(&d)
		if strings.HasPrefix(fmt.Sprint(d["email"]), "enc:") || d["email__bidx"] != nil {
			t.Fatalf("getMore doc not decrypted: %v", d)
		}
		count++
	}
	if cur.Err() != nil || count != 300 {
		t.Fatalf("iterated %d docs: %v", count, cur.Err())
	}

	// Update by email, $set protected field, upsert, findOneAndUpdate.
	if r, err := coll.UpdateOne(ctx, bson.D{{Key: "email", Value: "user2@example.com"}}, bson.D{{Key: "$set", Value: bson.D{{Key: "email", Value: "changed@example.com"}}}}); err != nil || r.ModifiedCount != 1 {
		t.Fatalf("update: %v %v", r, err)
	}
	if err := coll.FindOne(ctx, bson.D{{Key: "email", Value: "changed@example.com"}}).Err(); err != nil {
		t.Fatalf("lookup after update: %v", err)
	}
	if _, err := coll.UpdateOne(ctx, bson.D{{Key: "email", Value: "upsert@example.com"}}, bson.D{{Key: "$set", Value: bson.D{{Key: "name", Value: "Up"}}}}, options.UpdateOne().SetUpsert(true)); err != nil {
		t.Fatal(err)
	}
	var up bson.M
	if err := coll.FindOne(ctx, bson.D{{Key: "email", Value: "upsert@example.com"}}).Decode(&up); err != nil || up["email"] != "upsert@example.com" || up["name"] != "Up" {
		t.Fatalf("upsert: %v %v", up, err)
	}
	var fam bson.M
	if err := coll.FindOneAndUpdate(ctx, bson.D{{Key: "email", Value: "user3@example.com"}}, bson.D{{Key: "$set", Value: bson.D{{Key: "name", Value: "Three"}}}},
		options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&fam); err != nil || fam["email"] != "user3@example.com" || fam["name"] != "Three" {
		t.Fatalf("findOneAndUpdate: %v %v", fam, err)
	}
	if _, err := coll.ReplaceOne(ctx, bson.D{{Key: "_id", Value: 4}}, bson.D{{Key: "email", Value: "replaced@example.com"}}); err != nil {
		t.Fatal(err)
	}
	if err := coll.FindOne(ctx, bson.D{{Key: "email", Value: "replaced@example.com"}}).Err(); err != nil {
		t.Fatalf("replaceOne: %v", err)
	}
	// $unset removes the blind index too.
	if _, err := coll.UpdateOne(ctx, bson.D{{Key: "_id", Value: 5}}, bson.D{{Key: "$unset", Value: bson.D{{Key: "email", Value: ""}}}}); err != nil {
		t.Fatal(err)
	}
	var five bson.M
	_ = direct.FindOne(ctx, bson.D{{Key: "_id", Value: 5}}).Decode(&five)
	if _, ok := five["email__bidx"]; ok {
		t.Fatalf("$unset left the blind index: %v", five)
	}
	// Delete by email.
	if r, err := coll.DeleteOne(ctx, bson.D{{Key: "email", Value: "user6@example.com"}}); err != nil || r.DeletedCount != 1 {
		t.Fatalf("delete: %v %v", r, err)
	}

	// Unique index on the blind index enforces uniqueness of plaintext.
	if _, err := direct.Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "email__bidx", Value: 1}}, Options: options.Index().SetUnique(true).SetSparse(true)}); err != nil {
		t.Fatal(err)
	}
	if _, err := coll.InsertOne(ctx, bson.D{{Key: "email", Value: "JANE.DOE@example.com"}}); !mongo.IsDuplicateKeyError(err) {
		t.Fatalf("duplicate email accepted: %v", err)
	}
	// Unprotected collections pass through untouched.
	other := p.mongoClient(t, name, "app_rw").Database(name).Collection("orders")
	if _, err := other.InsertOne(ctx, bson.D{{Key: "email", Value: "plain@example.com"}}); err != nil {
		t.Fatal(err)
	}
	var o bson.M
	_ = mongoAdmin(t).Database(name).Collection("orders").FindOne(ctx, bson.D{}).Decode(&o)
	if o["email"] != "plain@example.com" {
		t.Fatalf("unprotected collection modified: %v", o)
	}
}

func TestMongoRejections(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name})
	ctx := context.Background()
	db := p.mongoClient(t, name, "app_rw").Database(name)
	coll := db.Collection("customers")
	if _, err := coll.InsertOne(ctx, bson.D{{Key: "email", Value: "a@example.com"}, {Key: "n", Value: 1}}); err != nil {
		t.Fatal(err)
	}
	checks := map[string]func() error{
		"regex": func() error {
			return coll.FindOne(ctx, bson.D{{Key: "email", Value: bson.Regex{Pattern: "^a"}}}).Err()
		},
		"$gt": func() error {
			return coll.FindOne(ctx, bson.D{{Key: "email", Value: bson.D{{Key: "$gt", Value: "a"}}}}).Err()
		},
		"sort": func() error {
			return coll.FindOne(ctx, bson.D{}, options.FindOne().SetSort(bson.D{{Key: "email", Value: 1}})).Err()
		},
		"no blind idx": func() error { return coll.FindOne(ctx, bson.D{{Key: "address.street", Value: "x"}}).Err() },
		"aggregate":    func() error { _, err := coll.Aggregate(ctx, bson.A{}); return err },
		"countDocs":    func() error { _, err := coll.CountDocuments(ctx, bson.D{}); return err },
		"distinct":     func() error { return coll.Distinct(ctx, "email", bson.D{}).Err() },
		"$where":       func() error { return coll.FindOne(ctx, bson.D{{Key: "$where", Value: "true"}}).Err() },
		"pipeline upd": func() error {
			_, err := coll.UpdateOne(ctx, bson.D{}, bson.A{bson.D{{Key: "$set", Value: bson.D{{Key: "x", Value: 1}}}}})
			return err
		},
		"$push email": func() error {
			_, err := coll.UpdateOne(ctx, bson.D{}, bson.D{{Key: "$push", Value: bson.D{{Key: "email", Value: "x"}}}})
			return err
		},
		"non-string": func() error { _, err := coll.InsertOne(ctx, bson.D{{Key: "email", Value: 42}}); return err },
		"bidx write": func() error { _, err := coll.InsertOne(ctx, bson.D{{Key: "email__bidx", Value: "x"}}); return err },
		"lookup from orders": func() error {
			_, err := db.Collection("orders").Aggregate(ctx, bson.A{bson.D{{Key: "$lookup", Value: bson.D{{Key: "from", Value: "customers"}, {Key: "localField", Value: "e"}, {Key: "foreignField", Value: "email"}, {Key: "as", Value: "c"}}}}})
			return err
		},
		"$out into customers": func() error {
			_, err := db.Collection("orders").Aggregate(ctx, bson.A{bson.D{{Key: "$out", Value: "customers"}}})
			return err
		},
	}
	for name, fn := range checks {
		err := fn()
		if err == nil || !isBadValue(err) {
			t.Errorf("%s: expected BadValue, got %v", name, err)
		} else if !strings.Contains(err.Error(), "hedgerow") {
			t.Errorf("%s: error lacks prefix: %v", name, err)
		}
		// The connection stays usable.
		if err := coll.FindOne(ctx, bson.D{{Key: "email", Value: "a@example.com"}}).Err(); err != nil {
			t.Fatalf("after %s: session unusable: %v", name, err)
		}
	}
	// Unacknowledged writes to protected collections are dropped, never forwarded.
	wc := p.mongoClient(t, name, "app_rw").Database(name, options.Database().SetWriteConcern(writeConcernW0())).Collection("customers")
	_, _ = wc.InsertOne(ctx, bson.D{{Key: "email", Value: "w0@example.com"}})
	time.Sleep(200 * time.Millisecond)
	if n, _ := mongoAdmin(t).Database(name).Collection("customers").CountDocuments(ctx, bson.D{}); n != 1 {
		t.Fatalf("w0 insert reached the database (%d docs)", n)
	}
}

func TestMongoCallerViews(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name})
	ctx := context.Background()
	app := p.mongoClient(t, name, "app_rw").Database(name).Collection("customers")
	if _, err := app.InsertOne(ctx, bson.D{{Key: "email", Value: "jane@example.com"}, {Key: "address", Value: bson.D{{Key: "street", Value: "1 Main St"}}}}); err != nil {
		t.Fatal(err)
	}
	var d bson.M
	if err := p.mongoClient(t, name, "analytics").Database(name).Collection("customers").FindOne(ctx, bson.D{{Key: "email", Value: "jane@example.com"}}).Decode(&d); err != nil {
		t.Fatal(err)
	}
	if d["email"] != "j***@example.com" || !strings.HasPrefix(toM(d["address"])["street"].(string), "enc:v1:") {
		t.Fatalf("analytics view: %v", d)
	}
	_ = p.mongoClient(t, name, "stranger").Database(name).Collection("customers").FindOne(ctx, bson.D{}).Decode(&d)
	if !strings.HasPrefix(d["email"].(string), "enc:v1:") {
		t.Fatalf("stranger view: %v", d)
	}
}

func TestMongoCanary(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name})
	ctx := context.Background()
	fe := p.fieldKeys(t, name+".customers", "email", "lower_trim")
	canary := "decoy@canary.example.org"
	env, _ := fe.EncryptCanary(canary)
	if _, err := mongoAdmin(t).Database(name).Collection("customers").InsertOne(ctx, bson.D{{Key: "email", Value: env}, {Key: "email__bidx", Value: fe.BlindIndex(canary)}}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var d bson.M
	if err := p.mongoClient(t, name, "analytics").Database(name).Collection("customers").FindOne(ctx, bson.D{}).Decode(&d); err != nil {
		t.Fatal(err)
	}
	body, at, ok := p.alerts.waitFor("canary_read", 2*time.Second)
	if !ok {
		t.Fatal("no canary alert")
	}
	if at.Sub(start) > time.Second {
		t.Errorf("alert took %s", at.Sub(start))
	}
	if strings.Contains(body, canary) || !strings.Contains(body, "analytics") {
		t.Fatalf("alert body: %s", body)
	}
}

func TestMongoCanaryBlockClosesConnection(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name, onCanary: "alert_and_block"})
	ctx := context.Background()
	fe := p.fieldKeys(t, name+".customers", "email", "lower_trim")
	env, _ := fe.EncryptCanary("trap@canary.example.org")
	_, _ = mongoAdmin(t).Database(name).Collection("customers").InsertOne(ctx, bson.D{{Key: "email", Value: env}})
	err := p.mongoClient(t, name, "app_rw").Database(name).Collection("customers").FindOne(ctx, bson.D{}).Err()
	if err == nil {
		t.Fatal("canary read returned data under alert_and_block")
	}
	if _, _, ok := p.alerts.waitFor("canary_read", 2*time.Second); !ok {
		t.Fatal("no alert")
	}
}

func TestMongoObserveMode(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name, mode: "observe"})
	ctx := context.Background()
	coll := p.mongoClient(t, name, "app_rw").Database(name).Collection("customers")
	if _, err := coll.InsertOne(ctx, bson.D{{Key: "email", Value: "plain@example.com"}}); err != nil {
		t.Fatal(err)
	}
	if err := coll.FindOne(ctx, bson.D{{Key: "email", Value: bson.Regex{Pattern: "^p"}}}).Err(); err != nil {
		t.Fatalf("observe mode blocked a query: %v", err)
	}
	if !strings.Contains(p.logs.String(), "enforce would reject") {
		t.Fatal("observe mode did not log the would-be rejection")
	}
}

func TestMongoTamperedValue(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name})
	ctx := context.Background()
	fe := p.fieldKeys(t, name+".customers", "email", "lower_trim")
	env, _ := fe.Encrypt("t@example.com")
	b := []byte(env)
	b[len(b)-3] ^= 'A' ^ 'B'
	if b[len(b)-3] == env[len(env)-3] {
		b[len(b)-3] = 'C'
	}
	_, _ = mongoAdmin(t).Database(name).Collection("customers").InsertOne(ctx, bson.D{{Key: "email", Value: string(b)}})
	err := p.mongoClient(t, name, "app_rw").Database(name).Collection("customers").FindOne(ctx, bson.D{}).Err()
	if err == nil || !strings.Contains(err.Error(), "failed authentication") {
		t.Fatalf("tampered value: %v", err)
	}
}

// TestMongoCallerSpoofing: the caller is whoever the server authenticated,
// not a name the client claims. Before the fix, a client authenticated as
// analytics (masked view) could send hello with saslSupportedMechs naming
// app_rw, or start a SCRAM conversation as app_rw, and get app_rw's
// plaintext view while MongoDB still authorized it as analytics.
func TestMongoCallerSpoofing(t *testing.T) {
	name := newMongoDB(t)
	p := startProxy(t, nil, proxyOpts{mongoDB: name})
	ctx := context.Background()
	app := p.mongoClient(t, name, "app_rw").Database(name).Collection("customers")
	if _, err := app.InsertOne(ctx, bson.D{{Key: "email", Value: "jane@example.com"}}); err != nil {
		t.Fatal(err)
	}

	// One connection, so every command below shares the authenticated session.
	c, err := mongo.Connect(options.Client().ApplyURI(p.mongoURL(name, "analytics")).
		SetMaxPoolSize(1).SetMinPoolSize(1).SetTimeout(10 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	db := c.Database(name)
	read := func(step string) {
		t.Helper()
		var d bson.M
		if err := db.Collection("customers").FindOne(ctx, bson.D{}).Decode(&d); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if d["email"] != "j***@example.com" {
			t.Fatalf("%s: analytics must keep its masked view, got email %v", step, d["email"])
		}
	}
	read("authenticated as analytics")

	if err := db.RunCommand(ctx, bson.D{{Key: "hello", Value: 1},
		{Key: "saslSupportedMechs", Value: name + ".app_rw"}}).Err(); err != nil {
		t.Fatalf("hello: %v", err)
	}
	read("after hello claiming app_rw")

	// A SCRAM conversation the server never completes must not change the caller.
	payload := bson.Binary{Data: []byte("n,,n=app_rw,r=fyko+d2lbbFgONRv9qkxdawL")}
	_ = db.RunCommand(ctx, bson.D{{Key: "saslStart", Value: 1}, {Key: "mechanism", Value: "SCRAM-SHA-256"},
		{Key: "payload", Value: payload}, {Key: "options", Value: bson.D{{Key: "skipEmptyExchange", Value: true}}}}).Err()
	read("after an unfinished saslStart as app_rw")
}
