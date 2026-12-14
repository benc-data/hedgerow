package migrate

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/policy"
)

// MetaCollection records, per database, the unique indexes that prepare
// replaced, so rollback can restore them.
const MetaCollection = "field_protection_meta"

// MongoCollections returns the policy's collections, or just filter.
func (e *Env) MongoCollections(filter string) ([]string, error) {
	if e.Policy.Mongo == nil {
		return nil, errors.New("policy has no mongo section")
	}
	if filter != "" {
		if e.Policy.Mongo.Collections[filter] == nil {
			return nil, fmt.Errorf("collection %s is not in the policy", filter)
		}
		return []string{filter}, nil
	}
	return policy.SortedKeys(e.Policy.Mongo.Collections), nil
}

func (e *Env) mongoRefs(ns string) []policy.FieldRef {
	c := e.Policy.Mongo.Collections[ns]
	var refs []policy.FieldRef
	for _, p := range policy.SortedKeys(c.Fields) {
		refs = append(refs, policy.FieldRef{Namespace: ns, Name: p, Field: c.Fields[p]})
	}
	return refs
}

func mongoColl(c *mongo.Client, ns string) *mongo.Collection {
	db, coll, _ := strings.Cut(ns, ".")
	return c.Database(db).Collection(coll)
}

func bidxIndexNameMongo(path string) string {
	return "fv_" + strings.ReplaceAll(path, ".", "_") + "_bidx"
}

var envPrefixRe = bson.Regex{Pattern: "^" + regexp.QuoteMeta(crypto.Prefix)}

// plainFilter matches documents where path holds a string that is not an
// envelope.
func plainFilter(path string) bson.D {
	return bson.D{{Key: path, Value: bson.D{{Key: "$type", Value: "string"}, {Key: "$not", Value: envPrefixRe}}}}
}

func missingBidxFilter(path string) bson.D {
	return bson.D{{Key: path, Value: envPrefixRe}, {Key: path + policy.BidxSuffix, Value: bson.D{{Key: "$exists", Value: false}}}}
}

func pendingFilter(refs []policy.FieldRef) bson.D {
	var or bson.A
	for _, r := range refs {
		or = append(or, plainFilter(r.Name))
		if r.Field.BlindIndex {
			or = append(or, missingBidxFilter(r.Name))
		}
	}
	return bson.D{{Key: "$or", Value: or}}
}

func encryptedFilter(refs []policy.FieldRef) bson.D {
	var or bson.A
	for _, r := range refs {
		or = append(or, bson.D{{Key: r.Name, Value: envPrefixRe}})
		if r.Field.BlindIndex {
			or = append(or, bson.D{{Key: r.Name + policy.BidxSuffix, Value: bson.D{{Key: "$exists", Value: true}}}})
		}
	}
	return bson.D{{Key: "$or", Value: or}}
}

// lookupString returns the string at a dotted path, if any.
func lookupString(doc bson.Raw, path string) (string, bool) {
	v, err := doc.LookupErr(strings.Split(path, ".")...)
	if err != nil {
		return "", false
	}
	return v.StringValueOK()
}

// ---------------------------------------------------------------------------
// prepare

// MongoPrepare creates the blind-index indexes. A single-field unique index
// on a protected path becomes a unique index on its blind index; the
// original definition is saved in MetaCollection and the index is dropped,
// because it would only compare ciphertext.
func MongoPrepare(ctx context.Context, env *Env, c *mongo.Client, filter string) error {
	colls, err := env.MongoCollections(filter)
	if err != nil {
		return err
	}
	for _, ns := range colls {
		coll := mongoColl(c, ns)
		meta := coll.Database().Collection(MetaCollection)
		specs, err := listIndexes(ctx, coll)
		if err != nil {
			return fmt.Errorf("list indexes on %s: %w", ns, err)
		}
		for _, ref := range env.mongoRefs(ns) {
			var unique *indexSpec
			exists := false
			for i := range specs {
				if specs[i].Name == bidxIndexNameMongo(ref.Name) {
					exists = true
				}
				if len(specs[i].Key) == 1 && specs[i].Key[0].Key == ref.Name && specs[i].Unique {
					unique = &specs[i]
				}
			}
			if unique != nil && !ref.Field.BlindIndex {
				return fmt.Errorf("%s has a unique index but no blind index; add blind_index: true or drop the index", ref.Key())
			}
			if !ref.Field.BlindIndex {
				continue
			}
			if exists {
				env.printf("prepare %s: already prepared\n", ref.Key())
				continue
			}
			// The partial filter must be one the planner can prove from an
			// equality match, or lookups by blind index scan the collection;
			// $exists qualifies, $type does not.
			opts := options.Index().SetName(bidxIndexNameMongo(ref.Name)).SetPartialFilterExpression(
				bson.D{{Key: ref.Name + policy.BidxSuffix, Value: bson.D{{Key: "$exists", Value: true}}}})
			if unique != nil {
				opts.SetUnique(true)
			}
			if _, err := coll.Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: ref.Name + policy.BidxSuffix, Value: 1}}, Options: opts}); err != nil {
				return fmt.Errorf("create blind-index index on %s: %w", ref.Key(), err)
			}
			kind := "index"
			if unique != nil {
				kind = "unique index"
				if _, err := meta.UpdateOne(ctx, bson.D{{Key: "_id", Value: ref.Key()}},
					bson.D{{Key: "$set", Value: bson.D{{Key: "ns", Value: ns}, {Key: "field", Value: ref.Name}, {Key: "unique_index", Value: unique.Raw}}}},
					options.UpdateOne().SetUpsert(true)); err != nil {
					return err
				}
				if err := coll.Indexes().DropOne(ctx, unique.Name); err != nil {
					return fmt.Errorf("drop unique index on %s: %w", ref.Key(), err)
				}
				env.printf("prepare %s: replaced unique index %s with a unique blind index\n", ref.Key(), unique.Name)
			}
			env.printf("prepare %s: blind-index %s ready\n", ref.Key(), kind)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// backfill

// MongoBackfill encrypts plaintext values in _id order. Each update applies
// only if the document still holds what was read, so concurrent writes
// through the proxy are never lost; skipped documents are retried.
func MongoBackfill(ctx context.Context, env *Env, c *mongo.Client, filter string, opts BackfillOptions) error {
	opts = opts.norm()
	colls, err := env.MongoCollections(filter)
	if err != nil {
		return err
	}
	for _, ns := range colls {
		if err := backfillCollection(ctx, env, c, ns, opts); err != nil {
			return fmt.Errorf("%s: %w", ns, err)
		}
	}
	return nil
}

func backfillCollection(ctx context.Context, env *Env, c *mongo.Client, ns string, opts BackfillOptions) error {
	coll := mongoColl(c, ns)
	refs := env.mongoRefs(ns)
	keys := make([]*crypto.FieldKeys, len(refs))
	for i, r := range refs {
		fk, err := env.fieldKeys(r)
		if err != nil {
			return err
		}
		keys[i] = fk
	}
	pending := pendingFilter(refs)
	total, err := coll.CountDocuments(ctx, pending)
	if err != nil {
		return err
	}
	prog := newProgress(env, "backfill "+ns, total)
	for pass := 1; pass <= 50; pass++ {
		conflicts, err := sweep(ctx, coll, pending, opts, prog, func(doc bson.Raw) (mongo.WriteModel, error) {
			cas := bson.D{{Key: "_id", Value: doc.Lookup("_id")}}
			var set bson.D
			for i, r := range refs {
				v, ok := lookupString(doc, r.Name)
				if !ok {
					continue
				}
				if crypto.IsEnvelope(v) {
					if !r.Field.BlindIndex {
						continue
					}
					if _, err := doc.LookupErr(strings.Split(r.Name+policy.BidxSuffix, ".")...); err == nil {
						continue
					}
					pt, _, err := keys[i].Decrypt(v)
					if err != nil {
						return nil, fmt.Errorf("decrypt %s: %w", r.Key(), err)
					}
					cas = append(cas, bson.E{Key: r.Name, Value: v})
					set = append(set, bson.E{Key: r.Name + policy.BidxSuffix, Value: keys[i].BlindIndex(pt)})
					continue
				}
				envl, err := keys[i].Encrypt(v)
				if err != nil {
					return nil, err
				}
				cas = append(cas, bson.E{Key: r.Name, Value: v})
				set = append(set, bson.E{Key: r.Name, Value: envl})
				if r.Field.BlindIndex {
					set = append(set, bson.E{Key: r.Name + policy.BidxSuffix, Value: keys[i].BlindIndex(v)})
				}
			}
			if len(set) == 0 {
				return nil, nil
			}
			return mongo.NewUpdateOneModel().SetFilter(cas).SetUpdate(bson.D{{Key: "$set", Value: set}}), nil
		})
		if err != nil {
			return err
		}
		remaining, err := coll.CountDocuments(ctx, pending)
		if err != nil {
			return err
		}
		if remaining == 0 {
			prog.finish()
			return nil
		}
		env.printf("backfill %s: pass %d done (%d skipped by concurrent writes); %d documents left, starting another pass\n",
			ns, pass, conflicts, remaining)
	}
	return errors.New("plaintext documents keep appearing; are writers bypassing the proxy?")
}

// sweep applies fn's write to every document matching filter, in batches
// paged by _id. MongoDB compares _id only within a type bracket, so when a
// lap runs dry the sweep starts another lap from the beginning; it ends when
// a lap from the beginning finds nothing. Documents whose compare-and-swap
// failed (a concurrent write) are excluded for the rest of the sweep and
// counted as conflicts.
func sweep(ctx context.Context, coll *mongo.Collection, filter bson.D, opts BackfillOptions, prog *progress,
	fn func(bson.Raw) (mongo.WriteModel, error)) (int, error) {
	var skip bson.A
	var last any
	for {
		conds := bson.A{filter}
		if len(skip) > 0 {
			conds = append(conds, bson.D{{Key: "_id", Value: bson.D{{Key: "$nin", Value: skip}}}})
		}
		if last != nil {
			conds = append(conds, bson.D{{Key: "_id", Value: bson.D{{Key: "$gt", Value: last}}}})
		}
		f := bson.D{{Key: "$and", Value: conds}}
		cur, err := coll.Find(ctx, f, options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(int64(opts.Batch)))
		if err != nil {
			return 0, err
		}
		var models []mongo.WriteModel
		var ids bson.A
		for cur.Next(ctx) {
			id := cur.Current.Lookup("_id")
			ids = append(ids, id)
			m, err := fn(cur.Current)
			if err != nil {
				_ = cur.Close(ctx)
				return 0, err
			}
			if m != nil {
				models = append(models, m)
			} else {
				skip = append(skip, id) // nothing to do; never return it again
			}
		}
		err = cur.Err()
		_ = cur.Close(ctx)
		if err != nil {
			return 0, err
		}
		if len(ids) == 0 {
			if last == nil {
				return len(skip), nil
			}
			last = nil // start another lap for other _id types
			continue
		}
		last = ids[len(ids)-1]
		if len(models) > 0 {
			res, err := coll.BulkWrite(ctx, models, options.BulkWrite().SetOrdered(false))
			if err != nil {
				return 0, fmt.Errorf("bulk write: %w", err)
			}
			prog.add(res.ModifiedCount + res.DeletedCount)
			if int(res.MatchedCount+res.DeletedCount) < len(models) {
				// Find which documents still match: their CAS failed.
				cur, err := coll.Find(ctx, bson.D{{Key: "$and", Value: bson.A{filter, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}}}}}},
					options.Find().SetProjection(bson.D{{Key: "_id", Value: 1}}))
				if err != nil {
					return 0, err
				}
				for cur.Next(ctx) {
					skip = append(skip, cur.Current.Lookup("_id"))
				}
				_ = cur.Close(ctx)
			}
		}
		if opts.Pause > 0 {
			time.Sleep(opts.Pause)
		}
	}
}

// ---------------------------------------------------------------------------
// verify

// MongoVerify checks that no plaintext remains and that a random sample
// decrypts and matches its blind index.
func MongoVerify(ctx context.Context, env *Env, c *mongo.Client, filter string, sample int) ([]VerifyReport, error) {
	colls, err := env.MongoCollections(filter)
	if err != nil {
		return nil, err
	}
	var reports []VerifyReport
	for _, ns := range colls {
		coll := mongoColl(c, ns)
		refs := env.mongoRefs(ns)
		r := VerifyReport{Namespace: ns}
		for _, ref := range refs {
			n, err := coll.CountDocuments(ctx, plainFilter(ref.Name))
			if err != nil {
				return nil, err
			}
			r.Plaintext += n
			if ref.Field.BlindIndex {
				n, err := coll.CountDocuments(ctx, missingBidxFilter(ref.Name))
				if err != nil {
					return nil, err
				}
				r.MissingBidx += n
			}
		}
		cur, err := coll.Aggregate(ctx, mongo.Pipeline{
			{{Key: "$match", Value: encryptedFilter(refs)}},
			{{Key: "$sample", Value: bson.D{{Key: "size", Value: sample}}}},
		})
		if err != nil {
			return nil, err
		}
		for cur.Next(ctx) {
			r.Sampled++
			canary := false
			for _, ref := range refs {
				v, ok := lookupString(cur.Current, ref.Name)
				if !ok || !crypto.IsEnvelope(v) {
					continue
				}
				fk, err := env.fieldKeys(ref)
				if err != nil {
					_ = cur.Close(ctx)
					return nil, err
				}
				pt, isCanary, err := fk.Decrypt(v)
				if err != nil {
					r.DecryptFailures++
					continue
				}
				canary = canary || isCanary
				if ref.Field.BlindIndex {
					b, ok := lookupString(cur.Current, ref.Name+policy.BidxSuffix)
					if !ok || !crypto.BlindIndexEqual(b, fk.BlindIndex(pt)) {
						r.BidxMismatches++
					}
				}
			}
			if canary {
				r.Canaries++
			}
		}
		if err := cur.Err(); err != nil {
			return nil, err
		}
		_ = cur.Close(ctx)
		env.printReport(r)
		reports = append(reports, r)
	}
	return reports, nil
}

// ---------------------------------------------------------------------------
// rollback

// MongoRollback decrypts every value, removes blind indexes and their
// indexes, and restores replaced unique indexes. Canary documents are
// deleted unless KeepDecoys is set.
func MongoRollback(ctx context.Context, env *Env, c *mongo.Client, filter string, opts RollbackOptions) error {
	opts.BackfillOptions = opts.norm()
	colls, err := env.MongoCollections(filter)
	if err != nil {
		return err
	}
	for _, ns := range colls {
		if err := rollbackCollection(ctx, env, c, ns, opts); err != nil {
			return fmt.Errorf("%s: %w", ns, err)
		}
	}
	return nil
}

func rollbackCollection(ctx context.Context, env *Env, c *mongo.Client, ns string, opts RollbackOptions) error {
	coll := mongoColl(c, ns)
	refs := env.mongoRefs(ns)
	enc := encryptedFilter(refs)
	total, err := coll.CountDocuments(ctx, enc)
	if err != nil {
		return err
	}
	prog := newProgress(env, "rollback "+ns, total)
	canaries := 0
	done := false
	for pass := 1; pass <= 50 && !done; pass++ {
		conflicts, err := sweep(ctx, coll, enc, opts.BackfillOptions, prog, func(doc bson.Raw) (mongo.WriteModel, error) {
			cas := bson.D{{Key: "_id", Value: doc.Lookup("_id")}}
			var set, unset bson.D
			isCanary := false
			for _, r := range refs {
				if r.Field.BlindIndex {
					if _, err := doc.LookupErr(strings.Split(r.Name+policy.BidxSuffix, ".")...); err == nil {
						unset = append(unset, bson.E{Key: r.Name + policy.BidxSuffix, Value: ""})
					}
				}
				v, ok := lookupString(doc, r.Name)
				if !ok || !crypto.IsEnvelope(v) {
					continue
				}
				fk, err := env.fieldKeys(r)
				if err != nil {
					return nil, err
				}
				pt, canary, err := fk.Decrypt(v)
				if err != nil {
					return nil, fmt.Errorf("decrypt %s: %w", r.Key(), err)
				}
				isCanary = isCanary || canary
				cas = append(cas, bson.E{Key: r.Name, Value: v})
				set = append(set, bson.E{Key: r.Name, Value: pt})
			}
			if isCanary && !opts.KeepDecoys {
				canaries++
				return mongo.NewDeleteOneModel().SetFilter(cas), nil
			}
			upd := bson.D{}
			if len(set) > 0 {
				upd = append(upd, bson.E{Key: "$set", Value: set})
			}
			if len(unset) > 0 {
				upd = append(upd, bson.E{Key: "$unset", Value: unset})
			}
			if len(upd) == 0 {
				return nil, nil
			}
			return mongo.NewUpdateOneModel().SetFilter(cas).SetUpdate(upd), nil
		})
		if err != nil {
			return err
		}
		remaining, err := coll.CountDocuments(ctx, enc)
		if err != nil {
			return err
		}
		if remaining == 0 {
			done = true
			break
		}
		env.printf("rollback %s: pass %d done (%d skipped by concurrent writes); %d documents left, starting another pass\n",
			ns, pass, conflicts, remaining)
	}
	if !done {
		return errors.New("encrypted documents keep appearing; stop writers (or switch the proxy to observe mode) before rolling back")
	}
	prog.finish()
	if canaries > 0 {
		env.printf("rollback %s: deleted %d canary documents\n", ns, canaries)
	}

	meta := coll.Database().Collection(MetaCollection)
	for _, r := range refs {
		if !r.Field.BlindIndex {
			continue
		}
		if err := coll.Indexes().DropOne(ctx, bidxIndexNameMongo(r.Name)); err != nil && !isIndexNotFound(err) {
			return fmt.Errorf("drop blind-index index on %s: %w", r.Key(), err)
		}
		var m struct {
			Unique bson.Raw `bson:"unique_index"`
		}
		err := meta.FindOne(ctx, bson.D{{Key: "_id", Value: r.Key()}}).Decode(&m)
		if errors.Is(err, mongo.ErrNoDocuments) {
			continue
		}
		if err != nil {
			return err
		}
		if err := restoreIndex(ctx, coll, m.Unique); err != nil {
			return fmt.Errorf("restore unique index on %s: %w", r.Key(), err)
		}
		if _, err := meta.DeleteOne(ctx, bson.D{{Key: "_id", Value: r.Key()}}); err != nil {
			return err
		}
		env.printf("rollback %s: unique index restored\n", r.Key())
	}
	if n, err := meta.CountDocuments(ctx, bson.D{}); err == nil && n == 0 {
		_ = meta.Drop(ctx)
	}
	return nil
}

type indexSpec struct {
	Name   string   `bson:"name"`
	Key    bson.D   `bson:"key"`
	Unique bool     `bson:"unique"`
	Raw    bson.Raw `bson:"-"`
}

func listIndexes(ctx context.Context, coll *mongo.Collection) ([]indexSpec, error) {
	cur, err := coll.Indexes().List(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cur.Close(ctx) }()
	var out []indexSpec
	for cur.Next(ctx) {
		var s indexSpec
		if err := bson.Unmarshal(cur.Current, &s); err != nil {
			return nil, err
		}
		s.Raw = append(bson.Raw(nil), cur.Current...)
		out = append(out, s)
	}
	return out, cur.Err()
}

func isIndexNotFound(err error) bool {
	var ce mongo.CommandError
	return errors.As(err, &ce) && (ce.Code == 27 || ce.Name == "IndexNotFound")
}

// restoreIndex recreates an index from its listIndexes specification.
func restoreIndex(ctx context.Context, coll *mongo.Collection, spec bson.Raw) error {
	var s struct {
		Name                    string   `bson:"name"`
		Key                     bson.D   `bson:"key"`
		Unique                  bool     `bson:"unique"`
		Sparse                  bool     `bson:"sparse"`
		PartialFilterExpression bson.Raw `bson:"partialFilterExpression"`
		Collation               bson.Raw `bson:"collation"`
	}
	if err := bson.Unmarshal(spec, &s); err != nil {
		return err
	}
	idx := bson.D{{Key: "key", Value: s.Key}, {Key: "name", Value: s.Name}, {Key: "unique", Value: s.Unique}}
	if s.Sparse {
		idx = append(idx, bson.E{Key: "sparse", Value: true})
	}
	if s.PartialFilterExpression != nil {
		idx = append(idx, bson.E{Key: "partialFilterExpression", Value: s.PartialFilterExpression})
	}
	if s.Collation != nil {
		idx = append(idx, bson.E{Key: "collation", Value: s.Collation})
	}
	return coll.Database().RunCommand(ctx, bson.D{{Key: "createIndexes", Value: coll.Name()}, {Key: "indexes", Value: bson.A{idx}}}).Err()
}

// ---------------------------------------------------------------------------
// scan

// MongoScan samples string fields of every user collection (two levels of
// sub-documents deep) and flags likely personal data.
func MongoScan(ctx context.Context, c *mongo.Client, sample int) ([]Finding, error) {
	dbs, err := c.ListDatabaseNames(ctx, bson.D{})
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, db := range dbs {
		if db == "admin" || db == "local" || db == "config" {
			continue
		}
		names, err := c.Database(db).ListCollectionNames(ctx, bson.D{{Key: "type", Value: "collection"}})
		if err != nil {
			return nil, err
		}
		sort.Strings(names)
		for _, name := range names {
			if strings.HasPrefix(name, "system.") || name == MetaCollection {
				continue
			}
			ns := db + "." + name
			cur, err := c.Database(db).Collection(name).Aggregate(ctx, mongo.Pipeline{{{Key: "$sample", Value: bson.D{{Key: "size", Value: sample}}}}})
			if err != nil {
				return nil, fmt.Errorf("sample %s: %w", ns, err)
			}
			tallies := map[string]*tally{}
			for cur.Next(ctx) {
				walkStrings(cur.Current, "", 0, func(path, v string) {
					if strings.HasSuffix(path, policy.BidxSuffix) || crypto.IsEnvelope(v) {
						return
					}
					t := tallies[path]
					if t == nil {
						t = &tally{}
						tallies[path] = t
					}
					t.add(v)
				})
			}
			if err := cur.Err(); err != nil {
				return nil, err
			}
			_ = cur.Close(ctx)
			paths := make([]string, 0, len(tallies))
			for p := range tallies {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			for _, p := range paths {
				if f, ok := tallies[p].finding(ns, p); ok {
					out = append(out, f)
				}
			}
		}
	}
	return out, nil
}

func walkStrings(doc bson.Raw, prefix string, depth int, fn func(path, v string)) {
	elems, err := doc.Elements()
	if err != nil {
		return
	}
	for _, e := range elems {
		path := e.Key()
		if prefix != "" {
			path = prefix + "." + path
		}
		if path == "_id" {
			continue
		}
		v := e.Value()
		switch v.Type {
		case bson.TypeString:
			fn(path, v.StringValue())
		case bson.TypeEmbeddedDocument:
			if depth < 2 {
				walkStrings(v.Document(), path, depth+1, fn)
			}
		}
	}
}
