package decoy

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/policy"
)

func (e *Env) mongoRefs(ns string) ([]policy.FieldRef, error) {
	if e.Policy.Mongo == nil || e.Policy.Mongo.Collections[ns] == nil {
		return nil, fmt.Errorf("collection %s is not in the policy", ns)
	}
	c := e.Policy.Mongo.Collections[ns]
	var refs []policy.FieldRef
	for _, p := range policy.SortedKeys(c.Fields) {
		refs = append(refs, policy.FieldRef{Namespace: ns, Name: p, Field: c.Fields[p]})
	}
	return refs, nil
}

func mongoColl(c *mongo.Client, ns string) *mongo.Collection {
	db, coll, _ := strings.Cut(ns, ".")
	return c.Database(db).Collection(coll)
}

// setPath sets a dotted path in d, creating sub-documents as needed.
func setPath(d bson.D, path string, v any) bson.D {
	head, rest, nested := strings.Cut(path, ".")
	for i, e := range d {
		if e.Key != head {
			continue
		}
		if !nested {
			d[i].Value = v
			return d
		}
		sub, _ := e.Value.(bson.D)
		d[i].Value = setPath(sub, rest, v)
		return d
	}
	if !nested {
		return append(d, bson.E{Key: head, Value: v})
	}
	return append(d, bson.E{Key: head, Value: setPath(nil, rest, v)})
}

// shapeFrom copies the shape of an existing document with generated values,
// so canaries look like real documents. Protected paths and blind indexes
// are skipped; they are filled in separately.
func shapeFrom(gen *Generator, src bson.Raw, prefix string, refs []policy.FieldRef) bson.D {
	var out bson.D
	elems, err := src.Elements()
	if err != nil {
		return nil
	}
	for _, e := range elems {
		path := e.Key()
		if prefix != "" {
			path = prefix + "." + path
		}
		if path == "_id" || strings.HasSuffix(path, policy.BidxSuffix) {
			continue
		}
		protected := false
		for _, r := range refs {
			if r.Name == path {
				protected = true
			}
		}
		if protected {
			continue
		}
		v := e.Value()
		var nv any
		var ok bool
		switch v.Type {
		case bson.TypeString:
			nv, ok = gen.PlainValue(e.Key(), "text")
		case bson.TypeInt32, bson.TypeInt64:
			var x any
			x, ok = gen.PlainValue(e.Key(), "integer")
			if ok {
				nv = int64(x.(int))
			}
		case bson.TypeDouble:
			nv, ok = gen.PlainValue(e.Key(), "double precision")
		case bson.TypeBoolean:
			nv, ok = gen.PlainValue(e.Key(), "boolean")
		case bson.TypeDateTime:
			nv, ok = gen.PlainValue(e.Key(), "timestamp")
		case bson.TypeEmbeddedDocument:
			nv, ok = shapeFrom(gen, v.Document(), path, refs), true
		}
		if ok {
			out = append(out, bson.E{Key: e.Key(), Value: nv})
		}
	}
	return out
}

// MongoPlant inserts count canary documents whose protected values are
// sealed with the canary key and carry normal blind indexes.
func MongoPlant(ctx context.Context, env *Env, c *mongo.Client, ns string, count int) ([]any, error) {
	refs, err := env.mongoRefs(ns)
	if err != nil {
		return nil, err
	}
	coll := mongoColl(c, ns)
	var sample bson.Raw
	cur, err := coll.Aggregate(ctx, mongo.Pipeline{{{Key: "$sample", Value: bson.D{{Key: "size", Value: 1}}}}})
	if err == nil {
		if cur.Next(ctx) {
			sample = append(bson.Raw(nil), cur.Current...)
		}
		_ = cur.Close(ctx)
	}
	gen := NewGenerator(env.Policy.Canary.EmailDomain)
	var ids []any
	for i := 0; i < count; i++ {
		var doc bson.D
		if sample != nil {
			doc = shapeFrom(gen, sample, "", refs)
		}
		for _, ref := range refs {
			fk, err := env.Keys.For(ref.Namespace, ref.Name, ref.Field.Normalize)
			if err != nil {
				return nil, err
			}
			plain := gen.ProtectedValue(ref.Name, ref.Field.Mask)
			envl, err := fk.EncryptCanary(plain)
			if err != nil {
				return nil, err
			}
			doc = setPath(doc, ref.Name, envl)
			if ref.Field.BlindIndex {
				doc = setPath(doc, ref.Name+policy.BidxSuffix, fk.BlindIndex(plain))
			}
		}
		res, err := coll.InsertOne(ctx, doc)
		if err != nil {
			return nil, fmt.Errorf("insert canary: %w", err)
		}
		ids = append(ids, res.InsertedID)
	}
	env.printf("decoy: planted %d canary documents in %s\n", len(ids), ns)
	return ids, nil
}

// MongoList returns the _id of documents whose protected values open with
// the canary key.
func MongoList(ctx context.Context, env *Env, c *mongo.Client, ns string) ([]any, error) {
	refs, err := env.mongoRefs(ns)
	if err != nil {
		return nil, err
	}
	var or bson.A
	proj := bson.D{{Key: "_id", Value: 1}}
	for _, r := range refs {
		or = append(or, bson.D{{Key: r.Name, Value: bson.Regex{Pattern: "^" + regexp.QuoteMeta(crypto.Prefix)}}})
		proj = append(proj, bson.E{Key: r.Name, Value: 1})
	}
	cur, err := mongoColl(c, ns).Find(ctx, bson.D{{Key: "$or", Value: or}}, options.Find().SetProjection(proj))
	if err != nil {
		return nil, err
	}
	defer func() { _ = cur.Close(ctx) }()
	var out []any
	for cur.Next(ctx) {
		for _, r := range refs {
			v, err := cur.Current.LookupErr(strings.Split(r.Name, ".")...)
			if err != nil {
				continue
			}
			s, ok := v.StringValueOK()
			if !ok || !crypto.IsEnvelope(s) {
				continue
			}
			fk, err := env.Keys.For(r.Namespace, r.Name, r.Field.Normalize)
			if err != nil {
				return nil, err
			}
			if _, canary, err := fk.Decrypt(s); err == nil && canary {
				var id any
				if err := cur.Current.Lookup("_id").Unmarshal(&id); err != nil {
					return nil, err
				}
				out = append(out, id)
				break
			}
		}
	}
	return out, cur.Err()
}

// MongoRemove deletes every canary document in ns.
func MongoRemove(ctx context.Context, env *Env, c *mongo.Client, ns string) (int, error) {
	ids, err := MongoList(ctx, env, c, ns)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		env.printf("decoy: removed 0 canary documents from %s\n", ns)
		return 0, nil
	}
	res, err := mongoColl(c, ns).DeleteMany(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: bson.A(ids)}}}})
	if err != nil {
		return 0, err
	}
	if res.DeletedCount != int64(len(ids)) {
		return int(res.DeletedCount), errors.New("some canary documents changed while being removed; run decoy remove again")
	}
	env.printf("decoy: removed %d canary documents from %s\n", res.DeletedCount, ns)
	return int(res.DeletedCount), nil
}
