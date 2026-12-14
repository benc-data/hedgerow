package mongo

import (
	"fmt"
	"github.com/benc-data/hedgerow/internal/brand"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/policy"
	"github.com/benc-data/hedgerow/internal/protect"
)

// rejectError is a refusal whose message names the field, never a value.
type rejectError struct{ msg string }

func (e *rejectError) Error() string { return e.msg }

func reject(format string, args ...any) error { return &rejectError{msg: fmt.Sprintf(format, args...)} }

// collInfo describes a protected collection.
type collInfo struct {
	ns   string
	refs []policy.FieldRef
}

func newCollInfo(ns string, c *policy.Collection) *collInfo {
	ci := &collInfo{ns: ns}
	for _, p := range policy.SortedKeys(c.Fields) {
		ci.refs = append(ci.refs, policy.FieldRef{Namespace: ns, Name: p, Field: c.Fields[p]})
	}
	return ci
}

type relation uint8

const (
	relNone   relation = iota
	relExact           // path is a protected field
	relParent          // path is an ancestor of a protected field
	relInside          // path is below a protected field
	relBidx            // path is a blind-index field
)

func join(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

// isArraySegment reports positional and numeric path segments.
func isArraySegment(s string) bool {
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "$") {
		return true
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// classify relates a dotted path to the protected fields. Paths with array
// segments that touch a protected field are reported as relInside so they
// are rejected (arrays of sub-documents are not supported).
func (ci *collInfo) classify(path string) (*policy.FieldRef, relation) {
	segs := strings.Split(path, ".")
	clean := segs[:0:0]
	hasArray := false
	for _, s := range segs {
		if isArraySegment(s) {
			hasArray = true
			continue
		}
		clean = append(clean, s)
	}
	p := strings.Join(clean, ".")
	for i := range ci.refs {
		ref := &ci.refs[i]
		var rel relation
		switch {
		case p == ref.Name:
			rel = relExact
		case p == ref.Name+policy.BidxSuffix:
			rel = relBidx
		case strings.HasPrefix(ref.Name, p+"."):
			rel = relParent
		case strings.HasPrefix(p, ref.Name+"."):
			rel = relInside
		default:
			continue
		}
		if hasArray && rel != relNone {
			return ref, relInside
		}
		return ref, rel
	}
	return nil, relNone
}

type rewriter struct {
	keys *crypto.Keyring
}

func (r *rewriter) fk(ref *policy.FieldRef) (*crypto.FieldKeys, error) {
	return r.keys.For(ref.Namespace, ref.Name, ref.Field.Normalize)
}

// ---------------------------------------------------------------------------
// filters

func (r *rewriter) rewriteFilter(ci *collInfo, f bson.D) (bson.D, error) {
	out := make(bson.D, 0, len(f))
	for _, e := range f {
		switch e.Key {
		case "$and", "$or", "$nor":
			arr, ok := e.Value.(bson.A)
			if !ok {
				return nil, reject("%s must be an array", e.Key)
			}
			na := make(bson.A, len(arr))
			for i, x := range arr {
				d, ok := x.(bson.D)
				if !ok {
					return nil, reject("%s entries must be documents", e.Key)
				}
				nd, err := r.rewriteFilter(ci, d)
				if err != nil {
					return nil, err
				}
				na[i] = nd
			}
			out = append(out, bson.E{Key: e.Key, Value: na})
			continue
		case "$comment":
			out = append(out, e)
			continue
		}
		if strings.HasPrefix(e.Key, "$") {
			return nil, reject("query operator %s is not supported on protected collection %s", e.Key, ci.ns)
		}
		ref, rel := ci.classify(e.Key)
		switch rel {
		case relNone:
			out = append(out, e)
		case relExact:
			ne, err := r.eqFilter(ref, e)
			if err != nil {
				return nil, err
			}
			out = append(out, ne)
		case relParent:
			if d, ok := e.Value.(bson.D); ok && onlyOps(d, "$exists", "$type") {
				out = append(out, e)
				continue
			}
			return nil, reject("matching sub-document %s is not supported because it contains protected field %s", e.Key, ref.Key())
		case relBidx:
			return nil, reject("field %s is managed by %s", e.Key, brand.Name)
		default:
			return nil, reject("queries inside protected field %s are not supported", ref.Key())
		}
	}
	return out, nil
}

func onlyOps(d bson.D, ops ...string) bool {
	if len(d) == 0 {
		return false
	}
	for _, e := range d {
		ok := false
		for _, op := range ops {
			if e.Key == op {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// eqFilter rewrites equality on a protected field to its blind index.
func (r *rewriter) eqFilter(ref *policy.FieldRef, e bson.E) (bson.E, error) {
	fk, err := r.fk(ref)
	if err != nil {
		return bson.E{}, err
	}
	needBidx := func() error {
		if !ref.Field.BlindIndex {
			return reject("protected field %s has no blind index, so equality lookups are not supported", ref.Key())
		}
		return nil
	}
	bidxKey := e.Key + policy.BidxSuffix
	hash := func(v any) (any, bool, error) {
		switch x := v.(type) {
		case nil:
			return nil, false, nil
		case string:
			return fk.BlindIndex(x), true, nil
		}
		return nil, false, reject("values compared with protected field %s must be strings", ref.Key())
	}
	switch v := e.Value.(type) {
	case nil:
		return e, nil
	case string:
		if err := needBidx(); err != nil {
			return bson.E{}, err
		}
		return bson.E{Key: bidxKey, Value: fk.BlindIndex(v)}, nil
	case bson.D:
		out := make(bson.D, 0, len(v))
		anyString := false
		for _, op := range v {
			switch op.Key {
			case "$eq", "$ne":
				h, isStr, err := hash(op.Value)
				if err != nil {
					return bson.E{}, err
				}
				anyString = anyString || isStr
				out = append(out, bson.E{Key: op.Key, Value: h})
			case "$in", "$nin":
				arr, ok := op.Value.(bson.A)
				if !ok {
					return bson.E{}, reject("%s on protected field %s needs an array", op.Key, ref.Key())
				}
				na := make(bson.A, len(arr))
				for i, x := range arr {
					h, isStr, err := hash(x)
					if err != nil {
						return bson.E{}, err
					}
					anyString = anyString || isStr
					na[i] = h
				}
				out = append(out, bson.E{Key: op.Key, Value: na})
			default:
				return bson.E{}, reject("operator %s is not supported on protected field %s", op.Key, ref.Key())
			}
		}
		if !anyString {
			return e, nil
		}
		if err := needBidx(); err != nil {
			return bson.E{}, err
		}
		return bson.E{Key: bidxKey, Value: out}, nil
	case bson.Regex:
		return bson.E{}, reject("operator $regex is not supported on protected field %s", ref.Key())
	}
	return bson.E{}, reject("values compared with protected field %s must be strings", ref.Key())
}

// checkSort rejects sorting on protected fields.
func checkSort(ci *collInfo, v any) error {
	d, ok := v.(bson.D)
	if !ok {
		return nil
	}
	for _, e := range d {
		if ref, rel := ci.classify(e.Key); rel != relNone {
			return reject("sort on protected field %s is not supported", ref.Key())
		}
	}
	return nil
}

// checkProjection allows plain inclusion or exclusion of protected fields.
func checkProjection(ci *collInfo, v any) error {
	d, ok := v.(bson.D)
	if !ok {
		return nil
	}
	for _, e := range d {
		ref, rel := ci.classify(e.Key)
		if rel == relNone {
			continue
		}
		switch e.Value.(type) {
		case int32, int64, float64, bool:
		default:
			return reject("projection expressions on protected field %s are not supported", ref.Key())
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// documents

// transformDoc encrypts protected fields of an inserted or replacement
// document and adds their blind-index siblings.
func (r *rewriter) transformDoc(ci *collInfo, doc bson.D, prefix string) (bson.D, error) {
	out := make(bson.D, 0, len(doc)+1)
	for _, e := range doc {
		path := join(prefix, e.Key)
		ref, rel := ci.classify(path)
		switch rel {
		case relNone:
			out = append(out, e)
		case relBidx:
			return nil, reject("field %s is managed by %s", path, brand.Name)
		case relExact:
			switch v := e.Value.(type) {
			case nil:
				out = append(out, e)
			case string:
				fk, err := r.fk(ref)
				if err != nil {
					return nil, err
				}
				env, err := fk.Encrypt(v)
				if err != nil {
					return nil, err
				}
				out = append(out, bson.E{Key: e.Key, Value: env})
				if ref.Field.BlindIndex {
					out = append(out, bson.E{Key: e.Key + policy.BidxSuffix, Value: fk.BlindIndex(v)})
				}
			default:
				return nil, reject("protected field %s must be a string", ref.Key())
			}
		case relParent:
			switch v := e.Value.(type) {
			case bson.D:
				nd, err := r.transformDoc(ci, v, path)
				if err != nil {
					return nil, err
				}
				out = append(out, bson.E{Key: e.Key, Value: nd})
			case bson.A:
				return nil, reject("arrays of sub-documents are not supported for protected field %s", ref.Key())
			default:
				out = append(out, e)
			}
		default:
			return nil, reject("protected field %s must be a string", ref.Key())
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// updates

// rewriteUpdate transforms an update document. filter is the original
// (not rewritten) query, used to fill protected fields on upsert.
func (r *rewriter) rewriteUpdate(ci *collInfo, u any, filter bson.D, upsert bool) (any, error) {
	switch v := u.(type) {
	case bson.A:
		return nil, reject("pipeline updates are not supported on protected collection %s", ci.ns)
	case bson.D:
		if len(v) == 0 || !strings.HasPrefix(v[0].Key, "$") {
			return r.transformDoc(ci, v, "")
		}
		return r.operatorUpdate(ci, v, filter, upsert)
	}
	return u, nil
}

func (r *rewriter) operatorUpdate(ci *collInfo, u bson.D, filter bson.D, upsert bool) (bson.D, error) {
	out := make(bson.D, 0, len(u)+1)
	var unsets bson.D
	set := map[string]bool{}
	for _, op := range u {
		fields, ok := op.Value.(bson.D)
		if !ok {
			return nil, reject("update operator %s needs a document", op.Key)
		}
		switch op.Key {
		case "$set", "$setOnInsert":
			nf := make(bson.D, 0, len(fields))
			for _, f := range fields {
				ref, rel := ci.classify(f.Key)
				switch rel {
				case relNone:
					nf = append(nf, f)
				case relBidx:
					return nil, reject("field %s is managed by %s", f.Key, brand.Name)
				case relExact:
					set[ref.Name] = true
					switch val := f.Value.(type) {
					case nil:
						nf = append(nf, f)
						if ref.Field.BlindIndex {
							unsets = append(unsets, bson.E{Key: f.Key + policy.BidxSuffix, Value: ""})
						}
					case string:
						fk, err := r.fk(ref)
						if err != nil {
							return nil, err
						}
						env, err := fk.Encrypt(val)
						if err != nil {
							return nil, err
						}
						nf = append(nf, bson.E{Key: f.Key, Value: env})
						if ref.Field.BlindIndex {
							nf = append(nf, bson.E{Key: f.Key + policy.BidxSuffix, Value: fk.BlindIndex(val)})
						}
					default:
						return nil, reject("protected field %s must be a string", ref.Key())
					}
				case relParent:
					switch val := f.Value.(type) {
					case bson.D:
						nd, err := r.transformDoc(ci, val, f.Key)
						if err != nil {
							return nil, err
						}
						nf = append(nf, bson.E{Key: f.Key, Value: nd})
						set[ref.Name] = true
					case bson.A:
						return nil, reject("arrays of sub-documents are not supported for protected field %s", ref.Key())
					default:
						nf = append(nf, f)
					}
				default:
					return nil, reject("updates inside protected field %s are not supported", ref.Key())
				}
			}
			out = append(out, bson.E{Key: op.Key, Value: nf})
		case "$unset":
			nf := append(bson.D{}, fields...)
			for _, f := range fields {
				ref, rel := ci.classify(f.Key)
				switch rel {
				case relExact:
					if ref.Field.BlindIndex {
						nf = append(nf, bson.E{Key: f.Key + policy.BidxSuffix, Value: ""})
					}
				case relInside, relBidx:
					return nil, reject("$unset inside protected field %s is not supported", ref.Key())
				}
			}
			unsets = append(unsets, nf...)
		default:
			for _, f := range fields {
				paths := []string{f.Key}
				if op.Key == "$rename" {
					if s, ok := f.Value.(string); ok {
						paths = append(paths, s)
					}
				}
				for _, p := range paths {
					if ref, rel := ci.classify(p); rel != relNone {
						return nil, reject("update operator %s is not supported on protected field %s", op.Key, ref.Key())
					}
				}
			}
			out = append(out, op)
		}
	}
	if len(unsets) > 0 {
		out = append(out, bson.E{Key: "$unset", Value: unsets})
	}
	if upsert {
		// An upsert copies equality fields from the query into the new
		// document; the rewritten query only holds the blind index, so add
		// the encrypted value explicitly.
		var extra bson.D
		for _, e := range filter {
			ref, rel := ci.classify(e.Key)
			s, isStr := e.Value.(string)
			if rel != relExact || !isStr || set[ref.Name] {
				continue
			}
			fk, err := r.fk(ref)
			if err != nil {
				return nil, err
			}
			env, err := fk.Encrypt(s)
			if err != nil {
				return nil, err
			}
			extra = append(extra, bson.E{Key: e.Key, Value: env})
		}
		if len(extra) > 0 {
			merged := false
			for i, op := range out {
				if op.Key == "$setOnInsert" {
					out[i].Value = append(op.Value.(bson.D), extra...)
					merged = true
				}
			}
			if !merged {
				out = append(out, bson.E{Key: "$setOnInsert", Value: extra})
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// results

// revealDoc decrypts protected fields for the caller and removes blind
// indexes.
func revealDoc(st *protect.Statement, ci *collInfo, doc bson.D, prefix string) (bson.D, error) {
	out := make(bson.D, 0, len(doc))
	for _, e := range doc {
		path := join(prefix, e.Key)
		ref, rel := ci.classify(path)
		switch rel {
		case relBidx:
			continue
		case relExact:
			if s, ok := e.Value.(string); ok {
				v, err := st.Reveal(*ref, s)
				if err != nil {
					return nil, err
				}
				out = append(out, bson.E{Key: e.Key, Value: v})
				continue
			}
		case relParent:
			if d, ok := e.Value.(bson.D); ok {
				nd, err := revealDoc(st, ci, d, path)
				if err != nil {
					return nil, err
				}
				out = append(out, bson.E{Key: e.Key, Value: nd})
				continue
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// protectedSet matches protected collections by bare name (in any
// database, because pipelines and commands can name another database) or
// by full namespace.
type protectedSet map[string]string

func protectedNames(p *policy.Policy) protectedSet {
	out := protectedSet{}
	if p.Mongo == nil {
		return out
	}
	for _, ns := range policy.SortedKeys(p.Mongo.Collections) {
		_, coll, _ := strings.Cut(ns, ".")
		out[ns] = ns
		if _, ok := out[coll]; !ok {
			out[coll] = ns
		}
	}
	return out
}

// targetKeys are the keys under which commands and pipeline stages name a
// collection to read from or write to: $lookup/$graphLookup (from),
// $unionWith, $out, $merge (string, into, coll), mapReduce (out, replace,
// merge, reduce), renameCollection (renameCollection, to), applyOps (ns),
// cloneCollectionAsCapped (toCollection) and create (viewOn).
var targetKeys = map[string]bool{
	"from": true, "coll": true, "$unionWith": true, "$out": true, "$merge": true, "into": true,
	"out": true, "replace": true, "merge": true, "reduce": true,
	"renameCollection": true, "to": true, "ns": true, "toCollection": true, "viewOn": true,
	"cloneCollectionAsCapped": true, "mapReduce": true, "mapreduce": true,
}

// mentionsCollection returns the protected namespace that v names under a
// target key, or "".
func mentionsCollection(v any, names protectedSet) string {
	switch x := v.(type) {
	case bson.D:
		for _, e := range x {
			if targetKeys[e.Key] {
				if s, ok := e.Value.(string); ok {
					if ns, ok := names[s]; ok {
						return ns
					}
				}
			}
			if n := mentionsCollection(e.Value, names); n != "" {
				return n
			}
		}
	case bson.A:
		for _, y := range x {
			if n := mentionsCollection(y, names); n != "" {
				return n
			}
		}
	}
	return ""
}
