package migrate

import (
	"sort"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestWalkStrings(t *testing.T) {
	doc, _ := bson.Marshal(bson.D{
		{Key: "_id", Value: "x"}, {Key: "email", Value: "a@b.com"}, {Key: "n", Value: 1},
		{Key: "a", Value: bson.D{{Key: "b", Value: bson.D{{Key: "c", Value: "deep"}, {Key: "d", Value: bson.D{{Key: "e", Value: "too deep"}}}}}}},
		{Key: "arr", Value: bson.A{"x"}},
	})
	var paths []string
	walkStrings(doc, "", 0, func(p, _ string) { paths = append(paths, p) })
	sort.Strings(paths)
	if len(paths) != 2 || paths[0] != "a.b.c" || paths[1] != "email" {
		t.Fatalf("paths = %v", paths)
	}
}

func TestLookupString(t *testing.T) {
	doc, _ := bson.Marshal(bson.D{{Key: "address", Value: bson.D{{Key: "street", Value: "s"}}}, {Key: "n", Value: 1}})
	if v, ok := lookupString(doc, "address.street"); !ok || v != "s" {
		t.Fatal("nested lookup")
	}
	if _, ok := lookupString(doc, "n"); ok {
		t.Fatal("non-string reported as string")
	}
	if _, ok := lookupString(doc, "missing.x"); ok {
		t.Fatal("missing path found")
	}
}
