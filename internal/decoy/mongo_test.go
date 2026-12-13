package decoy

import (
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/benc-data/hedgerow/internal/policy"
)

func TestSetPath(t *testing.T) {
	d := setPath(nil, "address.street", "x")
	d = setPath(d, "address.city", "y")
	d = setPath(d, "email", "z")
	b, _ := bson.MarshalExtJSON(d, false, false)
	if string(b) != `{"address":{"street":"x","city":"y"},"email":"z"}` {
		t.Fatalf("got %s", b)
	}
}

func TestShapeFrom(t *testing.T) {
	src, _ := bson.Marshal(bson.D{
		{Key: "_id", Value: 1}, {Key: "email", Value: "real@example.com"}, {Key: "email__bidx", Value: "abc"},
		{Key: "plan", Value: "pro"}, {Key: "visits", Value: int32(3)},
		{Key: "address", Value: bson.D{{Key: "street", Value: "1 Real St"}, {Key: "city", Value: "Realtown"}}},
	})
	refs := []policy.FieldRef{{Name: "email"}, {Name: "address.street"}}
	d := shapeFrom(NewGenerator("canary.example.org"), src, "", refs)
	b, _ := bson.MarshalExtJSON(d, false, false)
	s := string(b)
	for _, bad := range []string{"real@example.com", "1 Real St", "Realtown", "email", "_id", "abc"} {
		if contains(s, bad) {
			t.Fatalf("shape copies %q: %s", bad, s)
		}
	}
	for _, want := range []string{"plan", "visits", "city"} {
		if !contains(s, want) {
			t.Fatalf("shape lacks %q: %s", want, s)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
