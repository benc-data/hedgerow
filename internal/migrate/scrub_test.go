package migrate

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

const secret = "alice.secret@example.com"

func TestScrubMongoDuplicateKey(t *testing.T) {
	inner := mongo.WriteException{WriteErrors: []mongo.WriteError{{Code: 11000,
		Message: `E11000 duplicate key error collection: app.users index: email_unique dup key: { email: "` + secret + `" }`}}}
	err := Scrub(fmt.Errorf("restore unique index on app.users.email: %w", inner))
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("value leaked: %v", err)
	}
	if !strings.Contains(err.Error(), "restore unique index on app.users.email") || !strings.Contains(err.Error(), "11000") {
		t.Fatalf("context lost: %v", err)
	}
	bulk := mongo.BulkWriteException{WriteErrors: []mongo.BulkWriteError{{WriteError: mongo.WriteError{Code: 11000, Message: "dup key: { email: \"" + secret + "\" }"}}}}
	if err := Scrub(fmt.Errorf("x: %w", bulk)); strings.Contains(err.Error(), secret) {
		t.Fatalf("bulk value leaked: %v", err)
	}
	cmd := mongo.CommandError{Code: 11000, Message: "E11000 dup key: { email: \"" + secret + "\" }"}
	if err := Scrub(cmd); strings.Contains(err.Error(), secret) {
		t.Fatalf("command value leaked: %v", err)
	}
}

func TestScrubPostgres(t *testing.T) {
	pe := &pgconn.PgError{Severity: "ERROR", Code: "22007", Message: `invalid input syntax for type date: "` + secret + `"`}
	err := Scrub(fmt.Errorf("restore type date: %w", pe))
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "22007") || !strings.Contains(err.Error(), "restore type date") {
		t.Fatalf("got %v", err)
	}
	// Other errors are kept as they are.
	perm := &pgconn.PgError{Severity: "ERROR", Code: "42501", Message: "permission denied for table users"}
	if got := Scrub(perm); got.Error() != perm.Error() {
		t.Fatalf("changed: %v", got)
	}
	plain := errors.New("plain")
	if !errors.Is(Scrub(plain), plain) || Scrub(nil) != nil {
		t.Fatal("non-database errors must pass through")
	}
}
