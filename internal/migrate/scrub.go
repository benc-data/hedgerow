package migrate

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// Scrub removes database error messages that can quote stored values
// before an error is shown. MongoDB duplicate-key errors print the
// duplicated key ("dup key: { email: ... }"), and PostgreSQL data
// exceptions print the offending input (`invalid input syntax for type
// date: "..."`). During rollback those values are plaintext. The error's
// code and the context added around it are kept.
func Scrub(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	changed := false
	replace := func(inner, safe string) {
		if inner != "" && strings.Contains(msg, inner) {
			msg = strings.ReplaceAll(msg, inner, safe)
			changed = true
		}
	}

	var pe *pgconn.PgError
	if errors.As(err, &pe) && valueBearingSQLState(pe.Code) {
		safe := fmt.Sprintf("PostgreSQL error SQLSTATE %s", pe.Code)
		if pe.ConstraintName != "" {
			safe += " on constraint " + pe.ConstraintName
		}
		replace(pe.Error(), safe+" (message withheld: it can quote stored values)")
		replace(pe.Message, "(message withheld)")
	}

	var bwe mongo.BulkWriteException
	if errors.As(err, &bwe) {
		for _, we := range bwe.WriteErrors {
			replace(we.Message, mongoSafe(we.Code))
		}
		if bwe.WriteConcernError != nil {
			replace(bwe.WriteConcernError.Message, mongoSafe(bwe.WriteConcernError.Code))
		}
	}
	var wex mongo.WriteException
	if errors.As(err, &wex) {
		for _, we := range wex.WriteErrors {
			replace(we.Message, mongoSafe(we.Code))
		}
		if wex.WriteConcernError != nil {
			replace(wex.WriteConcernError.Message, mongoSafe(wex.WriteConcernError.Code))
		}
	}
	var ce mongo.CommandError
	if errors.As(err, &ce) {
		replace(ce.Message, mongoSafe(int(ce.Code)))
	}
	if !changed {
		if mongo.IsDuplicateKeyError(err) {
			return errors.New("MongoDB duplicate key error (message withheld: it can quote stored values)")
		}
		return err
	}
	return errors.New(msg)
}

// valueBearingSQLState reports SQLSTATE classes whose messages can include
// input values: 22 (data exception) and 23 (integrity constraint).
func valueBearingSQLState(code string) bool {
	return strings.HasPrefix(code, "22") || strings.HasPrefix(code, "23")
}

func mongoSafe(code int) string {
	return fmt.Sprintf("MongoDB error code %d (message withheld: it can quote stored values)", code)
}
