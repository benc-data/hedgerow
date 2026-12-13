package migrate

import (
	"context"
	"errors"

	"go.mongodb.org/mongo-driver/v2/mongo"
)

var errMongoPending = errors.New("mongo migration is not implemented yet (milestone M7)")

// MongoScan samples string fields (M7).
func MongoScan(context.Context, *mongo.Client, int) ([]Finding, error) { return nil, errMongoPending }

// MongoPrepare creates blind-index indexes (M7).
func MongoPrepare(context.Context, *Env, *mongo.Client, string) error { return errMongoPending }

// MongoBackfill encrypts plaintext values (M7).
func MongoBackfill(context.Context, *Env, *mongo.Client, string, BackfillOptions) error {
	return errMongoPending
}

// MongoVerify checks a collection (M7).
func MongoVerify(context.Context, *Env, *mongo.Client, string, int) ([]VerifyReport, error) {
	return nil, errMongoPending
}

// MongoRollback decrypts a collection (M7).
func MongoRollback(context.Context, *Env, *mongo.Client, string, RollbackOptions) error {
	return errMongoPending
}
