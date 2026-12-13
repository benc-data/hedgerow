package decoy

import (
	"context"
	"errors"

	"go.mongodb.org/mongo-driver/v2/mongo"
)

var errMongoPending = errors.New("mongo decoys are not implemented yet (milestone M7)")

// MongoPlant inserts canary documents (M7).
func MongoPlant(context.Context, *Env, *mongo.Client, string, int) ([]any, error) {
	return nil, errMongoPending
}

// MongoList lists canary documents (M7).
func MongoList(context.Context, *Env, *mongo.Client, string) ([]any, error) {
	return nil, errMongoPending
}

// MongoRemove deletes canary documents (M7).
func MongoRemove(context.Context, *Env, *mongo.Client, string) (int, error) {
	return 0, errMongoPending
}
