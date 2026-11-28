package dbx

import (
	"context"
	"fmt"
	"strconv"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/sgnd/komando/internal/out"
)

// MongoDB's side of db kill.

// MongoSession is the operation opid as db activity --all shows it.
func MongoSession(ctx context.Context, m *Mongo, opid int64) (map[string]any, error) {
	rows, err := MongoActivity(ctx, m, true)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if fmt.Sprint(r["pid"]) == strconv.FormatInt(opid, 10) {
			return r, nil
		}
	}
	return nil, out.Errf(out.ExitNotFound, "SESSION_NOT_FOUND", "list operations with `komando database mongodb query CONN '{\"currentOp\": 1, \"$all\": true, \"$db\": \"admin\"}'`", "no operation %d", opid)
}

// MongoKill stops one operation (killOp). The client stays connected.
func MongoKill(ctx context.Context, m *Mongo, opid int64) error {
	cmd := bson.D{{Key: "killOp", Value: 1}, {Key: "op", Value: opid}}
	return mongoErr(m.C.Database("admin").RunCommand(ctx, cmd).Err())
}

// MongoKillNoSession is db kill --session on MongoDB, which stops
// operations, not connections.
func MongoKillNoSession() error {
	return out.Errf(out.ExitUsage, "NOT_SUPPORTED",
		"MongoDB stops operations (killOp), not connections: drop --session",
		"db kill --session is not available for mongodb")
}
