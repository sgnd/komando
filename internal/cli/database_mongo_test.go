package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// TestMongoLive runs komando's database mongodb commands against a real MongoDB:
//
//	docker run -d -p 127.0.0.1:27018:27017 -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD=rootpw mongo:7.0.45
//	KOMANDO_TEST_MONGO=127.0.0.1:27018 go test ./internal/cli -run MongoLive
func TestMongoLive(t *testing.T) {
	addr := os.Getenv("KOMANDO_TEST_MONGO")
	if addr == "" {
		t.Skip("KOMANDO_TEST_MONGO is not set")
	}
	invHome(t)
	withStdin(t, "rootpw\n", func() { mustRun(t, "credential", "password", "add", "mongo-pass") })
	saveSecrets(t, "mongo-pass")
	mustRun(t, "database", "mongodb", "add", "shop", "mongodb://root@"+addr+"/shop_e2e?authSource=admin", "--credential", "mongo-pass")
	mustRun(t, "database", "mongodb", "query", "shop", "--write", "--allow-dangerous", `{"dropDatabase": 1}`)

	r := mustRun(t, "test", "shop")["results"].([]any)[0].(map[string]any)
	if det, _ := r["detail"].(map[string]any); r["ok"] != true || det["check"] != "login" || !strings.Contains(fmt.Sprint(det["version"]), ".") {
		t.Errorf("test logs in and reads the version: %v", r)
	}
	ins := mustRun(t, "database", "mongodb", "query", "shop", "--write", `{"insert": "users", "documents": [{"name": "Ada", "plan": "pro"}, {"name": "Bob", "plan": "free", "address": {"city": "Oslo"}}]}`)
	if ins["reply"].(map[string]any)["n"].(float64) != 2 || ins["risk"] != "write" {
		t.Errorf("insert: %v", ins)
	}
	d := mustRun(t, "database", "mongodb", "query", "shop", `{"find": "users", "filter": {"plan": "pro"}, "projection": {"_id": 0}}`)
	if docs := d["documents"].([]any); len(docs) != 1 || docs[0].(map[string]any)["name"] != "Ada" || d["risk"] != "read" {
		t.Errorf("find: %v", d)
	}
	agg := mustRun(t, "database", "mongodb", "query", "shop", `{"aggregate": "users", "pipeline": [{"$group": {"_id": "$plan", "n": {"$sum": 1}}}, {"$sort": {"_id": 1}}], "cursor": {}}`)
	if agg["count"].(float64) != 2 {
		t.Errorf("aggregate: %v", agg)
	}
	if d := mustRun(t, "database", "mongodb", "query", "shop", "-n", "1", `{"find": "users"}`); d["count"].(float64) != 1 || d["truncated"] != "documents" {
		t.Errorf("--limit: %v", d)
	}

	wantCode(t, "WRITE_REQUIRES_FLAG", "database", "mongodb", "query", "shop", `{"insert": "users", "documents": [{"name": "Eve"}]}`)
	wantCode(t, "WRITE_REQUIRES_FLAG", "database", "mongodb", "query", "shop", `{"aggregate": "users", "pipeline": [{"$out": "copy"}], "cursor": {}}`)
	wantCode(t, "POLICY_BLOCKED", "database", "mongodb", "query", "shop", "--write", `{"delete": "users", "deletes": [{"q": {}, "limit": 0}]}`)
	dry := mustRun(t, "database", "mongodb", "query", "shop", "--write", "--dry-run", `{"update": "users", "updates": [{"q": {"name": "Bob"}, "u": {"$set": {"plan": "pro"}}}]}`)
	if !strings.Contains(dry["note"].(string), "nothing was sent") {
		t.Errorf("dry run: %v", dry)
	}
	if d := mustRun(t, "database", "mongodb", "query", "shop", `{"count": "users", "query": {"plan": "pro"}}`); d["reply"].(map[string]any)["n"].(float64) != 1 {
		t.Errorf("the dry run sent nothing: %v", d)
	}
	wantCode(t, "USAGE", "database", "mongodb", "query", "shop", "select * from users")

	// a slow read, found with currentOp and stopped with killOp
	cli, err := mongo.Connect(options.Client().ApplyURI("mongodb://root:rootpw@" + addr + "/?authSource=admin"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Disconnect(context.Background()) }()
	slow := make(chan error, 1)
	go func() {
		_, err := cli.Database("shop_e2e").Collection("users").Find(context.Background(), bson.D{{Key: "$where", Value: "sleep(30000) || true"}})
		slow <- err
	}()
	var opid any
	for i := 0; i < 50 && opid == nil; i++ {
		time.Sleep(100 * time.Millisecond)
		cur := mustRun(t, "database", "mongodb", "query", "shop", `{"currentOp": 1, "$all": true, "$db": "admin"}`)
		for _, x := range cur["reply"].(map[string]any)["inprog"].([]any) {
			if r := x.(map[string]any); strings.Contains(fmt.Sprint(r["command"]), "sleep(30000)") {
				opid = r["opid"]
			}
		}
	}
	if opid == nil {
		t.Fatal("currentOp does not show the slow read")
	}
	kill := fmt.Sprintf(`{"killOp": 1, "op": %v, "$db": "admin"}`, opid)
	wantCode(t, "POLICY_BLOCKED", "database", "mongodb", "query", "shop", "--write", kill)
	if d := mustRun(t, "database", "mongodb", "query", "shop", "--write", "--allow-dangerous", "--dry-run", kill); !strings.Contains(d["note"].(string), "nothing was sent") {
		t.Errorf("killOp --dry-run: %v", d)
	}
	if d := mustRun(t, "database", "mongodb", "query", "shop", "--write", "--allow-dangerous", kill); d["reply"] == nil {
		t.Errorf("killOp: %v", d)
	}
	select {
	case err := <-slow:
		if err == nil || !strings.Contains(err.Error(), "interrupted") {
			t.Errorf("the read was not stopped: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Error("the read still runs after killOp")
	}
	mustRun(t, "database", "mongodb", "query", "shop", "--write", "--allow-dangerous", `{"dropDatabase": 1}`)
	mustRun(t, "database", "mongodb", "edit", "shop", "--protected")
	wantCode(t, "PROTECTED_TARGET", "database", "mongodb", "query", "shop", "--write", `{"insert": "users", "documents": [{"name": "Eve"}]}`)
	mustRun(t, "database", "mongodb", "query", "shop", `{"find": "users"}`) // reading stays allowed
}
