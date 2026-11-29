package store

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/sealdb"
)

// format2SecretTimes rewrites the vault records of the format-2 fixture
// with the given changed time, in the record shape v0.17 wrote
// (internal/vault/sealed.go: name, nonce, data, updated_at); a nil time
// writes a record with no updated_at at all.
func format2SecretTimes(t *testing.T, times map[string]*time.Time) {
	t.Helper()
	d, _, err := openFormat2()
	if err != nil {
		t.Fatal(err)
	}
	err = d.Update(context.Background(), func(tx *sealdb.Tx) error {
		rows, err := tx.List("secret")
		if err != nil {
			return err
		}
		for _, r := range rows {
			var e map[string]json.RawMessage
			if err := json.Unmarshal(r.Data, &e); err != nil {
				return err
			}
			var name string
			if err := json.Unmarshal(e["name"], &name); err != nil {
				return err
			}
			at, ok := times[name]
			if !ok {
				continue
			}
			delete(e, "updated_at")
			if at != nil {
				b, _ := json.Marshal(*at)
				e["updated_at"] = b
			}
			b, err := json.Marshal(e)
			if err != nil {
				return err
			}
			if _, err := tx.Put("secret", r.ID, b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// format2Rows is every record of typ, raw, by ID.
func format2Rows(t *testing.T, d *sealdb.DB, typ string) map[string][]byte {
	t.Helper()
	m := map[string][]byte{}
	err := d.View(context.Background(), func(tx *sealdb.Tx) error {
		rows, err := tx.List(typ)
		for _, r := range rows {
			m[r.ID] = r.Data
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The move keeps the changed time of every value: a password, a token,
// each copy of a value two users shared, and the zero time where the old
// record had none (never the time of the move). Entries and keys keep
// theirs too, and the backup holds the old records as they were.
func TestMigrate3KeepsTimes(t *testing.T) {
	format2Store(t)
	at := func(day int) *time.Time {
		v := time.Date(2025, 3, day, 8, 15, 30, 0, time.UTC)
		return &v
	}
	format2SecretTimes(t, map[string]*time.Time{
		"win-pw": at(1), "nats-creds": at(2), "shared-pw": at(3), "pg-pass": at(4), "unused-token": nil,
	})
	created, updated := at(10), at(11)
	format2Edit(t, func(s *State) {
		s.Hosts["web1"].CreatedAt, s.Hosts["web1"].UpdatedAt = *created, *updated
		s.Conns["pg"].CreatedAt, s.Conns["pg"].UpdatedAt = *created, *updated
		s.Vpns["wg"].CreatedAt, s.Vpns["wg"].UpdatedAt = *created, *updated
		s.Keys["deploy"].CreatedAt = *created
		s.Snippets["r1"].CreatedAt = *created
	})
	d, _, err := openFormat2()
	if err != nil {
		t.Fatal(err)
	}
	oldSecrets := format2Rows(t, d, "secret")
	Close()

	start := time.Now()
	res, err := migrateFormat3(context.Background(), personOpts())
	if err != nil {
		t.Fatal(err)
	}
	creds := byName[Credential](t, res.readBack, KindCredential)
	for _, c := range []struct {
		cred string
		kind string
		want *time.Time
	}{
		{"win-pw", CredPassword, at(1)},
		{"nats-creds", CredToken, at(2)},
		{"shared-pw-alice", CredPassword, at(3)},
		{"shared-pw-bob", CredPassword, at(3)},
		{"shared-pw", CredToken, at(3)}, // the copy the uses that are no login keep
		{"pg-pass", CredPassword, at(4)},
		{"unused-token", CredToken, &time.Time{}},
		{"deploy-root", CredKey, created},
		{"deploy-app", CredKey, created},
	} {
		got := creds[c.cred]
		if got == nil || got.Kind != c.kind {
			t.Errorf("credential %s: %+v, want kind %s", c.cred, got, c.kind)
			continue
		}
		if !got.UpdatedAt.Equal(*c.want) {
			t.Errorf("credential %s changed at %v, want %v", c.cred, got.UpdatedAt, *c.want)
		}
		if c.want.IsZero() && !got.UpdatedAt.Before(start) {
			t.Errorf("credential %s took the time of the move", c.cred)
		}
	}

	hosts := byName[HostV3](t, res.readBack, KindHost)
	conns := byName[ServiceV3](t, res.readBack, KindConn)
	vpns := byName[VpnV3](t, res.readBack, KindVpn)
	for name, got := range map[string][2]time.Time{
		"host web1":        {hosts["web1"].CreatedAt, hosts["web1"].UpdatedAt},
		"conn pg":          {conns["pg"].CreatedAt, conns["pg"].UpdatedAt},
		"vpn wg":           {vpns["wg"].CreatedAt, vpns["wg"].UpdatedAt},
		"swarm web1-swarm": {conns["web1-swarm"].CreatedAt, conns["web1-swarm"].UpdatedAt},
	} {
		if !got[0].Equal(*created) || !got[1].Equal(*updated) {
			t.Errorf("%s: created %v, changed %v; want %v, %v", name, got[0], got[1], *created, *updated)
		}
	}

	// recipes are carried as they were: sealed again, the record unchanged
	d3, err := DB(false)
	if err != nil {
		t.Fatal(err)
	}
	recipes := format2Rows(t, d3, KindRecipe)
	if len(recipes) != 1 {
		t.Fatalf("%d recipe records after the move, want 1", len(recipes))
	}
	for id, row := range recipes {
		var r Snippet
		if err := json.Unmarshal(row, &r); err != nil || !r.CreatedAt.Equal(*created) {
			t.Errorf("recipe %s: created %v (%v), want %v", id, r.CreatedAt, err, *created)
		}
	}

	master, _, err := KeySource(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := keysFor(master, "2")
	if err != nil {
		t.Fatal(err)
	}
	b, err := sealdb.Open(context.Background(), res.report.Backup, ks.row)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	backup := format2Rows(t, b, "secret")
	if len(backup) != len(oldSecrets) {
		t.Fatalf("the backup holds %d secret records, the store held %d", len(backup), len(oldSecrets))
	}
	for id, old := range oldSecrets {
		if !bytes.Equal(backup[id], old) {
			t.Errorf("secret record %s differs in the backup", id)
		}
	}
}
