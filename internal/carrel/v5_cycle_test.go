package carrel

import (
	"database/sql"
	"testing"
)

// The acceptance of #1049: a database written by a release at schema 5,
// before sites were recorded on plugin objects, opened by this binary runs a
// freeze cycle and a snapshot cycle unchanged.

// migratedV5 is a schema 5 database with alice's tenant, opened (and so
// migrated) by this binary.
func migratedV5(t *testing.T) *Store {
	t.Helper()
	path := atVersion(t, 5)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`UPDATE tenants SET subject='user:alice'`)
	must(err)
	db.Close()
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAV5DatabaseRunsAFreezeCycle(t *testing.T) {
	p, _, seen := freezeSite(t)
	p.Store = migratedV5(t)
	seedMachine(p, "box", 10100)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	if frozenRow(p.Store, 10100) == nil || frozenOps(*seen, "freeze") != 1 {
		t.Fatalf("the machine was not frozen: %v", *seen)
	}
	assertOK(t, member(p, "machine_thaw", D{"machine": "box"}))
	if m := p.Store.Get("machines", "10100"); m == nil || m["name"] != "box" || frozenRow(p.Store, 10100) != nil {
		t.Fatal(encoded(m))
	}
}

func TestAV5DatabaseRunsASnapshotCycle(t *testing.T) {
	p, b := fixture(t)
	withSnapshotPlugin(t, p, b, b.call)
	p.Store = migratedV5(t)
	p.Store.Put("machines", 10100, 1, D{"vmid": 10100, "tenant_n": 1, "name": "web", "kind": "vm", "node": "carrel01", "cpu": 1, "memory_mb": 1024, "disk_gb": 20, "state": "ready"})
	sampleSnapshots(p, 0, 0, true)
	runQueue(p)
	if r := member(p, "snapshot_create", D{"machine": "web", "name": "s1", "wait_seconds": 5}); obj(r["operation"])["state"] != "succeeded" {
		t.Fatal(string(encoded(r)))
	}
	if s := p.Store.Get(pluginObjectRows, pluginObjectID("snapshot", "snapshot", 10100, "s1")); s["state"] != "ready" {
		t.Fatal(encoded(s))
	}
	if r := member(p, "snapshot_delete", D{"machine": "web", "name": "s1", "wait_seconds": 5}); obj(r["operation"])["state"] != "succeeded" {
		t.Fatal(string(encoded(r)))
	}
	if s := p.Store.Get(pluginObjectRows, pluginObjectID("snapshot", "snapshot", 10100, "s1")); s != nil {
		t.Fatal(encoded(s))
	}
}
