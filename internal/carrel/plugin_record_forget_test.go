package carrel

import "testing"

// An orphan snapshot record: its VM is gone, the record still charges.
func orphanRecord(t *testing.T) (*Platform, *App) {
	t.Helper()
	p, _ := fixture(t)
	putSnapshotRecord(p, 1, 10100, "s1", 20, "", nil)
	return p, NewApp(p, nil)
}

func TestForgetPluginRecordDropsAnOrphan(t *testing.T) {
	p, app := orphanRecord(t)
	id := pluginObjectID("snapshot", "snapshot", 10100, "s1")
	args := D{"tenant": "alice", "vmid": 10100, "plugin": "snapshot", "kind": "snapshot", "record": "s1", "confirm": "s1"}
	r := admin(p, app, "plugin_record_forget", merge(args, D{"dry_run": true}))
	assertOK(t, r)
	if p.Store.Get(pluginObjectRows, id) == nil || r["forgotten"] != false {
		t.Fatalf("a dry run forgot the record: %s", encoded(r))
	}
	r = admin(p, app, "plugin_record_forget", args)
	assertOK(t, r)
	if p.Store.Get(pluginObjectRows, id) != nil || r["forgotten"] != true || obj(r["record"])["plugin"] != "snapshot" || r["quota_after"] == nil {
		t.Fatalf("the record stayed: %s", encoded(r))
	}
}

func TestForgetPluginRecordRefuses(t *testing.T) {
	p, app := orphanRecord(t)
	args := D{"tenant": "alice", "vmid": 10100, "plugin": "snapshot", "kind": "snapshot", "record": "s1", "confirm": "s1"}
	assertCode(t, admin(p, app, "plugin_record_forget", merge(args, D{"confirm": "s2"})), "invalid")
	assertCode(t, admin(p, app, "plugin_record_forget", merge(args, D{"record": "s2", "confirm": "s2"})), "not_found")
	// Another plugin's record of the same name is not this one.
	assertCode(t, admin(p, app, "plugin_record_forget", merge(args, D{"plugin": "backup", "kind": "schedule"})), "not_found")
	// A delete sent with no end heard may still run on the node.
	id := pluginObjectID("snapshot", "snapshot", 10100, "s1")
	row := p.Store.Get(pluginObjectRows, id)
	row["deleting_by"] = "op-del"
	p.Store.Put(pluginObjectRows, id, 1, row)
	p.Store.Put("operations", "op-del", 1, D{"id": "op-del", "state": "failed", "plugin": D{"start_sent": true, "ended": false, "started_at": now() - 60}})
	assertCode(t, admin(p, app, "plugin_record_forget", args), "conflict")
	// Past the plugin run limit nothing runs any more, ended or not.
	p.Store.Put("operations", "op-del", 1, D{"id": "op-del", "state": "failed", "plugin": D{"start_sent": true, "ended": false, "started_at": now() - pluginMaxRun.Seconds() - 1}})
	assertOK(t, admin(p, app, "plugin_record_forget", merge(args, D{"dry_run": true})))
	p.Store.Put("operations", "op-del", 1, D{"id": "op-del", "state": "failed", "plugin": D{"start_sent": true, "ended": true}})
	assertOK(t, admin(p, app, "plugin_record_forget", merge(args, D{"dry_run": true})))
	seedMachine(p, "web", 10100)
	assertCode(t, admin(p, app, "plugin_record_forget", args), "conflict")
	if p.Store.Get(pluginObjectRows, pluginObjectID("snapshot", "snapshot", 10100, "s1")) == nil {
		t.Fatal("a refused forget dropped the record")
	}
	// A member cannot call it.
	if r := member(p, "plugin_record_forget", args); r["ok"] == true {
		t.Fatalf("a member forgot a record: %s", encoded(r))
	}
}
