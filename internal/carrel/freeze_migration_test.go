package carrel

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

// legacyFrozen is a frozen row as a release before #720 wrote it, with the
// keys B09's rows have.
func legacyFrozen(vmid int, name string) D {
	return D{"vmid": vmid, "name": name, "tenant_n": 1, "kind": "vm", "state": "frozen", "cpu": 2, "memory_mb": 2048, "disk_gb": 28, "swap_mb": 0,
		"image": "debian-13", "ip": "10.200.1.20", "mac": "02:ca:01:01:00:14", "node": "carrel01", "nics": []any{}, "allocation_id": "a", "created_at": 1,
		"operation_id": "o", "frozen_at": 2, "frozen_by": "f", "backup_volid": "pbs:backup/vm/" + str(vmid) + "/2026-11-01T00:00:00Z",
		"backup_storage": "pbs", "backup_bytes": 1 << 30, "backup_note": "carrel-freeze b09 f", "ssh_keys": []any{"ssh-ed25519 AAAA"}}
}

func countFrozenRows(p *Platform) int {
	return len(p.Store.Rows("SELECT id FROM objects WHERE kind='frozen'"))
}

func TestMigrateFrozenMovesEveryRow(t *testing.T) {
	p, _ := fixture(t)
	a, b := legacyFrozen(10200, "cold"), legacyFrozen(10201, "colder")
	p.Store.Put("frozen", 10200, 1, a)
	p.Store.Put("frozen", 10201, 1, b)
	r, err := MigrateFrozen(p.Store)
	if err != nil || r["moved"] != 2 || countFrozenRows(p) != 0 {
		t.Fatalf("%v %v", r, err)
	}
	if !equal(frozenRow(p.Store, 10200), a) || !equal(frozenRow(p.Store, 10201), b) {
		t.Fatal("a record does not keep its row")
	}
	used := obj(obj(member(p, "quota_get", D{})["quota"])["used"])
	if num(used["ips"]) != 2 || num(used["frozen_gb"]) != 56 {
		t.Fatalf("a frozen machine is not counted once: %s", encoded(used))
	}
	listed := dicts(member(p, "machine_list", D{})["machines"])
	if len(listed) != 2 || listed[0]["state"] != "frozen" {
		t.Fatalf("listed %s", encoded(listed))
	}
	for _, m := range listed {
		if m["ssh_keys"] != nil || m["backup_volid"] != nil {
			t.Fatalf("a frozen machine shows its row: %s", encoded(m))
		}
	}
	// Again: nothing to move; a row a rollback wrote moves at the next start.
	if r, err := MigrateFrozen(p.Store); err != nil || r["moved"] != 0 {
		t.Fatalf("%v %v", r, err)
	}
	p.Store.Put("frozen", 10202, 1, legacyFrozen(10202, "later"))
	if r, err := MigrateFrozen(p.Store); err != nil || r["moved"] != 1 || frozenRow(p.Store, 10202) == nil {
		t.Fatalf("%v %v", r, err)
	}
	if done := p.Store.SiteGet("migration", frozenMigration); integer(done["moved"]) != 3 {
		t.Fatalf("migration row %v", done)
	}
}

func TestMigrateFrozenRefusesWhatItCannotCarry(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		setup      func(p *Platform, f D)
	}{
		{"running freeze", "let it end first", func(p *Platform, f D) {
			p.Store.Put("operations", "op1", 1, D{"id": "op1", "tool": "machine_freeze", "state": "running", "tenant_n": 1, "args": D{"machine": "box"}})
		}},
		{"running delete of it", "let it end first", func(p *Platform, f D) {
			p.Store.Put("operations", "op2", 1, D{"id": "op2", "tool": "machine_delete", "state": "queued", "tenant_n": 1, "args": D{"machine": "cold"}})
		}},
		{"thaw begun", "thaw begun", func(p *Platform, f D) { f["thaw_node"] = "carrel01" }},
		{"no backup", "no carrel backup", func(p *Platform, f D) { delete(f, "backup_volid") }},
		{"foreign note", "no carrel backup", func(p *Platform, f D) { f["backup_note"] = "vzdump nightly" }},
		{"machine row left", "still has a machine row", func(p *Platform, f D) {
			p.Store.Put("machines", 10200, 1, merge(f, D{"state": "deleting"}))
		}},
		{"differing record", "differ", func(p *Platform, f D) { putFrozen(p.Store, 1, merge(f, D{"disk_gb": 40})) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := fixture(t)
			f := legacyFrozen(10200, "cold")
			tc.setup(p, f)
			p.Store.Put("frozen", 10200, 1, f)
			before := len(p.Store.Objects(pluginObjectRows))
			r, err := MigrateFrozen(p.Store)
			if err == nil || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("%v %v", r, err)
			}
			if countFrozenRows(p) != 1 || len(p.Store.Objects(pluginObjectRows)) != before || p.Store.SiteGet("migration", frozenMigration) != nil {
				t.Fatal("a refused move changed something")
			}
		})
	}
}

func TestMigrateFrozenDropsARowItsRecordAlreadyHolds(t *testing.T) {
	p, _ := fixture(t)
	f := legacyFrozen(10200, "cold")
	putFrozen(p.Store, 1, f)
	p.Store.Put("frozen", 10200, 1, f)
	r, err := MigrateFrozen(p.Store)
	if err != nil || r["moved"] != 0 || len(arr(r["dropped"])) != 1 || countFrozenRows(p) != 0 || frozenRow(p.Store, 10200) == nil {
		t.Fatalf("%v %v", r, err)
	}
}

func TestMoveFrozenBackRestoresTheRows(t *testing.T) {
	p, _ := fixture(t)
	a := legacyFrozen(10200, "cold")
	p.Store.Put("frozen", 10200, 1, a)
	if _, err := MigrateFrozen(p.Store); err != nil {
		t.Fatal(err)
	}
	// A machine naming a backup a failed freeze kept stops it.
	seedMachine(p, "box", 10100)
	m := p.Store.Get("machines", "10100")
	m["freeze_backup"] = D{"volid": "pbs:backup/vm/10100/kept", "note": "carrel-freeze k"}
	p.Store.Put("machines", 10100, 1, m)
	if _, err := MoveFrozenBack(p.Store); err == nil || frozenRow(p.Store, 10200) == nil {
		t.Fatal("moved back past a kept backup")
	}
	delete(m, "freeze_backup")
	p.Store.Put("machines", 10100, 1, m)
	r, err := MoveFrozenBack(p.Store)
	if err != nil || r["moved_back"] != 1 || frozenRow(p.Store, 10200) != nil || !equal(p.Store.Get("frozen", "10200"), a) {
		t.Fatalf("%v %v", r, err)
	}
	if p.Store.SiteGet("migration", frozenMigration) != nil {
		t.Fatal("the migration row stayed")
	}
	if r, err := MigrateFrozen(p.Store); err != nil || r["moved"] != 1 {
		t.Fatalf("forward again: %v %v", r, err)
	}
}

// The sweep keeps every backup a migrated record names: the 4 B09 backups
// are their machines' only copies.
func TestTheSweepKeepsTheBackupsOfMigratedRecords(t *testing.T) {
	p, b, _ := freezeSite(t)
	f := legacyFrozen(10200, "cold")
	p.Store.Put("frozen", 10200, 1, f)
	if _, err := MigrateFrozen(p.Store); err != nil {
		t.Fatal(err)
	}
	var sweep D
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "backup_sweep" {
			sweep = r
			return D{"orphans": []string{}, "removed": []string{}}, nil, true
		}
		return nil, nil, false
	})
	run := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, run)
	awaitState(t, p, opOf(run), "succeeded")
	if !contains(arr(sweep["keep"]), f["backup_note"]) || !contains(arr(sweep["keep_volids"]), f["backup_volid"]) {
		t.Fatalf("the sweep may remove a migrated backup: %s", encoded(sweep))
	}
}

// A freeze an older release began may have saved its backup without
// removing the machine: with no frozen rows at all, the first start still
// refuses it, and a later start of this release does not look again.
func TestMigrateFrozenRefusesAnOlderFreezeWithNoRows(t *testing.T) {
	p, _ := fixture(t)
	p.Store.Put("operations", "op1", 1, D{"id": "op1", "tool": "machine_freeze", "state": "running", "tenant_n": 1, "args": D{"machine": "box"},
		"freeze": D{"vmid": 10100, "backup": D{"volid": "pbs:backup/vm/10100/x"}}})
	if r, err := MigrateFrozen(p.Store); err == nil || !strings.Contains(err.Error(), "let it end first") || p.Store.SiteGet("migration", frozenMigration) != nil {
		t.Fatalf("%v %v", r, err)
	}
	p.Store.Remove("operations", "op1")
	if _, err := MigrateFrozen(p.Store); err != nil || p.Store.SiteGet("migration", frozenMigration) == nil {
		t.Fatal(err)
	}
	// A freeze of this release running at a restart is its own.
	p.Store.Put("operations", "op2", 1, D{"id": "op2", "tool": "machine_freeze", "state": "running", "tenant_n": 1, "args": D{"machine": "box"}})
	if _, err := MigrateFrozen(p.Store); err != nil {
		t.Fatal(err)
	}
}

// A freeze that failed before carrel heard the end of its run may have left
// the machine's only copy: the sweep keeps every run's backup until the
// freeze succeeds.
func TestTheSweepKeepsTheBackupsOfAFailedFreeze(t *testing.T) {
	p, b, _ := freezeSite(t)
	p.Store.Put("operations", "opf", 1, D{"id": "opf", "tool": "machine_freeze", "state": "failed", "tenant_n": 1, "args": D{"machine": "box"},
		"freeze_run": D{"runs": 2, "key": "opf-2"}})
	p.Store.Put("operations", "ops", 1, D{"id": "ops", "tool": "machine_freeze", "state": "succeeded", "tenant_n": 1, "args": D{"machine": "box"},
		"freeze_run": D{"runs": 1}})
	var sweep D
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "backup_sweep" {
			sweep = r
			return D{"orphans": []string{}, "removed": []string{}}, nil, true
		}
		return nil, nil, false
	})
	run := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, run)
	awaitState(t, p, opOf(run), "succeeded")
	keys := arr(sweep["keep_keys"])
	if !contains(keys, "opf-1") || !contains(keys, "opf-2") || contains(keys, "ops-1") {
		t.Fatalf("keep_keys %v", keys)
	}
}

// The older release's sweep keeps only a running freeze's backup: a machine
// with a run whose end carrel has not heard, or a record beside its machine
// row, stops the move back.
func TestMoveFrozenBackRefusesAnUnheardRun(t *testing.T) {
	p, _ := fixture(t)
	seedMachine(p, "box", 10100)
	m := p.Store.Get("machines", "10100")
	m["freeze_runs"] = []any{"op1-1"}
	p.Store.Put("machines", 10100, 1, m)
	if _, err := MoveFrozenBack(p.Store); err == nil || !strings.Contains(err.Error(), "has not heard") {
		t.Fatal(err)
	}
	delete(m, "freeze_runs")
	p.Store.Put("machines", 10100, 1, m)
	putFrozen(p.Store, 1, legacyFrozen(10100, "box"))
	if _, err := MoveFrozenBack(p.Store); err == nil || !strings.Contains(err.Error(), "still has a machine row") {
		t.Fatal(err)
	}
}

// An orphan is held on its own site (#1037): each site is swept on its own
// and keeps only the backups of the records recorded on it.
func TestTheSweepHoldsOrphansPerSite(t *testing.T) {
	p, b, _ := freezeSite(t)
	p.Config.Nodes = []NodeConfig{{Name: "carrel01", Target: "node-01"}, {Name: "carrel02", Target: "node-02"}, {Name: "carrel03", Target: "node-03"}}
	reportFreeze(p)
	twoSites(p)
	for i, site := range []string{"b09", "gpu"} {
		f := legacyFrozen(10200+i, "cold"+site)
		f["site"], f["backup_note"], f["backup_volid"] = site, "carrel-freeze "+site, "pbs:backup/vm/"+str(10200+i)+"/"+site
		putFrozen(p.Store, 1, f)
	}
	var sweeps []D
	var sweepMu sync.Mutex
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "backup_sweep" {
			sweepMu.Lock()
			sweeps = append(sweeps, r)
			sweepMu.Unlock()
			return D{"orphans": []string{}, "removed": []string{}}, nil, true
		}
		return nil, nil, false
	})
	run := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, run)
	awaitState(t, p, opOf(run), "succeeded")
	if len(sweeps) != 2 {
		t.Fatalf("each site is swept once: %d", len(sweeps))
	}
	for _, s := range sweeps {
		own, foreign := "carrel-freeze b09", "carrel-freeze gpu"
		if contains(arr(s["keep"]), "carrel-freeze gpu") {
			own, foreign = foreign, own
		}
		if !contains(arr(s["keep"]), own) || contains(arr(s["keep"]), foreign) || len(arr(s["keep_volids"])) != 1 {
			t.Fatalf("a sweep keeps another site's record or loses its own: %s", encoded(s))
		}
	}
}

// One site's sweep failing does not skip the other site's (#1075).
func TestTheSweepOfOneSiteFailingDoesNotSkipTheOther(t *testing.T) {
	p, b, _ := freezeSite(t)
	p.Config.Nodes = []NodeConfig{{Name: "carrel01", Target: "node-01"}, {Name: "carrel02", Target: "node-02"}, {Name: "carrel03", Target: "node-03"}}
	reportFreeze(p)
	twoSites(p)
	calls := 0
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "backup_sweep" {
			calls++
			if calls == 1 {
				return nil, errors.New("backup server down"), true
			}
			return D{"orphans": []string{}, "removed": []string{}}, nil, true
		}
		return nil, nil, false
	})
	run := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, run)
	awaitState(t, p, opOf(run), "succeeded")
	if calls != 2 {
		t.Fatalf("each site is swept once, whatever the other does: %d", calls)
	}
}
