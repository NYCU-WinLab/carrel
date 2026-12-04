package carrel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const copySchema = `{"type":"object","properties":{"machine":{"type":"string"},"name":{"type":"string"}},"required":["machine","name"],"additionalProperties":false}`

// copyPlugin declares object kind "copy": one counts 1 against copies and
// its machine's disk against copy_gb, and holds what holds names.
func copyPlugin(holds ...string) []PluginInfo {
	return []PluginInfo{{Name: "copies", Version: "1.0.0", Contract: 1, Supported: true,
		Quota: []PluginQuota{{Name: "copies", DefaultLimit: 2}, {Name: "copy_gb", DefaultLimit: 100, Unit: "GiB"}},
		Objects: []PluginObjectKind{{Name: "copy", Holds: holds, Disk: true,
			Charges: []PluginCharge{{Dimension: "copies", Amount: 1}, {Dimension: "copy_gb", Amount: 1, Per: "disk_gb"}}}},
		Operations: []PluginOperation{
			{Name: "take", Member: true, DryRun: true, ObjectKind: "copy", ObjectEffect: "create", ObjectParam: "name", Params: json.RawMessage(copySchema)},
			{Name: "drop", Member: true, ObjectKind: "copy", ObjectEffect: "delete", ObjectParam: "name", Params: json.RawMessage(copySchema)},
		}}}
}

func withCopyPlugin(t *testing.T, holds ...string) (*Platform, *fakePlugins) {
	t.Helper()
	p, b := fixture(t)
	f := withPlugin(t, p, b)
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "inventory" {
			return baseInventory(), nil
		}
		return f.call(r, target)
	}
	reportPlugins(p, copyPlugin(holds...))
	runQueue(p)
	seedMachine(p, "web", 10100)
	return p, f
}

func copyRow(p *Platform, name string) (pluginObject, bool) {
	return rowOf[pluginObject](p.Store, pluginObjectRows, "copies/copy/10100/"+name)
}

func quotaUsed(p *Platform, dim string) any {
	return obj(obj(member(p, "quota_get", D{})["quota"])["used"])[dim]
}

// A create is checked, charged and reserved before the plugin starts, and
// the plugin gets the reservation; a delete frees it.
func TestAPluginObjectIsChargedReservedAndFreed(t *testing.T) {
	p, f := withCopyPlugin(t, "freeze")

	r := member(p, "copies_take", D{"machine": "web", "name": "a", "dry_run": true})
	if !boolean(r["dry_run"]) || obj(obj(r["object"])["charge"])["copy_gb"] != float64(20) || r["quota_after"] == nil {
		t.Fatalf("dry run: %s", encoded(r))
	}
	if _, ok := copyRow(p, "a"); ok {
		t.Fatal("a dry run reserved a record")
	}

	r = member(p, "copies_take", D{"machine": "web", "name": "a", "wait_seconds": 5})
	op := obj(r["operation"])
	row, ok := copyRow(p, "a")
	if op["state"] != "succeeded" || !ok || row.State != "ready" || row.Charge["copy_gb"] != 20 || row.OperationID != op["id"] {
		t.Fatalf("take: %s, row %+v", encoded(r), row)
	}
	if obj(obj(op["result"])["object"])["state"] != "ready" {
		t.Fatalf("result: %s", encoded(op["result"]))
	}
	if start := f.starts[len(f.starts)-1]; start["reservation"] != "copies/copy/10100/a" {
		t.Fatalf("the plugin got no reservation: %v", start)
	}
	if num(quotaUsed(p, "copies")) != 1 || num(quotaUsed(p, "copy_gb")) != 20 {
		t.Fatalf("usage: %v", member(p, "quota_get", D{}))
	}

	// The same name again is refused, and the record stays the first one's.
	r = member(p, "copies_take", D{"machine": "web", "name": "a", "wait_seconds": 5})
	if failure(r)["code"] != "conflict" {
		t.Fatalf("again: %s", encoded(r))
	}
	if row, _ := copyRow(p, "a"); row.OperationID != op["id"] || row.State != "ready" {
		t.Fatalf("the record changed: %+v", row)
	}
	member(p, "copies_take", D{"machine": "web", "name": "b", "wait_seconds": 5})
	starts := len(f.starts)
	r = member(p, "copies_take", D{"machine": "web", "name": "c", "wait_seconds": 5})
	if failure(r)["code"] != "quota_exceeded" || len(f.starts) != starts {
		t.Fatalf("over the limit: %s", encoded(r))
	}
	if _, ok := copyRow(p, "c"); ok {
		t.Fatal("a refused create left a record")
	}

	r = member(p, "copies_drop", D{"machine": "web", "name": "a", "wait_seconds": 5})
	if obj(r["operation"])["state"] != "succeeded" || obj(obj(obj(r["operation"])["result"])["object"])["state"] != "deleted" {
		t.Fatalf("drop: %s", encoded(r))
	}
	if _, ok := copyRow(p, "a"); ok || num(quotaUsed(p, "copies")) != 1 {
		t.Fatalf("drop left the record or the charge: %v", quotaUsed(p, "copies"))
	}
	if r := member(p, "copies_drop", D{"machine": "web", "name": "a", "wait_seconds": 5}); failure(r)["code"] != "not_found" {
		t.Fatalf("drop of nothing: %s", encoded(r))
	}
}

// A record goes only on proof the object does not exist: a refused first
// start, or a delete the plugin answers not_found. A run that failed any
// other way keeps it charged, and a delete clears it.
func TestAPluginObjectGoesOnlyOnProof(t *testing.T) {
	p, f := withCopyPlugin(t)
	set := func(fail, outcome string, failure D) {
		f.mu.Lock()
		f.fail, f.outcome, f.failure = fail, outcome, failure
		f.mu.Unlock()
	}

	set("plugin_refused", "", nil)
	if r := member(p, "copies_take", D{"machine": "web", "name": "x", "wait_seconds": 5}); obj(r["operation"])["state"] != "failed" {
		t.Fatalf("refused: %s", encoded(r))
	}
	if _, ok := copyRow(p, "x"); ok {
		t.Fatal("a refused first start kept its record")
	}

	set("", "failed", nil)
	if r := member(p, "copies_take", D{"machine": "web", "name": "y", "wait_seconds": 5}); obj(r["operation"])["state"] != "failed" {
		t.Fatalf("failed run: %s", encoded(r))
	}
	if row, ok := copyRow(p, "y"); !ok || row.State != "creating" || num(quotaUsed(p, "copies")) != 1 {
		t.Fatalf("a run that may have made the copy lost its record: %+v", row)
	}

	// A retry whose new run is refused proves nothing of the first run,
	// which may have made the copy.
	set("plugin_refused", "", nil)
	var first D
	for _, o := range p.Store.Objects("operations") {
		if obj(o["plugin"])["object_name"] == "y" {
			first = o
		}
	}
	if r := p.Operations.Retry(p.Store.TenantN(1), str(first["id"]), person("alice", false)); r["operation"] == nil {
		t.Fatalf("retry: %v", r)
	}
	awaitState(t, p, str(first["id"]), "failed")
	if row, ok := copyRow(p, "y"); !ok || row.State != "creating" {
		t.Fatal("a refused retry dropped the record of the first run")
	}

	// A retry under a declaration that now holds more is refused: the
	// record would not hold what the new run makes.
	set("", "", nil)
	reportPlugins(p, copyPlugin("freeze"))
	if r := p.Operations.Retry(p.Store.TenantN(1), str(first["id"]), person("alice", false)); r["operation"] == nil {
		t.Fatalf("retry: %v", r)
	}
	if op := awaitState(t, p, str(first["id"]), "failed"); obj(op["error"])["code"] != "conflict" {
		t.Fatalf("a retry under a changed declaration: %s", encoded(op["error"]))
	}
	reportPlugins(p, copyPlugin())

	// A refused delete leaves the record as it was.
	set("plugin_refused", "", nil)
	member(p, "copies_drop", D{"machine": "web", "name": "y", "wait_seconds": 5})
	if row, _ := copyRow(p, "y"); row.State != "creating" || row.DeletingBy != "" {
		t.Fatalf("after a refused delete: %+v", row)
	}

	set("", "failed", D{"error_code": "not_found"})
	r := member(p, "copies_drop", D{"machine": "web", "name": "y", "wait_seconds": 5})
	if failure(r)["code"] != "not_found" {
		t.Fatalf("drop: %s", encoded(r))
	}
	if _, ok := copyRow(p, "y"); ok || num(quotaUsed(p, "copies")) != 0 {
		t.Fatal("a delete the plugin answered not_found kept the record")
	}
}

func putCopy(p *Platform, vmid int, holds ...string) {
	id := pluginObjectID("copies", "copy", vmid, "kept")
	p.Store.Put(pluginObjectRows, id, 1, D{"id": id, "plugin": "copies", "kind": "copy", "name": "kept", "vmid": vmid,
		"state": "ready", "holds": holds, "charge": D{"copies": 1}, "disk_gb": 20})
}

// The records hold the machine whether or not the plugin is reported: no
// node reports it in these.
func TestPluginObjectsHoldTheirMachine(t *testing.T) {
	t.Run("freeze", func(t *testing.T) {
		p, _, _ := freezeSite(t)
		putCopy(p, 10100, "freeze")
		r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box", "wait_seconds": 5})
		if failure(r)["code"] != "conflict" || len(dicts(failure(r)["plugin_objects"])) != 1 {
			t.Fatalf("freeze: %s", encoded(r))
		}
	})
	t.Run("delete", func(t *testing.T) {
		p, _ := fixture(t)
		runQueue(p)
		seedMachine(p, "web", 10100)
		putCopy(p, 10100, "delete")
		if r := member(p, "machine_delete", D{"machine": "web", "confirm": "web", "wait_seconds": 5}); failure(r)["code"] != "conflict" {
			t.Fatalf("held delete: %s", encoded(r))
		}
		// A kind that does not hold the delete dies with its machine.
		putCopy(p, 10100, "freeze")
		r := member(p, "machine_delete", D{"machine": "web", "confirm": "web", "dry_run": true})
		if num(obj(obj(r["quota_after"])["used"])["copies"]) != 0 {
			t.Fatalf("the delete does not free the charge: %s", encoded(r))
		}
		if r := member(p, "machine_delete", D{"machine": "web", "confirm": "web", "wait_seconds": 5}); obj(r["operation"])["state"] != "succeeded" {
			t.Fatalf("delete: %s", encoded(r))
		}
		if len(p.Store.Objects(pluginObjectRows)) != 0 {
			t.Fatal("the machine's records outlived it")
		}
	})
	t.Run("frozen delete", func(t *testing.T) {
		p, _, _ := freezeSite(t)
		putCopy(p, 10100, "delete")
		if r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box", "wait_seconds": 5}); obj(r["operation"])["state"] != "succeeded" {
			t.Fatalf("freeze: %s", encoded(r))
		}
		if r := member(p, "machine_delete", D{"machine": "box", "confirm": "box", "wait_seconds": 5}); failure(r)["code"] != "conflict" {
			t.Fatalf("frozen delete: %s", encoded(r))
		}
		// The copy and the frozen machine's own record.
		if len(p.Store.Objects(pluginObjectRows)) != 2 {
			t.Fatal("the frozen delete dropped the record")
		}
	})
	t.Run("sweep", func(t *testing.T) {
		// A VM that vanished is swept, but an object that outlives its
		// machine keeps its record.
		p, _ := fixture(t)
		m := seedMachine(p, "web", 10100)
		putCopy(p, 10100, "delete")
		p.execution(context.Background()).removeMachineRecord(1, m)
		if len(p.Store.Objects(pluginObjectRows)) != 1 || p.Store.Get("machines", "10100") != nil {
			t.Fatal("the sweep dropped a record that outlives its machine")
		}
	})
	t.Run("migrate and drain", func(t *testing.T) {
		p, _, _ := nodeFixture(t)
		seedMachine(p, "web", 10100)
		runQueue(p)
		putCopy(p, 10100, "migrate")
		ctx, admin := context.Background(), person("root", true)
		r := p.Execute(ctx, "machine_migrate", D{"tenant": "alice", "machine": "web", "node": "carrel02", "wait_seconds": 5}, admin)
		if failure(r)["code"] != "conflict" {
			t.Fatalf("migrate: %s", encoded(r))
		}
		r = p.Execute(ctx, "node_drain", D{"node": "carrel01", "dry_run": true}, admin)
		if staying := dicts(r["staying"]); len(staying) != 1 || staying[0]["reason"] != "has_copys" {
			t.Fatalf("drain: %s", encoded(r))
		}
	})
}

// A plugin's dimensions keep their limits while it is not reported, an
// admin sets them as any other, and a plugin cannot claim carrel's own.
func TestPluginQuotaDimensionsOutliveTheReport(t *testing.T) {
	p, _ := withCopyPlugin(t)
	member(p, "copies_take", D{"machine": "web", "name": "a", "wait_seconds": 5})
	reportPlugins(p, nil)
	q := obj(member(p, "quota_get", D{})["quota"])
	if obj(q["limit"])["copies"] != float64(2) || obj(q["units"])["copy_gb"] != "GiB" || len(arr(q["over_limit"])) != 0 {
		t.Fatalf("unreported: %s", encoded(q))
	}
	root := person("root", true)
	if r := p.Execute(context.Background(), "quota_set", D{"tenant": "alice", "dimension": "copies", "amount": 5}, root); !boolean(r["ok"]) {
		t.Fatalf("quota_set: %s", encoded(r))
	}
	if r := p.Execute(context.Background(), "quota_set", D{"tenant": "alice", "dimension": "nothing", "amount": 5}, root); failure(r)["code"] != "invalid" {
		t.Fatalf("quota_set of an unknown dimension: %s", encoded(r))
	}

	claim := copyPlugin()
	claim[0].Quota[1].Name = "disk_gb"
	claim[0].Objects[0].Charges[1].Dimension = "disk_gb"
	reportPlugins(p, claim)
	tools, left := p.pluginRegistry()
	if tools["copies_take"] != nil || left["copies_take"] != "quota dimension disk_gb is one carrel counts itself" {
		t.Fatalf("a core dimension: %v", left)
	}
}

// A disk kind named "snapshot" refuses in the words carrel's own snapshots
// use, so the switch to the snapshot plugin changes no message (#663).
func TestADiskKindNamedSnapshotRefusesAsTheCoreDoes(t *testing.T) {
	putSnapshot := func(p *Platform, vmid int) {
		id := pluginObjectID("snapshot", "snapshot", vmid, "kept")
		p.Store.Put(pluginObjectRows, id, 1, D{"id": id, "plugin": "snapshot", "kind": "snapshot", "name": "kept", "vmid": vmid,
			"state": "ready", "holds": []string{"freeze", "migrate", "backfill"}, "charge": D{"snapshots": 1, "snapshot_gb": 20}, "disk_gb": 20})
	}
	p, _, _ := freezeSite(t)
	putSnapshot(p, 10100)
	f := failure(member(p, "machine_freeze", D{"machine": "box", "confirm": "box", "wait_seconds": 5}))
	if f["message"] != "Delete the machine's disk snapshots first; they are not part of the backup" || num(f["snapshots"]) != 1 {
		t.Fatalf("freeze: %s", encoded(f))
	}

	p, _, _ = nodeFixture(t)
	seedMachine(p, "web", 10100)
	runQueue(p)
	putSnapshot(p, 10100)
	ctx, admin := context.Background(), person("root", true)
	f = failure(p.Execute(ctx, "machine_migrate", D{"tenant": "alice", "machine": "web", "node": "carrel02", "wait_seconds": 5}, admin))
	if f["message"] != "Delete the machine's snapshots before moving it" {
		t.Fatalf("migrate: %s", encoded(f))
	}
	r := p.Execute(ctx, "node_drain", D{"node": "carrel01", "dry_run": true}, admin)
	if staying := dicts(r["staying"]); len(staying) != 1 || staying[0]["reason"] != "has_snapshots" {
		t.Fatalf("drain: %s", encoded(r))
	}
	if got := heldBackfill([]D{{"kind": "snapshot", "disk": true}}); got != "Has snapshots: delete them first, a rollback would undo the backfill" {
		t.Fatalf("backfill: %q", got)
	}
}

// quota_get shows the storage of each kind charged to a measured dimension,
// as it shows snapshot_storage.
func TestQuotaGetShowsAMeasuredKindsStorage(t *testing.T) {
	p := withMeasuredCopies(t)
	r := member(p, "quota_get", D{})
	if s := obj(r["copy_storage"]); s["copy_gb_counts"] != "declared" || r["snapshot_storage"] == nil {
		t.Fatalf("quota_get: %s", encoded(r))
	}
}

// putGone stores a record that stands for a machine gone from the cluster.
func putGone(p *Platform, name string, vmid int) {
	id := pluginObjectID("freezer", "frozen", vmid, name)
	p.Store.Put(pluginObjectRows, id, 1, D{"id": id, "plugin": "freezer", "kind": "frozen", "name": name, "vmid": vmid, "tenant_n": 1,
		"state": "ready", "gone": true, "ip": "10.200.1.11", "resources": D{"cpu": 2, "memory_mb": 2048, "disk_gb": 20},
		"charge": D{"frozen_gb": 20}})
}

// A record of a gone machine answers as a frozen row does: its names get a
// 503 route, machine_list shows it, its quota stays charged, and it cannot
// be deleted as a live machine.
func TestAGonePluginRecordStandsForAFrozenMachine(t *testing.T) {
	t.Run("route", func(t *testing.T) {
		state, origin := gatewayState(t)
		state["machines"] = []any{}
		obj(arr(state["domains"])[0])["tenant_n"] = 3
		state[pluginObjectRows] = []any{D{"vmid": 10300, "tenant_n": 3, "gone": true}}
		caddy, _, _ := gatewayConfig(state, "carrel.winlab.tw", origin, dicts(state["certificates"]))
		if !strings.Contains(caddy, "respond 503") {
			t.Fatal(caddy)
		}
	})
	t.Run("list quota delete", func(t *testing.T) {
		p, _ := fixture(t)
		runQueue(p)
		putGone(p, "old", 10101)
		var got D
		for _, m := range dicts(member(p, "machine_list", D{})["machines"]) {
			if m["name"] == "old" {
				got = m
			}
		}
		if got == nil || got["state"] != "frozen" || got["ip"] != "10.200.1.11" {
			t.Fatalf("machine_list: %s", encoded(member(p, "machine_list", D{})))
		}
		if quotaUsed(p, "frozen_gb") != float64(20) || quotaUsed(p, "ips") != float64(1) {
			t.Fatalf("quota: %s", encoded(member(p, "quota_get", D{})))
		}
		r := member(p, "machine_delete", D{"machine": "old", "confirm": "old"})
		if failure(r)["code"] != "conflict" {
			t.Fatalf("delete: %s", encoded(r))
		}
		if failure(member(p, "machine_create", D{"name": "old", "dry_run": true}))["code"] != "conflict" {
			t.Fatal("the name of a gone machine was handed out")
		}
	})
}

// A failed run whose error details say made_nothing: true proves the
// object was not made (create) or is not there (delete). Anything else,
// or a stray value, proves nothing.
func TestAPluginObjectGoesOnMadeNothing(t *testing.T) {
	p, f := withCopyPlugin(t)
	set := func(fail, outcome string, failure D) {
		f.mu.Lock()
		f.fail, f.outcome, f.failure = fail, outcome, failure
		f.mu.Unlock()
	}
	nothing := func(v any) D { return D{"error_code": "internal", "error_details": D{"made_nothing": v}} }
	take := func(name string) {
		t.Helper()
		if r := member(p, "copies_take", D{"machine": "web", "name": name, "wait_seconds": 5}); obj(r["operation"])["state"] != "failed" {
			t.Fatalf("take %s: %s", name, encoded(r))
		}
	}

	set("", "failed", nothing(true))
	take("a")
	if _, ok := copyRow(p, "a"); ok || num(quotaUsed(p, "copies")) != 0 {
		t.Fatal("a create that made nothing kept its record or charge")
	}

	set("", "failed", D{"error_code": "internal"})
	take("b")
	if row, ok := copyRow(p, "b"); !ok || row.State != "creating" || num(quotaUsed(p, "copies")) != 1 {
		t.Fatalf("a plain failure lost its record: %+v", row)
	}

	for _, v := range []any{"true", 1, float64(1), false} {
		set("", "failed", nothing(v))
		take("c")
		if row, ok := copyRow(p, "c"); !ok || row.State != "creating" {
			t.Fatalf("made_nothing %#v was honoured", v)
		}
		set("", "failed", D{"error_code": "internal"})
		member(p, "copies_drop", D{"machine": "web", "name": "c", "wait_seconds": 5})
		set("", "failed", nothing(true))
		member(p, "copies_drop", D{"machine": "web", "name": "c", "wait_seconds": 5})
		if _, ok := copyRow(p, "c"); ok {
			t.Fatal("cleanup of c failed")
		}
	}

	// A retry that made nothing must not drop the record of the earlier
	// run that made it: row.Run differs.
	var first D
	for _, o := range p.Store.Objects("operations") {
		if obj(o["plugin"])["object_name"] == "b" {
			first = o
		}
	}
	set("", "failed", nothing(true))
	if r := p.Operations.Retry(p.Store.TenantN(1), str(first["id"]), person("alice", false)); r["operation"] == nil {
		t.Fatalf("retry: %v", r)
	}
	awaitState(t, p, str(first["id"]), "failed")
	if row, ok := copyRow(p, "b"); !ok || row.State != "creating" {
		t.Fatalf("made_nothing by a later run dropped the first run's record: %+v", row)
	}

	// A delete that failed with made_nothing frees the record, whatever the
	// code; one that failed without it keeps the record.
	set("", "failed", D{"error_code": "internal"})
	member(p, "copies_drop", D{"machine": "web", "name": "b", "wait_seconds": 5})
	if row, ok := copyRow(p, "b"); !ok || row.DeletingBy == "" && row.State == "" {
		t.Fatalf("a plain failed delete: %+v", row)
	}
	set("", "failed", D{"error_code": "internal", "error_details": D{"made_nothing": "true"}})
	member(p, "copies_drop", D{"machine": "web", "name": "b", "wait_seconds": 5})
	if _, ok := copyRow(p, "b"); !ok {
		t.Fatal(`made_nothing "true" freed a record`)
	}
	set("", "failed", nothing(true))
	member(p, "copies_drop", D{"machine": "web", "name": "b", "wait_seconds": 5})
	if _, ok := copyRow(p, "b"); ok || num(quotaUsed(p, "copies")) != 0 {
		t.Fatal("a delete that reported made_nothing kept the record")
	}
}

// A VMID is held on one site (#1037): a record whose VMID another site's
// record holds is refused, and nothing is reserved or charged.
func TestNoVMIDCanExistOnTwoSites(t *testing.T) {
	p, _ := withCopyPlugin(t)
	other := pluginObject{ID: "copies/copy/10100/theirs", Plugin: "copies", Kind: "copy", Name: "theirs", VMID: 10100, State: "ready", Site: "gpu"}
	p.Store.Put(pluginObjectRows, other.ID, 1, decode(string(encoded(other))))
	r := member(p, "copies_take", D{"machine": "web", "name": "mine", "wait_seconds": 5})
	if f := failure(r); f["code"] != "conflict" || !strings.Contains(str(f["message"]), "10100") {
		t.Fatalf("a VMID held on another site was reserved: %s", encoded(r))
	}
	if _, ok := copyRow(p, "mine"); ok || num(quotaUsed(p, "copies")) != 0 {
		t.Fatal("the refused record was kept or charged")
	}
	// The same site is not refused.
	other.Site, other.Name, other.ID = "b09", "ours", "copies/copy/10100/ours"
	p.Store.Put(pluginObjectRows, other.ID, 1, decode(string(encoded(other))))
	p.Store.Remove(pluginObjectRows, "copies/copy/10100/theirs")
	assertOK(t, member(p, "copies_take", D{"machine": "web", "name": "mine", "wait_seconds": 5}))
}

// A record of another site is not settled by an operation on the home site,
// and the refusal names both sites; a record with no site settles as before.
func TestAPluginRecordOfAnotherSiteIsNotSettled(t *testing.T) {
	p, _ := withCopyPlugin(t)
	home := p.home()
	node := home.Nodes[0].Name
	// A second configured site, so "other" names a site carrel knows.
	p.Config.Sites = []SiteConfig{
		{Name: home.Name, Nodes: p.Config.Nodes, PublicAddress: p.Config.PublicAddress},
		{Name: "other", Nodes: []NodeConfig{{Name: "o1", Target: "o1"}}, PublicAddress: "192.0.2.20"},
	}
	settle := func(site string) (string, pluginObject) {
		id := "copies/copy/10100/x"
		e := &Execution{P: p, S: p.Store, Ctx: context.Background(), Op: D{"id": "op1", "tenant_n": 1,
			"plugin": D{"object": id, "object_effect": "create", "node": node}}}
		e.Put(pluginObjectRows, id, 1, pluginObject{ID: id, Plugin: "copies", Kind: "copy", Name: "x", VMID: 10100, State: "creating", OperationID: "op1", Site: site})
		refusal := e.settlePluginObject(true)
		row, _ := rowOf[pluginObject](p.Store, pluginObjectRows, id)
		return refusal, row
	}
	refusal, row := settle("other")
	if !strings.Contains(refusal, "other") || !strings.Contains(refusal, home.Name) || row.State != "creating" {
		t.Fatalf("refusal %q, row %+v", refusal, row)
	}
	// A name no site has any more reads as the first site (a renamed site).
	for _, site := range []string{"", home.Name, "renamed"} {
		if refusal, row := settle(site); refusal != "" || row.State != "ready" {
			t.Fatalf("site %q: refusal %q, row %+v", site, refusal, row)
		}
	}
}
