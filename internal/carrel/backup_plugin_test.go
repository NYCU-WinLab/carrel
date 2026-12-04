package carrel

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NYCU-WinLab/carrel/plugins/backup"
)

// backupPluginInfo is the backup plugin's Describe as an agent reports it.
func backupPluginInfo() PluginInfo {
	d := backup.Describe()
	pl := PluginInfo{Name: d.Name, Version: d.Version, Contract: d.Contract, Supported: true}
	for _, op := range d.Operations {
		pl.Operations = append(pl.Operations, PluginOperation{Name: op.Name, Description: op.Description, Params: json.RawMessage(op.ParamsSchema),
			Member: op.Member, ReadOnly: op.ReadOnly, Destructive: op.Destructive, Idempotent: op.Idempotent, Toolset: op.Toolset, DryRun: op.DryRun,
			ObjectKind: op.ObjectKind, ObjectEffect: op.ObjectEffect, ObjectParam: op.ObjectParam, Stopped: op.Stopped, Rewinds: op.Rewinds, Confirm: op.Confirm})
	}
	for _, q := range d.Quota {
		pl.Quota = append(pl.Quota, PluginQuota{Name: q.Name, DefaultLimit: q.DefaultLimit, Unit: q.Unit, Measured: q.Measured})
	}
	for _, k := range d.Objects {
		kind := PluginObjectKind{Name: k.Name, Disk: k.Disk, Holds: k.Holds}
		for _, c := range k.Charges {
			kind.Charges = append(kind.Charges, PluginCharge{Dimension: c.Dimension, Amount: c.Amount, Per: c.Per})
		}
		pl.Objects = append(pl.Objects, kind)
	}
	return pl
}

// The backup plugin's 5 operations are tools; a schedule charges 7 times the
// machine's disk to backups_gb, per site, and holds its delete and freeze
// (#572).
func TestTheBackupPluginDeclaresItsTools(t *testing.T) {
	pl := backupPluginInfo()
	for _, op := range pl.Operations {
		for _, p := range []string{pluginSchemaProblem(op), pluginPowerProblem(op), pluginObjectProblem(pl, op)} {
			if p != "" {
				t.Errorf("%s: %s", op.Name, p)
			}
		}
	}
	if !SiteQuotaDimensions["backups_gb"] || Units["backups_gb"] != "GiB" {
		t.Fatal("backups_gb does not count per site in GiB")
	}
	p, b := fixture(t)
	f := withPlugin(t, p, b)
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "inventory" {
			return baseInventory(), nil
		}
		return f.call(r, target)
	}
	reportPlugins(p, []PluginInfo{pl})
	runQueue(p)
	seedMachine(p, "web", 10100)
	tools, left := p.pluginRegistry()
	for _, name := range []string{"backup_enable", "backup_disable", "backup_run", "backup_restore", "backup_list"} {
		if tools[name] == nil {
			t.Errorf("%s: left out, %q", name, left[name])
		}
	}
	plan := member(p, "backup_enable", D{"machine": "web", "schedule": "daily", "dry_run": true})
	if plan["ok"] != true || num(obj(obj(plan["quota_after"])["used"])["backups_gb"]) != 7*20 {
		t.Fatalf("enable: %s", encoded(plan))
	}
}

// A schedule holds the machine's delete: its backups would outlive it,
// charged to nobody. backup_disable removes them first.
func TestAScheduleHoldsTheMachineDelete(t *testing.T) {
	p, b := fixture(t)
	f := withPlugin(t, p, b)
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "inventory" {
			return baseInventory(), nil
		}
		return f.call(r, target)
	}
	reportPlugins(p, []PluginInfo{backupPluginInfo()})
	runQueue(p)
	seedMachine(p, "web", 10100)
	if r := member(p, "backup_enable", D{"machine": "web", "schedule": "daily", "wait_seconds": 5}); r["ok"] != true {
		t.Fatalf("enable: %s", encoded(r))
	}
	if f := failure(member(p, "machine_delete", D{"machine": "web", "confirm": "web", "dry_run": true})); f["code"] == nil {
		t.Fatal("a machine with a schedule could be deleted")
	}
	if r := member(p, "backup_disable", D{"machine": "web", "schedule": "daily", "wait_seconds": 5}); r["ok"] != true {
		t.Fatalf("disable: %s", encoded(r))
	}
	if r := member(p, "machine_delete", D{"machine": "web", "confirm": "web", "dry_run": true}); r["ok"] != true {
		t.Fatalf("delete after disable: %s", encoded(r))
	}
}

// The daily schedule queues backup_run once a day per schedule, as the
// member would, and skips a machine whose run is still queued (#572).
func TestTheScheduleQueuesADailyRun(t *testing.T) {
	p, b := fixture(t)
	f := withPlugin(t, p, b)
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "inventory" {
			return baseInventory(), nil
		}
		return f.call(r, target)
	}
	reportPlugins(p, []PluginInfo{backupPluginInfo()})
	runQueue(p)
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	if q := e.ScheduleBackups(time.Now()); len(q) != 0 {
		t.Fatalf("queued without a schedule: %v", q)
	}
	if r := member(p, "backup_enable", D{"machine": "web", "schedule": "daily", "wait_seconds": 5}); r["ok"] != true {
		t.Fatalf("enable: %s", encoded(r))
	}
	now := time.Now()
	if q := e.ScheduleBackups(now); len(q) != 1 {
		t.Fatalf("first pass: %v", q)
	}
	if q := e.ScheduleBackups(now.Add(time.Hour)); len(q) != 0 {
		t.Fatalf("again within a day: %v", q)
	}
	last := p.Store.SiteGet(backupLastKind, "1/10100")
	if op := p.Operations.Wait(context.Background(), p.Store.TenantN(1), str(last["operation"]), 5); op["state"] != "succeeded" {
		t.Fatalf("the run: %s", encoded(op))
	}
	if q := e.ScheduleBackups(now.Add(25 * time.Hour)); len(q) != 1 {
		t.Fatalf("a day later: %v", q)
	}
}

// A schedule's charge is per disk_gb at enable: growing the disk is refused
// until backup_disable, so the charge cannot fall behind (#572).
func TestAScheduleHoldsAGrowingDisk(t *testing.T) {
	p, b := fixture(t)
	f := withPlugin(t, p, b)
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "inventory" {
			return baseInventory(), nil
		}
		return f.call(r, target)
	}
	reportPlugins(p, []PluginInfo{backupPluginInfo()})
	runQueue(p)
	seedMachine(p, "web", 10100)
	if r := member(p, "backup_enable", D{"machine": "web", "schedule": "daily", "wait_seconds": 5}); r["ok"] != true {
		t.Fatalf("enable: %s", encoded(r))
	}
	r := member(p, "machine_resize", D{"machine": "web", "disk_gb": 100, "dry_run": true})
	if r["ok"] == true || !strings.Contains(string(encoded(r)), "growing its disk") {
		t.Fatalf("resize: %s", encoded(r))
	}
}

// putSchedule is a ready daily schedule record of machine vmid.
func putSchedule(p *Platform, vmid int) {
	p.Store.Put(pluginObjectRows, pluginObjectID("backup", "schedule", vmid, "daily"), 1,
		D{"id": pluginObjectID("backup", "schedule", vmid, "daily"), "plugin": "backup", "kind": "schedule", "name": "daily", "vmid": vmid, "state": "ready"})
}

// A schedule waits while its machine is changing or its node does not report
// the plugin, and takes at most half of the tenant's queue in a pass (#1249).
func TestTheScheduleWaitsForAReadyMachineAndLeavesRoom(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	seedMachine(p, "web", 10100)
	putSchedule(p, 10100)
	if q := e.ScheduleBackups(time.Now()); len(q) != 0 {
		t.Fatalf("queued while no node reports the plugin: %v", q)
	}
	withPlugin(t, p, b)
	reportPlugins(p, []PluginInfo{backupPluginInfo()})
	m := p.Store.Get("machines", "10100")
	m["state"] = "provisioning"
	p.Store.Put("machines", 10100, 1, m)
	if q := e.ScheduleBackups(time.Now()); len(q) != 0 {
		t.Fatalf("queued on a provisioning machine: %v", q)
	}
	m["state"] = "ready"
	p.Store.Put("machines", 10100, 1, m)
	for i := 1; i < 6; i++ {
		other := seedMachine(p, "m"+strconv.Itoa(i), 10100+i)
		other["ip"] = "10.200.1." + strconv.Itoa(10+i)
		p.Store.Put("machines", 10100+i, 1, other)
		putSchedule(p, 10100+i)
	}
	p.Config.MaxTenantPendingOperations = 4
	if q := e.ScheduleBackups(time.Now()); len(q) != 2 {
		t.Fatalf("a pass queued %d runs, want 2 of a queue of 4: %v", len(q), q)
	}
}
