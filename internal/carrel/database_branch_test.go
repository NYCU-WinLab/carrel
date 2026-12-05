package carrel

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func seedDatabase(p *Platform, name string, vmid int) D {
	m := seedMachine(p, name, vmid)
	m["disk_gb"] = 40
	m["database"] = D{"engine": "postgresql", "name": "shop", "user": "shop", "port": 5432, "credentials": databaseCredentials, "certificates": true}
	p.Store.Put("machines", vmid, 1, m)
	return m
}

// A branch is the parent's database under its own identity: same name, at
// least the parent's disk, made on the parent's node from the parent's VMID
// while it still carries the parent's marker.
func TestADatabaseBranchCopiesItsParent(t *testing.T) {
	p, _ := fixture(t)
	parent := seedDatabase(p, "db", 10101)
	r := member(p, "machine_create", D{"name": "db-preview", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "dry_run": true})
	planned := obj(r["machine"])
	if r["ok"] != true || r["site"] != p.siteOf(parent).Name || obj(planned["database"])["name"] != "shop" || obj(planned["database"])["branch_of"] != "db" || integer(planned["disk_gb"]) != 40 {
		t.Fatalf("plan: %s", encoded(r))
	}
	// The record the node agent gets carries the parent, by VMID and marker.
	m := p.execution(context.Background()).MachineSpec(p.Store.TenantN(1), D{"name": "db-preview", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}}, false)
	branch := obj(m["branch_of"])
	if integer(branch["vmid"]) != 10101 || branch["node"] != parent["node"] || branch["marker"] != provisionMarker(parent) || branch["marker"] != provisionMarker(D{"readiness_token": "test-token"}) {
		t.Fatalf("record: %s", encoded(m))
	}
}

func TestDatabaseBranchRefusals(t *testing.T) {
	p, _ := fixture(t)
	seedDatabase(p, "db", 10101)
	seedMachine(p, "plain", 10102)
	busy := seedDatabase(p, "busy", 10103)
	busy["state"] = "provisioning"
	p.Store.Put("machines", 10103, 1, busy)
	for _, c := range []struct {
		a    D
		code string
	}{
		{D{"database": D{"branch_of": "plain"}}, "invalid"},
		{D{"database": D{"branch_of": "nothing"}}, "not_found"},
		{D{"database": D{"branch_of": "busy"}}, "conflict"},
		{D{"database": D{"branch_of": "db", "name": "other"}}, "invalid"},
		{D{"database": D{"branch_of": "db"}, "image": "ubuntu-24.04"}, "invalid"},
		{D{"database": D{"branch_of": "db"}, "kind": "ct"}, "invalid"},
	} {
		a := merge(D{"name": "b", "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "dry_run": true}, c.a)
		if f := failure(member(p, "machine_create", a)); f["code"] != c.code {
			t.Fatalf("%v: %v", c.a, f)
		}
	}
	plan := D{"machines": []any{D{"name": "b", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}}}}
	if f := failure(member(p, "deployment_plan", plan)); f["code"] != "invalid" {
		t.Fatalf("deployment: %v", f)
	}
	big := seedDatabase(p, "big", 10104)
	big["disk_gb"] = 200
	p.Store.Put("machines", 10104, 1, big)
	if f := failure(member(p, "machine_create", D{"name": "b", "database": D{"branch_of": "big"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "dry_run": true})); f["code"] != "invalid" {
		t.Fatalf("large parent: %v", f)
	}
	p.Store.Put("runners", "runner-1", 1, D{"id": "runner-1", "name": "ci", "tenant_n": 1, "vmid": 10103})
	busy["state"] = "ready"
	p.Store.Put("machines", 10103, 1, busy)
	if f := failure(member(p, "machine_create", D{"name": "b", "database": D{"branch_of": "busy"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "dry_run": true})); f["code"] != "conflict" {
		t.Fatalf("parent with a runner: %v", f)
	}
	// A parent running an app's agent: a copy would share its credential.
	p.Store.Put("apps", "app-1", 1, D{"id": "app-1", "name": "web", "tenant_n": 1, "vmid": 10101})
	if f := failure(member(p, "machine_create", D{"name": "b", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "dry_run": true})); f["code"] != "conflict" {
		t.Fatalf("parent with an app: %v", f)
	}
}

// A branch's disk is copied with the writer released (#1260): other jobs go
// on during the copy, the parent waits for it, and the copy is provisioned
// and waited for afterwards.
func TestABranchCopiesItsDiskOutsideTheWriter(t *testing.T) {
	p, b := fixture(t)
	seedDatabase(p, "db", 10101)
	p.sshProbe = func(context.Context, D) bool { return true }
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	b.call = func(r D, _ string) (any, error) {
		switch r["op"] {
		case "inventory":
			return baseInventory(), nil
		case "branch_copy":
			once.Do(func() { close(started) })
			<-release
			return D{"state": "copied"}, nil
		case "create":
			vmid := obj(r["machine"])["vmid"]
			p.Store.Put("guest_reports", vmid, 1, D{"boot_id": "b", "reported_at": now(), "initialization_status": "complete", "application_status": "not_checked"})
			return D{}, nil
		}
		return D{"status": "running"}, nil
	}
	runQueue(p)
	r := member(p, "machine_create", D{"name": "db-b", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "wait_seconds": 0})
	id := str(obj(r["operation"])["id"])
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatalf("no copy: %s", encoded(r))
	}
	awaitState(t, p, id, "copying_database")
	if !p.writer.TryLock() {
		t.Fatal("the writer is held during the copy")
	}
	p.writer.Unlock()
	if b.count("create") != 0 {
		t.Fatal("provisioned before the copy ended")
	}
	m := find(p.Store.Objects("machines"), func(m D) bool { return m["name"] == "db-b" })
	if m["state"] != "provisioning" || m["branch_copy"] == nil {
		t.Fatalf("record during the copy: %s", encoded(m))
	}
	// The parent waits for the copy.
	power := member(p, "machine_power", D{"machine": "db", "action": "shutdown", "wait_seconds": 0})
	waiting := awaitState(t, p, str(obj(power["operation"])["id"]), "waiting_for_machine_operation")
	if waiting["state"] != "waiting" {
		t.Fatalf("parent job: %s", encoded(waiting))
	}
	close(release)
	done := awaitState(t, p, id, "succeeded")
	if b.count("create") != 1 || obj(obj(done["result"])["machine"])["state"] != "ready" || obj(obj(done["result"])["machine"])["branch_copy"] != nil {
		t.Fatalf("after the copy: %s", encoded(done))
	}
	if m := p.Store.Get("machines", str(m["vmid"])); m["branch_copy"] != nil {
		t.Fatalf("record after: %s", encoded(m))
	}
}

// A copy that fails leaves the branch in error for the member to delete.
func TestAFailedBranchCopyLeavesTheRecordInError(t *testing.T) {
	p, b := fixture(t)
	seedDatabase(p, "db", 10101)
	b.call = func(r D, _ string) (any, error) {
		switch r["op"] {
		case "inventory":
			return baseInventory(), nil
		case "branch_copy":
			return nil, errors.New("copy failed")
		}
		return D{"status": "running"}, nil
	}
	runQueue(p)
	r := member(p, "machine_create", D{"name": "db-b", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "wait_seconds": 0})
	awaitState(t, p, str(obj(r["operation"])["id"]), "failed")
	m := find(p.Store.Objects("machines"), func(m D) bool { return m["name"] == "db-b" })
	if m["state"] != "error" || b.count("create") != 0 {
		t.Fatalf("record: %s", encoded(m))
	}
}

// After the copy, jobs on the branch wait for its readiness, as for any new
// machine (#1264 review).
func TestJobsOnABranchWaitForItsReadiness(t *testing.T) {
	p, b := fixture(t)
	seedDatabase(p, "db", 10101)
	p.sshProbe = func(context.Context, D) bool { return true }
	b.call = func(r D, _ string) (any, error) {
		switch r["op"] {
		case "inventory":
			return baseInventory(), nil
		case "branch_copy":
			return D{"state": "copied"}, nil
		case "create":
			return D{}, nil
		}
		return D{"status": "running"}, nil
	}
	runQueue(p)
	r := member(p, "machine_create", D{"name": "db-b", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "wait_seconds": 0})
	id := str(obj(r["operation"])["id"])
	// The job also shows waiting_for_guest right after dispatch, before the
	// copy runs: wait for the create, which comes after the copy (#1273).
	awaitState(t, p, id, "waiting_for_guest")
	for deadline := time.Now().Add(20 * time.Second); b.count("create") == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the branch was never created")
		}
	}
	power := member(p, "machine_power", D{"machine": "db-b", "action": "shutdown", "wait_seconds": 0})
	waiting := awaitState(t, p, str(obj(power["operation"])["id"]), "waiting_for_machine_operation")
	if waiting["state"] != "waiting" {
		t.Fatalf("branch job: %s", encoded(waiting))
	}
	vmid := find(p.Store.Objects("machines"), func(m D) bool { return m["name"] == "db-b" })["vmid"]
	p.Store.Put("guest_reports", vmid, 1, D{"boot_id": "b", "reported_at": now(), "initialization_status": "complete", "application_status": "not_checked"})
	awaitState(t, p, id, "succeeded")
}

// A create that fails after the copy leaves the branch to PerformBranchCopy:
// a retry configures the copy instead of taking it for provisioned.
func TestARetryAfterAFailedCreateProvisionsTheCopy(t *testing.T) {
	p, b := fixture(t)
	seedDatabase(p, "db", 10101)
	p.sshProbe = func(context.Context, D) bool { return true }
	creates := 0
	b.call = func(r D, _ string) (any, error) {
		switch r["op"] {
		case "inventory":
			return baseInventory(), nil
		case "branch_copy":
			return D{"state": "copied"}, nil
		case "create":
			creates++
			if creates == 1 {
				return nil, errors.New("create failed")
			}
			vmid := obj(r["machine"])["vmid"]
			p.Store.Put("guest_reports", vmid, 1, D{"boot_id": "b", "reported_at": now(), "initialization_status": "complete", "application_status": "not_checked"})
			return D{}, nil
		}
		return D{"status": "running"}, nil
	}
	runQueue(p)
	r := member(p, "machine_create", D{"name": "db-b", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "wait_seconds": 0})
	id := str(obj(r["operation"])["id"])
	awaitState(t, p, id, "failed")
	m := find(p.Store.Objects("machines"), func(m D) bool { return m["name"] == "db-b" })
	if m["state"] != "error" || m["branch_copy"] == nil {
		t.Fatalf("after the failed create: %s", encoded(m))
	}
	p.Execute(context.Background(), "operation_retry", D{"id": id, "wait_seconds": 0}, person("alice", false))
	awaitState(t, p, id, "succeeded")
	if m := p.Store.Get("machines", str(m["vmid"])); m["state"] != "ready" || m["branch_copy"] != nil || creates != 2 {
		t.Fatalf("after the retry: %s creates=%d", encoded(m), creates)
	}
}

// A suspend skips a branch still being copied: it has no VM to stop, and a
// failed stop would fail the whole suspend (#1265).
func TestSuspendSkipsABranchBeingCopied(t *testing.T) {
	p, b := fixture(t)
	seedMachine(p, "web", 10100)
	seedMachine(p, "branch", 10101)
	m := p.Store.Get("machines", "10101")
	m["branch_copy"] = "pending"
	p.Store.Put("machines", "10101", 1, m)
	// Copied: create may have started its VM, so it is asked to stop; an
	// untagged clone refuses, and the suspend still finishes.
	seedMachine(p, "copied", 10102)
	c := p.Store.Get("machines", "10102")
	c["branch_copy"] = "copied"
	p.Store.Put("machines", "10102", 1, c)
	b.call = func(r D, _ string) (any, error) {
		if r["op"] == "action" && integer(obj(r["machine"])["vmid"]) == 10101 {
			return nil, errors.New("no VM yet")
		}
		if r["op"] == "action" && integer(obj(r["machine"])["vmid"]) == 10102 {
			// The clone before create tagged it.
			return nil, errors.New("refusing unowned VMID")
		}
		return D{}, nil
	}
	e := p.execution(context.Background())
	e.suspendTenant(p.Store.TenantN(1))
	if p.Store.TenantN(1)["status"] != "suspended" {
		t.Fatal("the suspend did not finish")
	}
	if p.Store.Get("machines", "10100")["state"] != "stopped" {
		t.Fatal("the other machine was not stopped")
	}
	if p.Store.Get("machines", "10102")["state"] != "stopped" {
		t.Fatal("a copied branch was not stopped")
	}
}

// seedDataDatabase is a database made since #1374: its data directory is on
// a data disk of its own.
func seedDataDatabase(p *Platform, name string, vmid int) D {
	m := seedDatabase(p, name, vmid)
	m["disk_gb"], m["data_disk_gb"] = 40, 30
	obj(m["database"])["data_disk"] = true
	p.Store.Put("machines", vmid, 1, m)
	return m
}

// A branch of a database with a data disk is a clean machine from the
// template with a copy of that disk (#1378): it does not take the parent's
// boot disk size, its record tells the node to copy the data disk alone, and
// its first boot mounts the copy instead of making a filesystem.
func TestABranchOfADataDiskDatabaseCopiesOnlyTheDataDisk(t *testing.T) {
	p, _ := fixture(t)
	parent := seedDataDatabase(p, "db", 10101)
	plain := obj(member(p, "machine_create", D{"name": "plain", "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "dry_run": true})["machine"])
	a := D{"name": "db-preview", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}}
	r := member(p, "machine_create", merge(a, D{"dry_run": true}))
	planned := obj(r["machine"])
	if r["ok"] != true || integer(planned["disk_gb"]) != integer(plain["disk_gb"]) || integer(planned["disk_gb"]) == 40 || integer(planned["data_disk_gb"]) != 30 {
		t.Fatalf("plan: %s", encoded(r))
	}
	if db := obj(planned["database"]); db["name"] != "shop" || db["branch_of"] != "db" || db["data_disk"] != true {
		t.Fatalf("planned database: %s", encoded(planned))
	}
	m := p.execution(context.Background()).MachineSpec(p.Store.TenantN(1), a, false)
	branch := obj(m["branch_of"])
	if integer(branch["vmid"]) != 10101 || branch["data_disk"] != true || branch["marker"] != provisionMarker(parent) || branch["node"] != parent["node"] {
		t.Fatalf("record: %s", encoded(m))
	}
	// Quota and placement count both disks of the branch.
	if diskGB(m) != float64(integer(plain["disk_gb"])+30) || num(machineDelta(m)["disk_gb"]) != diskGB(m) {
		t.Fatalf("disks: %v, delta %v", diskGB(m), machineDelta(m))
	}
	// First boot: the name, the parent's VMID, and "data" to mount the copy.
	if step := arr(arr(m["runcmd"])[0]); len(step) != 7 || step[4] != "shop" || step[5] != "10101" || step[6] != "data" {
		t.Fatalf("branch step: %v", step)
	}
	// A parent made before the data disk still branches by its whole disk.
	seedDatabase(p, "old", 10102)
	old := p.execution(context.Background()).MachineSpec(p.Store.TenantN(1), D{"name": "old-b", "database": D{"branch_of": "old"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}}, false)
	if obj(old["branch_of"])["data_disk"] != nil || old["data_disk_gb"] != nil || integer(old["disk_gb"]) != 40 || len(arr(arr(old["runcmd"])[0])) != 6 {
		t.Fatalf("legacy branch: %s", encoded(old))
	}
}

// The 100 GiB limit counts the data disk of a parent that has one, and the
// whole disk of one that does not; a branch keeps its parent's data disk size.
func TestTheBranchLimitCountsTheDataDisk(t *testing.T) {
	p, _ := fixture(t)
	db := seedDataDatabase(p, "db", 10101)
	// The spec alone: the tenant's quota is a separate check.
	refused := func(database D) D {
		a := D{"name": "b", "database": database, "ssh_keys": []any{"ssh-ed25519 AAAA test"}}
		if err := attempt(func() { p.execution(context.Background()).MachineSpec(p.Store.TenantN(1), a, true) }); err != nil {
			return obj(failureResult(err)["error"])
		}
		return nil
	}
	set := func(disk, data int) {
		db["disk_gb"], db["data_disk_gb"] = disk, data
		p.Store.Put("machines", 10101, 1, db)
	}
	// A large boot disk does not matter: it is not copied.
	set(500, 30)
	if f := refused(D{"branch_of": "db"}); f != nil {
		t.Fatalf("large boot disk: %v", f)
	}
	set(40, 101)
	if f := refused(D{"branch_of": "db"}); f["code"] != "invalid" || !strings.Contains(str(f["message"]), "data disk") || integer(f["data_disk_gb"]) != 101 {
		t.Fatalf("large data disk: %v", f)
	}
	set(40, 100)
	if f := refused(D{"branch_of": "db"}); f != nil {
		t.Fatalf("data disk at the limit: %v", f)
	}
	if f := refused(D{"branch_of": "db", "data_disk_gb": 50}); f["code"] != "invalid" || !strings.Contains(str(f["message"]), "data disk") {
		t.Fatalf("another size: %v", f)
	}
	if f := refused(D{"branch_of": "db", "data_disk_gb": 100}); f != nil {
		t.Fatalf("the parent's size: %v", f)
	}
	// A parent without a data disk: the whole disk counts, as before.
	old := seedDatabase(p, "old", 10102)
	old["disk_gb"] = 101
	p.Store.Put("machines", 10102, 1, old)
	if f := refused(D{"branch_of": "old"}); f["code"] != "invalid" || strings.Contains(str(f["message"]), "data disk") || integer(f["disk_gb"]) != 101 {
		t.Fatalf("large legacy disk: %v", f)
	}
}

// The node makes a data-disk branch in 2 steps before create, both with the
// writer released: the boot disk from the template, then the data disk copy.
// A legacy branch never asks for a data disk copy.
func TestADataDiskBranchCopiesItsDataDiskBeforeCreate(t *testing.T) {
	for _, data := range []bool{true, false} {
		p, b := fixture(t)
		if data {
			seedDataDatabase(p, "db", 10101)
		} else {
			seedDatabase(p, "db", 10101)
		}
		p.sshProbe = func(context.Context, D) bool { return true }
		var mu sync.Mutex
		var order []string
		held := false
		b.call = func(r D, _ string) (any, error) {
			op := str(r["op"])
			switch op {
			case "inventory":
				return baseInventory(), nil
			case "branch_copy", "branch_data_copy", "create":
				mu.Lock()
				order = append(order, op)
				if op != "create" {
					if !p.writer.TryLock() {
						held = true
					} else {
						p.writer.Unlock()
					}
					if (obj(obj(r["machine"])["branch_of"])["data_disk"] == true) != data {
						held = true
					}
				}
				mu.Unlock()
				if op == "create" {
					vmid := obj(r["machine"])["vmid"]
					p.Store.Put("guest_reports", vmid, 1, D{"boot_id": "b", "reported_at": now(), "initialization_status": "complete", "application_status": "not_checked"})
					return D{}, nil
				}
				return D{"state": "copied"}, nil
			}
			return D{"status": "running"}, nil
		}
		runQueue(p)
		r := member(p, "machine_create", D{"name": "db-b", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "wait_seconds": 0})
		done := awaitState(t, p, str(obj(r["operation"])["id"]), "succeeded")
		mu.Lock()
		got := strings.Join(order, ",")
		mu.Unlock()
		want := "branch_copy,create"
		if data {
			want = "branch_copy,branch_data_copy,create"
		}
		if got != want || held {
			t.Fatalf("data disk %v: calls %s (want %s), writer held or wrong record: %v", data, got, want, held)
		}
		if m := obj(obj(done["result"])["machine"]); m["state"] != "ready" || m["branch_copy"] != nil {
			t.Fatalf("after: %s", encoded(done))
		}
	}
}

// A data disk copy that fails leaves the branch in error, never provisioned
// with an empty disk.
func TestAFailedDataDiskCopyLeavesTheRecordInError(t *testing.T) {
	p, b := fixture(t)
	seedDataDatabase(p, "db", 10101)
	b.call = func(r D, _ string) (any, error) {
		switch r["op"] {
		case "inventory":
			return baseInventory(), nil
		case "branch_copy":
			return D{"state": "copied"}, nil
		case "branch_data_copy":
			return nil, errors.New("copy failed")
		}
		return D{"status": "running"}, nil
	}
	runQueue(p)
	r := member(p, "machine_create", D{"name": "db-b", "database": D{"branch_of": "db"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "wait_seconds": 0})
	awaitState(t, p, str(obj(r["operation"])["id"]), "failed")
	m := find(p.Store.Objects("machines"), func(m D) bool { return m["name"] == "db-b" })
	if m["state"] != "error" || b.count("create") != 0 || b.count("branch_data_copy") != 1 {
		t.Fatalf("record: %s", encoded(m))
	}
}
