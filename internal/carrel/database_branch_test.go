package carrel

import (
	"context"
	"errors"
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
