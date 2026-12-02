package carrel

import (
	"context"
	"testing"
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
