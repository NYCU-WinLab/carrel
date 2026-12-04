package carrel

import (
	"database/sql"
	"testing"
)

// The acceptance of #1039 on a fixture with 2 sites, b09 (carrel01, carrel02)
// and gpu (carrel03).

// A full compute quota counts every lab site: the lab sites share one limit (#1406).
func TestSiteQuotaAcceptCompute(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	keys := []any{"ssh-ed25519 AAAA test"}
	seedMachine(p, "big", 10100)
	tenantVCPU(p, 2)
	create := func(site, name string) D {
		return member(p, "machine_create", D{"name": name, "site": site, "ssh_keys": keys, "dry_run": true})
	}
	if f := failure(create("b09", "more")); f["code"] != "quota_exceeded" || f["dimension"] != "vcpu" {
		t.Fatalf("b09 is full: %s", encoded(f))
	}
	if f := failure(create("gpu", "more")); f["code"] != "quota_exceeded" || f["dimension"] != "vcpu" {
		t.Fatalf("gpu counts what b09 holds: %s", encoded(f))
	}
}

// tenantVCPU sets tenant 1's vcpu limit.
func tenantVCPU(p *Platform, limit int) {
	q := merge(obj(p.Store.TenantN(1)["quota"]), D{"vcpu": limit})
	p.Store.Exec("UPDATE tenants SET quota=? WHERE n=?", string(encoded(q)), 1)
}

// Names and public ports stay shared: what site A uses is taken on site B.
func TestSiteQuotaAcceptSharedNamesAndPorts(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	keys := []any{"ssh-ed25519 AAAA test"}
	seedMachine(p, "web", 10100)
	if f := failure(member(p, "machine_create", D{"name": "web", "site": "gpu", "ssh_keys": keys, "dry_run": true})); f["code"] == nil {
		t.Fatal("a name used on site b09 was free on site gpu")
	}
	// One public port is used on b09; a tenant limit of 1 refuses another on gpu.
	p.Store.Put("ports", "p1", 1, D{"vmid": 10100, "port": 22, "proto": "tcp", "public_port": 20010})
	other := seedMachine(p, "api", 10101)
	other["node"] = "carrel03"
	p.Store.Put("machines", 10101, 1, other)
	assertOK(t, admin(p, NewApp(p, nil), "quota_set", D{"tenant": "alice", "dimension": "public_ports", "amount": 1}))
	if f := failure(member(p, "port_open", D{"machine": "api", "port": 8080, "proto": "tcp", "dry_run": true})); f["code"] != "quota_exceeded" || f["dimension"] != "public_ports" {
		t.Fatalf("a port used on b09 counts on gpu: %s", encoded(f))
	}
}

// A v5 database opened by this binary shows an unchanged quota in quota_get.
func TestSiteQuotaAcceptV5Database(t *testing.T) {
	path := atVersion(t, 5)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`UPDATE tenants SET subject='user:alice', quota='{"vcpu":6,"machines":3}'`)
	must(err)
	db.Close()
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := fixture(t)
	p.Store = s
	r := member(p, "quota_get", D{})
	assertOK(t, r)
	limit := obj(obj(r["quota"])["limit"])
	if num(limit["vcpu"]) != 6 || num(limit["machines"]) != 3 || num(limit["memory_mb"]) != num(DefaultQuota["memory_mb"]) {
		t.Fatalf("the stored quota changed: %s", encoded(r))
	}
	if r["sites"] != nil && len(obj(r["sites"])) > 0 {
		for name, site := range obj(r["sites"]) {
			if num(obj(obj(site)["limit"])["vcpu"]) != 6 {
				t.Fatalf("site %s does not follow the tenant limit: %s", name, encoded(r))
			}
		}
	}
}
