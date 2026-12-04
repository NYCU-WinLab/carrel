package carrel

import "testing"

func usageFixture(t *testing.T) (*Execution, D) {
	t.Helper()
	p, _ := fixture(t)
	p.Config.Nodes = nil
	p.Config.Sites = []SiteConfig{
		{Name: "a", PublicAddress: "140.113.60.184", Nodes: []NodeConfig{{Name: "na", Target: "ta"}}},
		{Name: "b", PublicAddress: "140.113.1.1", Nodes: []NodeConfig{{Name: "nb", Target: "tb"}}},
	}
	e := &Execution{P: p, S: p.Store}
	alice := p.Store.Tenant("user:alice")
	n := integer(alice["n"])
	p.Store.Put("machines", "101", n, D{"vmid": 101, "name": "m1", "node": "na", "cpu": 4, "memory_mb": 1024, "disk_gb": 10})
	return e, alice
}

// The lab sites share one quota per tenant, a private site counts only on
// itself (#1406).
func TestUsageSumsLabSitesAndKeepsPrivateSeparate(t *testing.T) {
	e, alice := usageFixture(t)
	n := integer(alice["n"])
	node := addPrivateSite(t, e.P, "alice", "pve1")
	e.S.Put("machines", "102", n, D{"vmid": 102, "name": "m2", "node": "nb", "cpu": 2, "memory_mb": 1024, "disk_gb": 10})
	e.S.Put("machines", "103", n, D{"vmid": 103, "name": "m3", "node": node, "cpu": 8, "memory_mb": 1024, "disk_gb": 10})
	for site, want := range map[string]float64{"a": 6, "b": 6, "alice": 8, "": 14} {
		if got := num(e.Usage(alice, site)["vcpu"]); got != want {
			t.Fatalf("vcpu on %q = %v, want %v", site, got, want)
		}
	}
	for _, site := range []string{"a", "b", "alice", ""} {
		if got := num(e.Usage(alice, site)["machines"]); got != 3 {
			t.Fatalf("machines on %q = %v: a tenant dimension counts every site", site, got)
		}
	}
	// One limit for both lab sites, a row of its own for the private site.
	e.S.Put(SiteQuotaKind, siteQuotaID(n, "alice"), n, D{"vcpu": 8})
	tight := merge(alice, D{"quota": merge(obj(alice["quota"]), D{"vcpu": 6})})
	for _, site := range []string{"a", "b"} {
		if problem := attempt(func() { e.Quota(tight, site, D{"vcpu": 1}) }); problem == nil {
			t.Fatalf("site %s: both lab sites count against one limit", site)
		}
	}
	if problem := attempt(func() { e.Quota(tight, "alice") }); problem != nil {
		t.Fatalf("the private site keeps its own limit: %v", problem)
	}
	if problem := attempt(func() { e.Quota(tight, "alice", D{"vcpu": 1}) }); problem == nil {
		t.Fatal("the private site is full at its own limit")
	}
}

func TestUsageCountsLabSitesTogether(t *testing.T) {
	e, alice := usageFixture(t)
	for _, site := range []string{"a", "b", ""} {
		if got := num(e.Usage(alice, site)["vcpu"]); got != 4 {
			t.Fatalf("vcpu on %q = %v", site, got)
		}
	}
}

func TestQuotaTenantDimensionsCountOncePerTenant(t *testing.T) {
	e, alice := usageFixture(t)
	n := integer(alice["n"])
	e.S.Put("ports", "p1", n, D{"vmid": 101})
	for _, site := range []string{"a", "b"} {
		if got := num(obj(e.Quota(alice, site)["used"])["public_ports"]); got != 1 {
			t.Fatalf("public_ports on %s = %v", site, got)
		}
	}
	tight := merge(alice, D{"quota": merge(obj(alice["quota"]), D{"machines": 1})})
	if problem := attempt(func() { e.Quota(tight, "b", D{"machines": 1}) }); problem == nil {
		t.Fatal("the machines limit is per tenant: a machine on site b counts the one on site a")
	}
}

func TestUsageTenantTotalsReadAFrozenRowOnAnUnknownSite(t *testing.T) {
	e, alice := usageFixture(t)
	n := integer(alice["n"])
	putFrozen(e.S, n, D{"vmid": 102, "name": "old", "node": "gone", "site": "retired", "cpu": 2, "memory_mb": 512, "disk_gb": 7, "ip": "10.0.0.9"})
	var used D
	if problem := attempt(func() { used = e.Usage(alice, "") }); problem != nil {
		t.Fatalf("tenant totals must not resolve the site of a frozen row: %v", problem)
	}
	if got := num(used["frozen_gb"]); got != 7 {
		t.Fatalf("frozen_gb = %v", got)
	}
	if got := num(used["ips"]); got != 2 {
		t.Fatalf("ips = %v", got)
	}
	if problem := attempt(func() { e.Quota(alice, "") }); problem != nil {
		t.Fatalf("quota read: %v", problem)
	}
}

// A deployment admits its new machines against the lab-wide limit (#1042, #1406).
func TestDeploymentPlanAdmitsAgainstItsSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	seedMachine(p, "box", 10100)
	tenantVCPU(p, 2)
	plan := func(site string) D {
		return member(p, "deployment_plan", D{"machines": []any{D{"name": "fresh"}}, "site": site})
	}
	for _, site := range []string{"gpu", "b09"} {
		if f := failure(plan(site)); f["code"] != "quota_exceeded" {
			t.Fatalf("site %s: the lab sites share one limit: %s", site, encoded(f))
		}
	}
}

// A freeze charges frozen_gb to the lab sites together: frozen disk on
// another lab site counts (#1042, #1406).
func TestFreezeIsAdmittedAgainstItsSite(t *testing.T) {
	p, _, _ := freezeSite(t)
	p.Config.Sites = []SiteConfig{
		{Name: "a", PublicAddress: "140.113.60.184", Nodes: p.Config.Nodes},
		{Name: "b", PublicAddress: "140.113.1.1", Nodes: []NodeConfig{{Name: "nb", Target: "tb"}}},
	}
	p.Config.Nodes = nil
	putFrozen(p.Store, 1, D{"vmid": 10101, "name": "elsewhere", "node": "nb", "site": "b", "cpu": 1, "memory_mb": 512, "disk_gb": DefaultQuota["frozen_gb"], "ip": "10.200.1.11"})
	if f := failure(member(p, "machine_freeze", D{"machine": "box", "confirm": "box", "dry_run": true})); f["code"] != "quota_exceeded" {
		t.Fatalf("the frozen disk on site b counts: %s", encoded(f))
	}
}
