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

func TestUsageCountsPerSite(t *testing.T) {
	e, alice := usageFixture(t)
	if got := num(e.Usage(alice, "a")["vcpu"]); got != 4 {
		t.Fatalf("site a vcpu = %v", got)
	}
	if got := num(e.Usage(alice, "b")["vcpu"]); got != 0 {
		t.Fatalf("site b vcpu = %v", got)
	}
	if got := num(e.Usage(alice, "")["vcpu"]); got != 4 {
		t.Fatalf("tenant vcpu = %v", got)
	}
	for _, site := range []string{"a", "b", ""} {
		if got := num(e.Usage(alice, site)["machines"]); got != 1 {
			t.Fatalf("machines on %q = %v: a tenant dimension counts every site", site, got)
		}
	}
}

func TestQuotaFillingOneSiteLeavesTheOther(t *testing.T) {
	e, alice := usageFixture(t)
	n := integer(alice["n"])
	e.S.Put(SiteQuotaKind, siteQuotaID(n, "a"), n, D{"vcpu": 4})
	if problem := attempt(func() { e.Quota(alice, "a", D{"vcpu": 1}) }); problem == nil {
		t.Fatal("site a is full")
	}
	if problem := attempt(func() { e.Quota(alice, "b", D{"vcpu": 1}) }); problem != nil {
		t.Fatalf("site b has room: %v", problem)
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

// A deployment admits its new machines against their site's limits (#1042).
func TestDeploymentPlanAdmitsAgainstItsSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	seedMachine(p, "box", 10100)
	p.Store.Put(SiteQuotaKind, siteQuotaID(1, "b09"), 1, D{"vcpu": 2})
	plan := func(site string) D {
		return member(p, "deployment_plan", D{"machines": []any{D{"name": "fresh"}}, "site": site})
	}
	assertOK(t, plan("gpu"))
	if f := failure(plan("b09")); f["code"] != "quota_exceeded" {
		t.Fatalf("site b09 is full: %s", encoded(f))
	}
}

// A freeze charges frozen_gb to its own site only: frozen disk on another
// site does not refuse it (#1042).
func TestFreezeIsAdmittedAgainstItsSite(t *testing.T) {
	p, _, _ := freezeSite(t)
	p.Config.Sites = []SiteConfig{
		{Name: "a", PublicAddress: "140.113.60.184", Nodes: p.Config.Nodes},
		{Name: "b", PublicAddress: "140.113.1.1", Nodes: []NodeConfig{{Name: "nb", Target: "tb"}}},
	}
	p.Config.Nodes = nil
	putFrozen(p.Store, 1, D{"vmid": 10101, "name": "elsewhere", "node": "nb", "site": "b", "cpu": 1, "memory_mb": 512, "disk_gb": DefaultQuota["frozen_gb"], "ip": "10.200.1.11"})
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box", "dry_run": true}))
}
