package carrel

import "testing"

func TestSiteQuotaLimits(t *testing.T) {
	p, _ := fixture(t)
	e := &Execution{P: p, S: p.Store}
	alice := p.Store.Tenant("user:alice")
	n := integer(alice["n"])

	if got := e.siteLimits(alice, "lab"); num(got["vcpu"]) != num(DefaultQuota["vcpu"]) || num(got["machines"]) != num(DefaultQuota["machines"]) {
		t.Fatalf("no row should return the tenant limits: %v", got)
	}

	p.Store.Put(SiteQuotaKind, siteQuotaID(n, "lab"), n, D{"vcpu": 4, "machines": 99, "snapshots": 1})
	got := e.siteLimits(alice, "lab")
	if integer(got["vcpu"]) != 4 || integer(got["snapshots"]) != 1 {
		t.Fatalf("a per-site key should override: %v", got)
	}
	if num(got["memory_mb"]) != num(DefaultQuota["memory_mb"]) {
		t.Fatalf("an unnamed dimension should stay: %v", got)
	}
	if num(got["machines"]) != num(DefaultQuota["machines"]) {
		t.Fatalf("a per-tenant key in a row should be ignored: %v", got)
	}
	if other := e.siteLimits(alice, "other"); num(other["vcpu"]) != num(DefaultQuota["vcpu"]) {
		t.Fatalf("another site is unaffected: %v", other)
	}
	if bob := e.siteLimits(p.Store.Tenant("user:bob"), "lab"); num(bob["vcpu"]) != num(DefaultQuota["vcpu"]) {
		t.Fatalf("another tenant is unaffected: %v", bob)
	}
	if num(alice["quota"].(D)["vcpu"]) != num(DefaultQuota["vcpu"]) {
		t.Fatalf("the tenant's own quota must not be modified: %v", alice["quota"])
	}
}

// quota_get names the site of a one-site platform, and splits the per-site
// dimensions on a platform with several (#1043).
func TestQuotaGetReportsUsagePerSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	for i, node := range []string{"carrel01", "carrel03"} {
		p.Store.Put("machines", 10300+i, 1, D{"vmid": 10300 + i, "name": "m" + str(i), "node": node, "cpu": 2 * (i + 1), "memory_mb": 1024, "disk_gb": 10})
	}
	one := member(p, "quota_get", D{})
	if one["site"] == nil || one["sites"] != nil {
		t.Fatalf("one site keeps the flat shape plus site: %s", encoded(one))
	}
	twoSites(p)
	r := member(p, "quota_get", D{})
	sites := obj(r["sites"])
	if r["site"] != nil || len(sites) != 2 {
		t.Fatalf("two sites: %s", encoded(r))
	}
	// The lab sites share one quota: each reports the lab-wide usage (#1406).
	for name, want := range map[string]float64{"b09": 6, "gpu": 6} {
		s := obj(sites[name])
		if num(obj(s["used"])["vcpu"]) != want || num(obj(s["limit"])["vcpu"]) != num(DefaultQuota["vcpu"]) || num(obj(s["remaining"])["vcpu"]) != num(DefaultQuota["vcpu"])-want {
			t.Fatalf("%s: %s", name, encoded(s))
		}
		if _, shared := obj(s["used"])["public_ports"]; shared {
			t.Fatalf("a per-tenant dimension is listed under a site: %s", encoded(s))
		}
	}
	if num(obj(obj(r["quota"])["used"])["vcpu"]) != 6 || obj(obj(r["quota"])["used"])["public_ports"] == nil {
		t.Fatalf("the totals stay: %s", encoded(r["quota"]))
	}
}
