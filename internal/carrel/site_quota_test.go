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
