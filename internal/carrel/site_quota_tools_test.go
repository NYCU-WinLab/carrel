package carrel

import (
	"context"
	"strings"
	"testing"
	"time"
)

func siteQuotaTools(t *testing.T) (*Platform, *App) {
	t.Helper()
	p, _, _ := nodeFixture(t)
	twoSites(p)
	node := addPrivateSite(t, p, "alice", "pve1")
	p.Store.Put("machines", 10300, 1, D{"vmid": 10300, "name": "m0", "node": node, "cpu": 4, "memory_mb": 1024, "disk_gb": 10})
	return p, NewApp(p, nil)
}

func admin(p *Platform, app *App, tool string, a D) D {
	return app.Call(context.Background(), tool, a, person("alice", true))
}

func siteVCPU(p *Platform, site string) float64 {
	e := &Execution{P: p, S: p.Store}
	return num(e.siteLimits(p.Store.TenantN(1), site)["vcpu"])
}

func TestQuotaSetNamesASite(t *testing.T) {
	p, app := siteQuotaTools(t)
	r := admin(p, app, "quota_set", D{"tenant": "alice", "dimension": "vcpu", "amount": 6, "site": "alice"})
	assertOK(t, r)
	if siteVCPU(p, "alice") != 6 || siteVCPU(p, "b09") != num(DefaultQuota["vcpu"]) {
		t.Fatalf("only the named site changes: alice=%v b09=%v", siteVCPU(p, "alice"), siteVCPU(p, "b09"))
	}
	if num(obj(p.Store.TenantN(1)["quota"])["vcpu"]) != num(DefaultQuota["vcpu"]) {
		t.Fatal("the tenant limit must not change")
	}
	if num(obj(obj(r["quota_after"])["limit"])["vcpu"]) != 6 {
		t.Fatalf("answer shows the site: %s", encoded(r))
	}
	dry := admin(p, app, "quota_set", D{"tenant": "alice", "dimension": "vcpu", "amount": 9, "site": "alice", "dry_run": true})
	assertOK(t, dry)
	if siteVCPU(p, "alice") != 6 || num(obj(obj(dry["quota_after"])["limit"])["vcpu"]) != 9 {
		t.Fatalf("a dry run writes nothing and previews the site: %s", encoded(dry))
	}
}

func TestQuotaSetSiteRefusals(t *testing.T) {
	p, app := siteQuotaTools(t)
	below := admin(p, app, "quota_set", D{"tenant": "alice", "dimension": "vcpu", "amount": 3, "site": "alice"})
	if failure(below)["code"] != "conflict" {
		t.Fatalf("below the site's usage of 4: %s", encoded(below))
	}
	for _, a := range []D{
		{"dimension": "vcpu", "amount": 6, "site": "b09"}, // a lab site: the lab sites share one quota
		{"dimension": "vcpu", "amount": 6, "site": "nowhere"},
		{"dimension": "machines", "amount": 6, "site": "alice"},
	} {
		r := admin(p, app, "quota_set", merge(a, D{"tenant": "alice"}))
		if failure(r)["code"] != "invalid" {
			t.Fatalf("%v: %s", a, encoded(r))
		}
	}
	if num(obj(p.Store.TenantN(1)["quota"])["machines"]) != num(DefaultQuota["machines"]) {
		t.Fatal("a refused call changed the tenant")
	}
}

func TestQuotaRequestForASiteIsApprovedAndExpires(t *testing.T) {
	p, app := siteQuotaTools(t)
	ctx := context.Background()
	args := D{"dimension": "vcpu", "amount": 24, "reason": "gpu work", "site": "alice", "idempotency_key": "site-quota-1", "until": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	dry := app.Call(ctx, "quota_request", merge(args, D{"dry_run": true}), person("alice", false))
	assertOK(t, dry)
	if num(dry["current_limit"]) != num(DefaultQuota["vcpu"]) {
		t.Fatalf("a dry run reports the site limit: %s", encoded(dry))
	}
	low := app.Call(ctx, "quota_request", merge(args, D{"amount": 8}), person("alice", false))
	if failure(low)["code"] != "invalid" {
		t.Fatalf("not above the site limit: %s", encoded(low))
	}
	bad := app.Call(ctx, "quota_request", merge(args, D{"dimension": "machines"}), person("alice", false))
	if failure(bad)["code"] != "invalid" {
		t.Fatalf("a per-tenant dimension has no site: %s", encoded(bad))
	}
	filed := app.Call(ctx, "quota_request", args, person("alice", false))
	assertOK(t, filed)
	id := str(obj(filed["request"])["id"])
	if obj(filed["request"])["site"] != "alice" {
		t.Fatalf("the request names its site: %s", encoded(filed))
	}
	assertOK(t, admin(p, app, "request_approve", D{"id": id, "dry_run": true}))
	if siteVCPU(p, "alice") != num(DefaultQuota["vcpu"]) {
		t.Fatal("a dry run approved")
	}
	assertOK(t, admin(p, app, "request_approve", D{"id": id}))
	if siteVCPU(p, "alice") != 24 || siteVCPU(p, "b09") != num(DefaultQuota["vcpu"]) || num(obj(p.Store.TenantN(1)["quota"])["vcpu"]) != num(DefaultQuota["vcpu"]) {
		t.Fatalf("only the site grows: alice=%v b09=%v", siteVCPU(p, "alice"), siteVCPU(p, "b09"))
	}
	if r := admin(p, app, "quota_set", D{"tenant": "alice", "dimension": "vcpu", "amount": 30, "site": "alice"}); failure(r)["code"] != "conflict" {
		t.Fatalf("an expiring grant controls the site dimension: %s", encoded(r))
	}
	assertOK(t, admin(p, app, "quota_set", D{"tenant": "alice", "dimension": "vcpu", "amount": 30}))
	r := p.Store.Get("requests", id)
	r["until"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	p.Store.Put("requests", id, 1, r)
	p.execution(ctx).ExpireGrants()
	if siteVCPU(p, "alice") != 30 || siteVCPU(p, "b09") != 30 || p.Store.Get("requests", id)["status"] != "expired" {
		t.Fatalf("expiry drops the site grant: alice=%v b09=%v", siteVCPU(p, "alice"), siteVCPU(p, "b09"))
	}
	if _, kept := p.Store.Get(SiteQuotaKind, siteQuotaID(1, "alice"))["vcpu"]; kept {
		t.Fatal("a site with no override of its own follows the tenant again")
	}
}

// addPrivateSite adds an active private site of tenant alice (n=1) with one node.
func addPrivateSite(t *testing.T, p *Platform, name, node string) string {
	t.Helper()
	id, err := p.Store.PairedSiteAdd(siteKindPrivate, 1, name, privatePrefix(1), []NodeConfig{{Name: node}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Store.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	for _, v := range p.privateSites(siteActive) {
		if v.Name == name {
			return v.Nodes[0].Name
		}
	}
	t.Fatal("private site not listed")
	return ""
}

// TestQuotaSiteRefusesAnotherTenantsPrivateSite: a private site of another
// tenant answers like a name that is no site, so a member cannot find out
// other tenants' private site names, and no dead override row is written.
func TestQuotaSiteRefusesAnotherTenantsPrivateSite(t *testing.T) {
	p, app := siteQuotaTools(t)
	ctx := context.Background()
	bob := person("bob", false)
	assertOK(t, app.Call(ctx, "whoami", D{}, bob))
	bobN := integer(find(p.Store.Tenants(), func(t D) bool { return t["slug"] == "bob" })["n"])
	messages := []string{}
	for _, site := range []string{"alice", "nowhere"} {
		r := app.Call(ctx, "quota_request", D{"dimension": "vcpu", "amount": 24, "reason": "probe", "site": site, "dry_run": true}, bob)
		if failure(r)["code"] != "invalid" {
			t.Fatalf("bob names %s: %s", site, encoded(r))
		}
		messages = append(messages, strings.Replace(str(failure(r)["message"]), site, "X", 1))
		if r := admin(p, app, "quota_set", D{"tenant": "bob", "dimension": "vcpu", "amount": 6, "site": site}); failure(r)["code"] != "invalid" {
			t.Fatalf("quota_set for bob on %s: %s", site, encoded(r))
		}
	}
	if messages[0] != messages[1] {
		t.Fatalf("another tenant's private site must read as unknown: %q vs %q", messages[0], messages[1])
	}
	if row := p.Store.Get(SiteQuotaKind, siteQuotaID(bobN, "alice")); len(row) != 0 {
		t.Fatalf("no override row for bob on alice's site: %s", encoded(row))
	}
	// A request filed before the check is refused at approval too.
	p.Store.Put("requests", "req-foreign", bobN, D{"id": "req-foreign", "kind": "quota", "status": "pending", "tenant": "bob", "dimension": "vcpu", "amount": 24, "site": "alice"})
	if r := admin(p, app, "request_approve", D{"id": "req-foreign"}); failure(r)["code"] != "invalid" {
		t.Fatalf("approval of a foreign private site: %s", encoded(r))
	}
}
