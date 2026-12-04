package carrel

import (
	"context"
	"strings"
	"testing"
)

func TestSiteOpenTo(t *testing.T) {
	p, _ := fixture(t)
	e := &Execution{P: p, S: p.Store}
	put := func(site string, rule D) { p.Store.SitePut(siteAccessKind, site, rule) }
	put("lim", D{"mode": "limited", "tenants": []int{3}, "groups": []string{"lab-member/master", "proj-*"}})
	put("req", D{"mode": "request", "tenants": []int{3}})
	put("opn", D{"mode": "open", "tenants": []int{3}})
	put("bad", D{"mode": "bogus"})
	put("none", D{"mode": "limited"})
	tenant := func(n int, groups ...any) D { return D{"n": n, "groups": groups} }
	for _, c := range []struct {
		name, site string
		tenant     D
		want       bool
	}{
		{"no row is open", "missing", tenant(9), true},
		{"open ignores the list", "opn", tenant(9), true},
		{"unknown mode is open", "bad", tenant(9), true},
		{"limited listed tenant", "lim", tenant(3), true},
		{"limited other tenant", "lim", tenant(4), false},
		{"limited group match", "lim", tenant(4, "/lab-member/master"), true},
		{"limited pattern match", "lim", tenant(4, "proj-x"), true},
		{"limited star stays in one segment", "lim", tenant(4, "lab-member/master/x"), false},
		{"limited no group", "lim", tenant(4, "other"), false},
		{"limited with no list", "none", tenant(3), false},
		{"request listed tenant", "req", tenant(3), true},
		{"request other tenant", "req", tenant(4, "/lab-member/master"), false},
	} {
		if got := e.siteOpenTo(c.site, c.tenant); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if r := e.siteAccessOf("missing"); r.Mode != siteOpen || r.Site != "missing" {
		t.Errorf("default rule: %+v", r)
	}
}

// usableSites applies the access rule (#1409): a limited site is kept only
// for a listed tenant, a call with no tenant sees open sites only, and a
// site with no rule stays open.
func TestUsableSitesAppliesAccess(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	e := &Execution{P: p, S: p.Store}
	names := func(t D) []string {
		out := []string{}
		for _, s := range e.usableSites(t) {
			out = append(out, s.Name)
		}
		return out
	}
	if got := names(D{"n": 1}); !equal(got, []string{"b09", "gpu"}) {
		t.Fatalf("no rules: %v", got)
	}
	p.Store.SitePut(siteAccessKind, "gpu", D{"mode": "limited", "tenants": []int{2}})
	if got := names(D{"n": 1}); !equal(got, []string{"b09"}) {
		t.Fatalf("unlisted tenant: %v", got)
	}
	if got := names(D{"n": 2}); !equal(got, []string{"b09", "gpu"}) {
		t.Fatalf("listed tenant: %v", got)
	}
	if got := names(nil); !equal(got, []string{"b09"}) {
		t.Fatalf("no tenant: %v", got)
	}
	// An unlisted tenant cannot place on the limited site, and the refusal
	// lists only usable sites.
	r := failureResult(recoverValue(func() { e.siteFor(D{"n": 1}, D{"site": "gpu"}) }))
	f := obj(r["error"])
	if f["code"] != "invalid" || !equal(f["sites"], []string{"b09"}) {
		t.Fatal(string(encoded(r)))
	}
	if s := e.siteFor(D{"n": 2}, D{"site": "gpu"}); s.Name != "gpu" {
		t.Fatalf("listed tenant: %v", s.Name)
	}
	// An operation that already chose the site keeps it.
	e.Op = D{"site": "gpu"}
	if s := e.siteFor(D{"n": 1}, D{}); s.Name != "gpu" {
		t.Fatalf("op site: %v", s.Name)
	}
}

func siteRequestApp(t *testing.T) (*Platform, *App) {
	t.Helper()
	p, _, _ := nodeFixture(t)
	twoSites(p)
	return p, NewApp(p, nil)
}

func usable(p *Platform, n int) []string {
	e := &Execution{P: p, S: p.Store}
	out := []string{}
	for _, s := range e.usableSites(p.Store.TenantN(n)) {
		out = append(out, s.Name)
	}
	return out
}

// site_access_set writes the rule, a dry run writes nothing, a list left out
// stays, and a member cannot call it (#1417).
func TestSiteAccessSet(t *testing.T) {
	p, app := siteRequestApp(t)
	ctx := context.Background()
	args := D{"site": "gpu", "mode": "limited", "tenants": []any{"alice"}}
	assertCode(t, app.Call(ctx, "site_access_set", args, person("alice", false)), "forbidden")
	assertOK(t, app.Call(ctx, "site_access_set", merge(args, D{"dry_run": true}), person("alice", true)))
	if p.Store.SiteGet(siteAccessKind, "gpu") != nil {
		t.Fatal("a dry run wrote the rule")
	}
	assertOK(t, app.Call(ctx, "site_access_set", args, person("alice", true)))
	e := &Execution{P: p, S: p.Store}
	if r := e.siteAccessOf("gpu"); r.Mode != siteLimited || !equal(r.Tenants, []int{1}) || len(r.Groups) != 0 {
		t.Fatalf("rule: %+v", r)
	}
	assertOK(t, app.Call(ctx, "site_access_set", D{"site": "gpu", "mode": "request"}, person("alice", true)))
	if r := e.siteAccessOf("gpu"); r.Mode != siteRequest || !equal(r.Tenants, []int{1}) {
		t.Fatalf("a list left out stays: %+v", r)
	}
	assertOK(t, app.Call(ctx, "site_access_set", D{"site": "gpu", "mode": "request", "tenants": []any{}}, person("alice", true)))
	if r := e.siteAccessOf("gpu"); len(r.Tenants) != 0 {
		t.Fatalf("an empty list clears: %+v", r)
	}
	assertCode(t, app.Call(ctx, "site_access_set", D{"site": "nope", "mode": "open"}, person("alice", true)), "invalid")
	assertCode(t, app.Call(ctx, "site_access_set", D{"site": "gpu", "mode": "limited", "tenants": []any{"ghost"}}, person("alice", true)), "not_found")
}

// A group rule would match nobody, because tenant records carry no groups,
// so site_access_set refuses a non-empty groups list and keeps the stored
// rule; an empty list still clears stored groups (#1417 review).
func TestSiteAccessSetRefusesGroups(t *testing.T) {
	p, app := siteRequestApp(t)
	ctx := context.Background()
	admin := person("alice", true)
	assertCode(t, app.Call(ctx, "site_access_set", D{"site": "gpu", "mode": "limited", "groups": []any{"/lab/*"}}, admin), "invalid")
	assertCode(t, app.Call(ctx, "site_access_set", D{"site": "gpu", "mode": "limited", "groups": []any{"/lab/*"}, "dry_run": true}, admin), "invalid")
	if p.Store.SiteGet(siteAccessKind, "gpu") != nil {
		t.Fatal("a refused group rule was written")
	}
	p.Store.SitePut(siteAccessKind, "gpu", D{"mode": "limited", "tenants": []int{1}, "groups": []string{"lab/*"}})
	assertOK(t, app.Call(ctx, "site_access_set", D{"site": "gpu", "mode": "limited", "groups": []any{}}, admin))
	e := &Execution{P: p, S: p.Store}
	if r := e.siteAccessOf("gpu"); len(r.Groups) != 0 || !equal(r.Tenants, []int{1}) {
		t.Fatalf("an empty groups list clears only the groups: %+v", r)
	}
}

// Approving a site request adds the tenant to the rule; rejecting does not;
// a dry run decides nothing.
func TestSiteRequestApproveAndReject(t *testing.T) {
	p, app := siteRequestApp(t)
	ctx := context.Background()
	alice := person("alice", false)
	args := D{"site": "gpu", "reason": "gpu work"}
	assertCode(t, app.Call(ctx, "site_request", args, alice), "conflict") // open site
	p.Store.SitePut(siteAccessKind, "gpu", D{"mode": "request"})
	if got := usable(p, 1); !equal(got, []string{"b09"}) {
		t.Fatalf("before: %v", got)
	}
	assertCode(t, app.Call(ctx, "site_request", merge(args, D{"site": "nope"}), alice), "invalid")
	assertOK(t, app.Call(ctx, "site_request", merge(args, D{"dry_run": true}), alice))
	if len(p.Store.Objects("requests")) != 0 {
		t.Fatal("a dry run filed a request")
	}
	first := app.Call(ctx, "site_request", args, alice)
	assertOK(t, first)
	id := str(obj(first["request"])["id"])
	assertCode(t, app.Call(ctx, "site_request", args, alice), "conflict") // pending already
	assertOK(t, app.Call(ctx, "request_approve", D{"id": id, "dry_run": true}, person("root", true)))
	if got := usable(p, 1); !equal(got, []string{"b09"}) {
		t.Fatalf("a dry run granted: %v", got)
	}
	assertOK(t, app.Call(ctx, "request_reject", D{"id": id}, person("root", true)))
	if got := usable(p, 1); !equal(got, []string{"b09"}) || p.Store.Get("requests", id)["status"] != "rejected" {
		t.Fatalf("a rejection granted or did not mark: %v", got)
	}
	second := app.Call(ctx, "site_request", args, alice)
	assertOK(t, second)
	id = str(obj(second["request"])["id"])
	assertCode(t, app.Call(ctx, "request_approve", D{"id": id}, alice), "forbidden")
	assertOK(t, app.Call(ctx, "request_approve", D{"id": id}, person("root", true)))
	if got := usable(p, 1); !equal(got, []string{"b09", "gpu"}) || p.Store.Get("requests", id)["status"] != "approved" {
		t.Fatalf("approval: %v", got)
	}
	if got := usable(p, 2); len(p.Store.Tenants()) > 1 && !equal(got, []string{"b09"}) {
		t.Fatalf("another tenant gained the site: %v", got)
	}
	assertCode(t, app.Call(ctx, "site_request", args, alice), "conflict") // already usable
	// A limited site takes no request.
	p.Store.SitePut(siteAccessKind, "gpu", D{"mode": "limited"})
	assertCode(t, app.Call(ctx, "site_request", args, alice), "forbidden")
}

func TestCatalogSitesShowAccess(t *testing.T) {
	p, _ := fixture(t)
	p.Config.Nodes = nil
	p.Config.Sites = []SiteConfig{
		{Name: "b09", Nodes: []NodeConfig{{Name: "n1", Target: "t1"}}},
		{Name: "gpu", Nodes: []NodeConfig{{Name: "n2", Target: "t2"}}},
		{Name: "lab2", Nodes: []NodeConfig{{Name: "n3", Target: "t3"}}},
	}
	e := &Execution{P: p, S: p.Store}
	access := func(list []D, name string) D {
		for _, s := range list {
			if s["name"] == name {
				return obj(s["access"])
			}
		}
		t.Fatal("no site", name)
		return nil
	}
	if a := access(e.catalogSites(D{"n": 1}), "b09"); a["mode"] != "open" || a["usable"] != true {
		t.Fatal(a)
	}
	p.Store.SitePut(siteAccessKind, "gpu", D{"mode": "limited", "tenants": []int{2}, "groups": []string{"secret-*"}})
	p.Store.SitePut(siteAccessKind, "lab2", D{"mode": "request", "tenants": []int{2}})
	list := e.catalogSites(D{"n": 1})
	if a := access(list, "gpu"); a["mode"] != "limited" || a["usable"] != false || a["request_with"] != nil {
		t.Fatal(a)
	}
	if a := access(list, "lab2"); a["mode"] != "request" || a["usable"] != false || a["request_with"] != "site_request" || a["kind"] != "site" {
		t.Fatal(a)
	}
	if s := string(encoded(list)); strings.Contains(s, "secret-") {
		t.Fatal("rule leaked", s)
	}
	if a := access(e.catalogSites(D{"n": 2}), "lab2"); a["usable"] != true || a["request_with"] != nil {
		t.Fatal(a)
	}
	if a := access(e.catalogSites(nil), "gpu"); a["usable"] != false {
		t.Fatal(a)
	}
	if a := access(e.catalogSites(nil), "b09"); a["usable"] != true {
		t.Fatal(a)
	}
}
