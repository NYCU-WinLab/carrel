package carrel

import "testing"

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
