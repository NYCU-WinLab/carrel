package carrel

import (
	"strings"
	"testing"
)

// A machine on a private site takes its address from the site's pool,
// 10.O.N.host, and gets no SSH port on the lab's address (#1098).
func TestAPrivateMachineTakesThePoolAddress(t *testing.T) {
	e, st, alice, _ := privateStateFixture(t)
	tenant := find(e.S.Tenants(), func(t D) bool { return integer(t["n"]) == alice })
	m, grant := e.AllocateMachine(tenant, D{"name": "box", "node": "s1-pve1"})
	want := strings.TrimSuffix(privateTenantPrefix(st.Prefix, alice), "0/24")
	if !strings.HasPrefix(str(m["ip"]), want) || grant.ID != "" {
		t.Fatal(m["ip"], grant)
	}
	for _, g := range e.S.Objects("ports", alice) {
		if integer(g["vmid"]) == integer(m["vmid"]) {
			t.Fatal("a private machine got a port", g)
		}
	}
	if got := machineAddress(site{Name: "lab"}, 7, 12); got != "10.200.7.12" {
		t.Fatal(got)
	}
	if f := attempt(func() { machineAddress(site{Kind: siteKindPrivate, Prefix: "bad"}, 7, 12) }); f == nil {
		t.Fatal("a site with no pool got an address")
	}
}
