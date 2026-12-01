package carrel

import (
	"strings"
	"testing"
)

// The owner can place on its own active private site; nobody else can, and
// a call with no tenant sees the lab only (#1098).
func TestOnlyTheOwnerCanUseItsPrivateSite(t *testing.T) {
	e, st, alice, bob := privateStateFixture(t)
	tenant := func(n int) D { return find(e.S.Tenants(), func(t D) bool { return integer(t["n"]) == n }) }
	names := func(sites []site) string {
		out := []string{}
		for _, s := range sites {
			out = append(out, s.Name)
		}
		return strings.Join(out, ",")
	}
	lab := e.P.home().Name
	if got := names(e.usableSites(tenant(alice))); got != lab+","+st.Name {
		t.Fatal("alice", got)
	}
	if got := names(e.usableSites(tenant(bob))); got != lab {
		t.Fatal("bob", got)
	}
	if got := names(e.usableSites(nil)); got != lab {
		t.Fatal("no tenant", got)
	}
	// With 2 sites, alice names one; bob cannot name hers.
	if f := attempt(func() { e.siteFor(tenant(alice), D{}) }); f == nil {
		t.Fatal("alice placed without naming a site")
	}
	if got := e.siteFor(tenant(alice), D{"site": st.Name}); got.Name != st.Name {
		t.Fatal(got.Name)
	}
	if f := attempt(func() { e.siteFor(tenant(bob), D{"site": st.Name}) }); f == nil {
		t.Fatal("bob placed on alice's site")
	}
	// A retry keeps the private site it chose, for its owner only.
	e.Op = D{"id": "op1", "site": st.Name}
	if got := e.siteFor(tenant(alice), D{}); got.Name != st.Name {
		t.Fatal("retry", got.Name)
	}
	if f := attempt(func() { e.siteFor(tenant(bob), D{}) }); f == nil {
		t.Fatal("bob's retry took alice's site")
	}
	// Revoked: the site is no longer usable, and a retry is refused.
	if err := e.S.PairedSiteState(st.ID, siteRevoked); err != nil {
		t.Fatal(err)
	}
	if f := attempt(func() { e.siteFor(tenant(alice), D{}) }); f == nil {
		t.Fatal("a retry used a revoked site")
	}
}

// No public entry leads to a private machine yet.
func TestAPrivateMachineIsNotPublished(t *testing.T) {
	e, _, alice, _ := privateStateFixture(t)
	if f := attempt(func() { e.refusePrivateEntry(e.S.Get("machines", "10110")) }); f == nil {
		t.Fatal("a private machine was published")
	}
	if f := attempt(func() { e.refusePrivateEntry(e.S.Get("machines", "10111")) }); f != nil {
		t.Fatal("a lab machine was refused", f)
	}
	tenant := find(e.S.Tenants(), func(t D) bool { return integer(t["n"]) == alice })
	for _, a := range []D{{"machine": "home", "port": 80}, {"machine": "home", "port": 22, "dry_run": true}} {
		f := attempt(func() { e.portOpen(a, tenant) })
		if f == nil || !strings.Contains(string(encoded(f)), "private site") {
			t.Fatal("port_open on a private machine", f)
		}
	}
}
