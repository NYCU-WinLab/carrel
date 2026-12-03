package carrel

import "testing"

// A machine on an active private site is found on its node and its site; on
// a revoked site it keeps its site but has no node. It never falls back to
// the lab's first site (#1098).
func TestAPrivateMachineIsFoundOnItsOwnSite(t *testing.T) {
	e, st, alice, bob := privateStateFixture(t)
	m := e.S.Get("machines", "10110")
	if n, ok := e.P.lookupNode(m); !ok || n.Name != "s1-pve1" || n.Target != "s1-pve1" {
		t.Fatal("node", n, ok)
	}
	if got := e.P.siteOf(m); got.Name != st.Name || got.Kind != siteKindPrivate {
		t.Fatal("site", got.Name)
	}
	// Another tenant's row naming that node finds nothing.
	if _, ok := e.P.lookupNode(D{"node": "s1-pve1", "tenant_n": bob}); ok {
		t.Fatal("bob's row reached alice's node")
	}
	if err := e.S.PairedSiteState(st.ID, siteRevoked); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.P.lookupNode(m); ok {
		t.Fatal("a revoked site's node is still found")
	}
	if got := e.P.siteOf(m); got.Name != st.Name {
		t.Fatal("a revoked site's machine fell back to", got.Name)
	}
	if f := attempt(func() { e.P.nodeOf(m) }); f == nil {
		t.Fatal("nodeOf found a revoked site's node")
	}
	_ = alice
}

// A private site offers none of the site features yet, and a platform power
// job leaves its machines alone.
func TestAPrivateSiteHasNoFeaturesAndNoPlatformPower(t *testing.T) {
	e, st, _, _ := privateStateFixture(t)
	for _, f := range features {
		if f.reason(e.P, st) == "" {
			t.Fatal("a private site offers", f.name)
		}
	}
	if f := attempt(func() { e.P.requireAt("machine_freeze", st) }); f == nil {
		t.Fatal("freeze was allowed on a private site")
	}
	targets, _ := e.platformTargets("stop")
	for _, c := range targets {
		if integer(c.m["vmid"]) == 10110 {
			t.Fatal("platform power took a private machine")
		}
	}
}
