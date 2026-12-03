package carrel

import (
	"reflect"
	"testing"
)

// The exit node's key, reported by the home site, gives each active private
// site its end of the tunnel: its owner's lab /24 and the jump host (#1182).
func TestAPrivateSiteGetsItsLabPeer(t *testing.T) {
	e, st, _, _ := privateStateFixture(t)
	e.P.Config.PublicAddress = "140.113.1.2"
	if _, ok := e.siteState(e.S.Desired(), st)["lab_peer"]; ok {
		t.Fatal("a lab peer before the exit node reported")
	}
	if got := e.siteState(e.S.Desired(), st)["site_prefix"]; got != st.Prefix || got != "10.1.0.0/16" {
		t.Fatal("the site prefix", got)
	}
	if _, ok := e.siteState(e.S.Desired(), e.P.home())["site_prefix"]; ok {
		t.Fatal("the lab state got a site prefix")
	}
	e.recordSiteHub(D{"sites": D{"public_key": keyA, "port": 31300}})
	peer := obj(e.siteState(e.S.Desired(), st)["lab_peer"])
	if peer["public_key"] != keyA || !reflect.DeepEqual(peer["allowed_ips"], []string{"10.200.1.0/24", "10.200.0.4/32"}) {
		t.Fatal(peer)
	}
	if peer["endpoint"] != "140.113.1.2:31300" {
		t.Fatal(peer["endpoint"])
	}
	if _, ok := e.siteState(e.S.Desired(), e.P.home())["lab_peer"]; ok {
		t.Fatal("the lab state got a lab peer")
	}
	// An error keeps the last key; no report drops it.
	e.recordSiteHub(D{"sites": D{"error": "CommandFailure: nft"}})
	if e.labPeer(st) == nil {
		t.Fatal("an error dropped the key")
	}
	e.recordSiteHub(D{})
	if e.labPeer(st) != nil {
		t.Fatal("the key outlived the star")
	}
}
