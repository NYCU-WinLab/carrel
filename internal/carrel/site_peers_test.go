package carrel

import (
	"strings"
	"testing"
)

const (
	keyA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	keyB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
)

// The exit node gets a peer for each active private site whose agent
// reported its key; a pending, revoked or keyless site gets none (#1108).
func TestTheExitNodeGetsOnePeerPerLiveSite(t *testing.T) {
	e, st, alice, bob := privateStateFixture(t)
	p := e.P
	if got := e.sitePeers(); len(got) != 0 {
		t.Fatal("a site with no key got a peer", got)
	}
	p.recordSiteKey("s1-pve1", "not a key")
	p.recordSiteKey("pve1", keyA) // a lab node has no site key
	if got := e.sitePeers(); len(got) != 0 {
		t.Fatal(got)
	}
	p.recordSiteKey("s1-pve1", keyA)
	got := e.sitePeers()
	if len(got) != 1 || got[0]["public_key"] != keyA || got[0]["site"] != 1 ||
		got[0]["prefix"] != strings.TrimSuffix(privateTenantPrefix(st.Prefix, alice), "") || got[0]["owner_lab_prefix"] != "10.200.1.0/24" {
		t.Fatal(got)
	}
	// Bob's pending site cannot take alice's key, and has no peer.
	id, err := e.S.PairedSiteAdd(siteKindPrivate, bob, "bob", privatePrefix(2), []NodeConfig{{Name: "pve9"}})
	if err != nil {
		t.Fatal(err)
	}
	p.recordSiteKey("s"+str(id)+"-pve9", keyB)
	if len(e.sitePeers()) != 1 {
		t.Fatal("a pending site got a peer")
	}
	if err := e.S.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	p.recordSiteKey("s"+str(id)+"-pve9", keyA)
	if len(e.sitePeers()) != 1 {
		t.Fatal("2 sites share a key")
	}
	p.recordSiteKey("s"+str(id)+"-pve9", keyB)
	if len(e.sitePeers()) != 2 {
		t.Fatal(e.sitePeers())
	}
	// Revoked: its peer is gone.
	if err := e.S.PairedSiteState(st.ID, siteRevoked); err != nil {
		t.Fatal(err)
	}
	if got := e.sitePeers(); len(got) != 1 || got[0]["public_key"] != keyB {
		t.Fatal(got)
	}
}

// Reconcile sends the peers in the lab state, and never to the private site.
func TestReconcileSendsSitePeersToTheLab(t *testing.T) {
	e, _, _, _ := privateStateFixture(t)
	livePrivateAgent(e)
	e.P.recordSiteKey("s1-pve1", keyA)
	b := &recordingBackend{}
	e.P.Backend = b
	_ = attempt(func() { e.Reconcile() })
	lab := b.sent["x"]
	if len(lab) == 0 || len(dicts(obj(lab[0]["state"])["site_peers"])) != 1 {
		t.Fatal("the lab state lacks the peer")
	}
	for _, r := range b.sent["s1-pve1"] {
		if _, ok := obj(r["state"])["site_peers"]; ok {
			t.Fatal("the private site got the peers")
		}
	}
}

// The private sites' tunnel port is never a special port grant: a DNAT
// there would take the exit node's site traffic (PLAN 8.4).
func TestTheSiteTunnelPortIsNeverGranted(t *testing.T) {
	if !neverGranted(sitePort) || neverGranted(sitePort+1) || neverGranted(sitePort-1) {
		t.Fatal("31300 must be reserved, its neighbours not")
	}
}
