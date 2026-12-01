package carrel

import (
	"strings"
	"testing"
)

// site_revoke ends a private site: no active site, no peer at the exit
// node, no stored key, and every machine record kept (#1103).
func TestRevokingAPrivateSiteKeepsItsRecords(t *testing.T) {
	e, st, alice, _ := privateStateFixture(t)
	e.P.Backend = &recordingBackend{}
	e.P.recordSiteKey("s1-pve1", keyA)
	if len(e.sitePeers()) != 1 {
		t.Fatal("the fixture has no peer")
	}
	if f := attempt(func() { e.RevokeSite(D{"site": "nobody"}) }); f == nil || !strings.Contains(string(encoded(failureResult(f))), st.Name) {
		t.Fatal("an unknown site lists the sites", f)
	}
	preview := e.RevokeSite(D{"site": st.Name, "dry_run": true})
	if preview["machines_kept"] != 1 || preview["state"] != siteRevoked || len(e.P.privateSites(siteActive)) != 1 {
		t.Fatal("a preview changed the site", preview)
	}
	if f := attempt(func() { e.RevokeSite(D{"site": st.Name}) }); f == nil {
		t.Fatal("a revoke without confirm")
	}
	out := e.RevokeSite(D{"site": st.Name, "confirm": st.Name})
	if out["state"] != siteRevoked || out["state_before"] != siteActive {
		t.Fatal(out)
	}
	// Its agent is refused: no active site holds the node.
	if len(e.P.privateSites(siteActive)) != 0 || len(e.sitePeers()) != 0 || e.S.SiteGet(siteKeysKind, str(st.ID)) != nil {
		t.Fatal("the revoked site still has an active node, a peer or a key")
	}
	if m := e.S.Get("machines", "10110"); m == nil || integer(m["tenant_n"]) != alice {
		t.Fatal("the machine record went")
	}
	// A key reported after the revoke is not kept.
	e.P.recordSiteKey("s1-pve1", keyA)
	if e.S.SiteGet(siteKeysKind, str(st.ID)) != nil {
		t.Fatal("a revoked site's key was recorded")
	}
	if again := e.RevokeSite(D{"site": st.Name, "confirm": st.Name}); again["state_before"] != siteRevoked {
		t.Fatal(again)
	}
}

// A private machine is placed: carrel starts with one, on an active site or
// a revoked one (staging run, #568: it refused to start).
func TestAPrivateMachineIsNotUnplaced(t *testing.T) {
	e, st, _, _ := privateStateFixture(t)
	if got := UnplacedMachines(e.S, e.P.Config); len(got) != 0 {
		t.Fatal("unplaced", got)
	}
	must(e.S.PairedSiteState(st.ID, siteRevoked))
	if got := UnplacedMachines(e.S, e.P.Config); len(got) != 0 {
		t.Fatal("unplaced after a revoke", got)
	}
}

// A machine kept on a revoked site names the site instead of sending its
// owner to retry the infrastructure (#1198).
func TestRevokedSiteMachineNamesTheSite(t *testing.T) {
	e, st, _, _ := privateStateFixture(t)
	m := e.S.Get("machines", "10110")
	must(e.S.PairedSiteState(st.ID, siteRevoked))
	f := attempt(func() { e.P.nodeOf(m) })
	if f == nil {
		t.Fatal("no failure")
	}
	got := obj(failureResult(f)["error"])
	if got["site"] != st.Name || got["recovery"] == "retry_infrastructure" || !strings.Contains(str(got["message"]), "revoked") {
		t.Fatal(got)
	}
}
