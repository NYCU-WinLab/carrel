package carrel

import (
	"strings"
	"sync/atomic"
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

// An owner can remove a machine kept on a revoked site: the record goes and
// the quota returns without a call to the node (#1201).
func TestDeleteMachineKeptOnRevokedSite(t *testing.T) {
	e, st, alice, _ := privateStateFixture(t)
	backend := &recordingBackend{}
	e.P.Backend = backend
	e.P.Hub = NewAgentHub()
	e.P.gateway = newGatewaySender(func(gatewaySync) error { return nil }, &atomic.Value{})
	must(e.S.PairedSiteState(st.ID, siteRevoked))
	tenant := D{"n": alice}
	args := D{"machine": "home", "confirm": "home"}
	dry := e.MachineAction("machine_delete", merge(args, D{"dry_run": true}), tenant)
	if dry["dry_run"] != true || e.S.Get("machines", "10110") == nil {
		t.Fatal("dry run", dry)
	}
	out := e.MachineAction("machine_delete", args, tenant)
	if e.S.Get("machines", "10110") != nil {
		t.Fatal("the record stayed", out)
	}
	for target, sent := range backend.sent {
		for _, r := range sent {
			if r["op"] == "action" {
				t.Fatal("the node was called", target, r)
			}
		}
	}
	deleted := obj(out["deleted"])
	if deleted["guest_kept"] != true || deleted["site"] != st.Name || len(dicts(out["warnings"])) != 1 {
		t.Fatal(out)
	}
}

// A control plane restored from the nightly archive holds every private site
// until an admin lifts it (#1237): the archive may show one active that was
// revoked after it.
func TestARestoreHoldsPrivateSitesUntilReleased(t *testing.T) {
	e, st, _, _ := privateStateFixture(t)
	e.P.Backend = &recordingBackend{}
	e.P.recordSiteKey("s1-pve1", keyA)
	e.S.SitePut(restoreHoldKind, restoreHoldID, D{"at": now()})
	e.P.loadRestoreHold()
	if len(e.P.privateSites(siteActive)) != 0 || len(e.sitePeers()) != 0 || len(e.P.routedNodes()) != len(e.P.nodeConfigs()) {
		t.Fatal("a held site still has a peer or a route")
	}
	// A member's call names the hold, not a missing node (#1246).
	home := e.S.Get("machines", "10110")
	if f := attempt(func() { e.P.nodeOf(home) }); obj(failureResult(f)["error"])["site_state"] != siteHeld {
		t.Fatalf("a held site's machine: %v", f)
	}
	if got := e.P.privateSiteState(st); got != siteHeld {
		t.Fatalf("site state %s", got)
	}
	// site_revoke still finds it.
	if len(e.P.privateSites(sitePending, siteActive, siteRevoked)) != 1 {
		t.Fatal("a held site is hidden from site_revoke")
	}
	hold, ok := e.P.releaseRestoreHold()
	// The row stays until the release is confirmed; a second release finds it.
	if !ok || e.S.SiteGet(restoreHoldKind, restoreHoldID) == nil || !e.P.restoreHeld() {
		t.Fatal("the hold did not lift, or its row went before a confirmed pass")
	}
	// A reconcile that fails puts the same hold back.
	e.P.reapplyRestoreHold(hold)
	if len(e.P.privateSites(siteActive)) != 0 || e.S.SiteGet(restoreHoldKind, restoreHoldID)["at"] != hold["at"] {
		t.Fatal("the hold did not come back as it was")
	}
	e.P.releaseRestoreHold()
	e.P.commitRestoreRelease()
	if _, again := e.P.releaseRestoreHold(); again || e.P.restoreHeld() {
		t.Fatal("a confirmed release left the hold")
	}
	if len(e.P.privateSites(siteActive)) != 1 || len(e.sitePeers()) != 1 || e.P.privateSiteState(st) != siteActive {
		t.Fatal("the released site has no peer")
	}
}

// A failed operation on a private site's machine names that site, not the
// lab's home site (#1198). One with no machine names the home site.
func TestAFailedOperationNamesItsMachinesSite(t *testing.T) {
	e, st, _, _ := privateStateFixture(t)
	o := &Operations{p: e.P}
	failed := Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "message": "down"}}}
	e.Op = D{"id": "op-1198", "machine_target": D{"vmid": 10110}}
	if got := obj(e.P.failureResultAt(failed, o.operationSite(e))["error"])["site"]; got != st.Name {
		t.Fatalf("site %v, want %s", got, st.Name)
	}
	e.Op = D{"id": "op-1198b"}
	if got := obj(e.P.failureResultAt(failed, o.operationSite(e))["error"])["site"]; got != e.P.home().Name {
		t.Fatalf("site %v, want the home site", got)
	}
}

// A binding keeps the site it was made on, and a reused VMID does not lend
// its replacement's site to a retried operation (#1302).
func TestAFailureSiteSurvivesVMIDReuse(t *testing.T) {
	e, st, _, _ := privateStateFixture(t)
	o := &Operations{p: e.P}
	e.Op = D{"id": "op-1302", "machine_target": D{"vmid": 10110}, "machine_site": "lab-old"}
	if got := o.operationSite(e); got != "lab-old" {
		t.Fatalf("site %v, want the saved site", got)
	}
	live := e.S.Get("machines", "10110")
	e.Op = D{"id": "op-1302b", "machine_target": D{"vmid": 10110, "identity": []any{"other", "other", "other"}}}
	if got := o.operationSite(e); got == st.Name {
		t.Fatalf("site %v came from a different allocation", got)
	}
	e.Op = D{"id": "op-1302c", "machine_target": D{"vmid": 10110, "identity": machineIdentity(live)}}
	if got := o.operationSite(e); got != st.Name {
		t.Fatalf("site %v, want %s", got, st.Name)
	}
}
