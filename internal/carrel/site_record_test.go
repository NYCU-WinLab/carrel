package carrel

import (
	"context"
	"strings"
	"testing"
)

// A port and a domain record the site of the machine they point at; the home
// site writes no value, and a row from before reads as the home site (#1411).
func TestPublicationsRecordTheMachinesSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	p.Store.Put("machines", 10100, 1, D{"vmid": 10100, "tenant_n": 1, "name": "home", "node": "carrel01", "ip": "10.200.1.10", "state": "running"})
	p.Store.Put("machines", 10101, 1, D{"vmid": 10101, "tenant_n": 1, "name": "far", "node": "carrel03", "ip": "10.200.1.11", "state": "running"})
	e := p.execution(context.Background())
	tenant := D{"n": 1}
	if got := e.targetSite(tenant, 10100, vipRecord{}); got != "" {
		t.Fatalf("home machine records %q", got)
	}
	if got := e.targetSite(tenant, 10101, vipRecord{}); got != "gpu" {
		t.Fatalf("gpu machine records %q", got)
	}
	if got := e.targetSite(tenant, 10101, vipRecord{ID: "v", VMIDs: []int{10101}}); got != "gpu" {
		t.Fatalf("a virtual address takes its holder's site, got %q", got)
	}
	if got := e.targetSite(tenant, 0, vipRecord{}); got != "" {
		t.Fatalf("a service has no machine, got %q", got)
	}
	if got := p.recordSite(portGrant{}.Site); got != "b09" {
		t.Fatalf("an old row reads as home, got %q", got)
	}
	if got := p.recordSite(portGrant{Site: "gpu"}.Site); got != "gpu" {
		t.Fatalf("got %q", got)
	}
}

// With one site nothing is recorded, so a stored row and the wire shape stay
// as they were.
func TestSingleSiteRecordsNoSite(t *testing.T) {
	p, _ := fixture(t)
	if got := p.recordedSite(p.home()); got != "" {
		t.Fatalf("got %q", got)
	}
	if s := string(encoded(portGrant{ID: "x"})); strings.Contains(s, `"site"`) {
		t.Fatalf("empty site must be omitted: %s", s)
	}
}
