package carrel

import (
	"context"
	"testing"
	"time"
)

// Paired sites come from the store beside config.json's lab sites (#1088):
// only active and revoked ones are sites, a clash with a lab site is left
// out, and no member can place on or see a private site yet.
func TestPairedSitesJoinTheConfigSites(t *testing.T) {
	p, _, _ := nodeFixture(t)
	lab := len(p.Sites())
	if lab != 1 {
		t.Fatalf("fixture has %d sites", lab)
	}
	node := func(site, target string) []NodeConfig {
		return []NodeConfig{{Name: pairedNodeName(site, target), Target: target, Transport: "agent"}}
	}
	for _, v := range []pairedSite{
		{ID: 1, Name: "alice", OwnerN: 1, Octet: 1, State: siteActive, Nodes: node("alice", "pve")},
		{ID: 2, Name: "bob", OwnerN: 2, State: sitePending},
		{ID: 3, Name: "carol", OwnerN: 3, Octet: 2, State: siteRevoked, Nodes: node("carol", "pve")},
		{ID: 4, Name: "b09", OwnerN: 4, Octet: 3, State: siteActive, Nodes: node("x", "pve")},
		{ID: 5, Name: "dave", OwnerN: 5, Octet: 4, State: siteActive, Nodes: []NodeConfig{{Name: "carrel01", Target: "carrel01"}}},
	} {
		p.Store.putPairedSite(v)
	}
	if len(p.Sites()) != lab {
		t.Fatal("a write shows only after the reload")
	}
	p.loadPairedSites()
	names := []string{}
	for _, s := range p.Sites() {
		names = append(names, s.Name)
	}
	if len(names) != 3 || names[0] != "b09" || names[1] != "alice" || names[2] != "carol" {
		t.Fatalf("sites %v", names)
	}
	if p.home().private() {
		t.Fatal("the home site is a lab site")
	}
	alice := p.siteOfNode("alice.pve")
	if alice.Name != "alice" || !alice.private() || alice.OwnerN != 1 || !alice.NoGateway || alice.State != siteActive {
		t.Fatalf("alice %+v", alice)
	}
	if p.siteOfNode("carrel01").Name != "b09" {
		t.Fatal("a lab node stays on its lab site")
	}
	e := &Execution{P: p, S: p.Store, Ctx: context.Background()}
	if u := e.usableSites(D{"n": 1}); len(u) != 1 || u[0].Name != "b09" {
		t.Fatalf("usable %v", u)
	}
	if c := p.sites(); len(c) != 1 || c[0]["name"] != "b09" {
		t.Fatalf("catalog %v", c)
	}
	if got := p.Store.pairedSites(); len(got) != 5 || got[0].ID != 1 || got[4].ID != 5 {
		t.Fatalf("rows %v", got)
	}
}

// Site ids and private octets are issued in order and never reused; the
// pool skips 10.10 and refuses when it is empty.
func TestSiteIdsAndOctetsAreNeverReused(t *testing.T) {
	p, _, _ := nodeFixture(t)
	s := p.Store
	for want := 1; want <= 3; want++ {
		if got := s.nextSiteSerial(); got != want {
			t.Fatalf("serial %d, want %d", got, want)
		}
	}
	issued := []int{}
	for range 98 {
		issued = append(issued, s.nextOctet())
	}
	if issued[0] != 1 || issued[8] != 9 || issued[9] != 11 || issued[97] != 99 {
		t.Fatalf("octets %v", issued)
	}
	r := failureResult(recoverValue(func() { s.nextOctet() }))
	if err := obj(r["error"]); err["code"] != "capacity_exhausted" || num(err["limit"]) != 98 {
		t.Fatalf("an empty pool should refuse: %v", r)
	}
}

// Sites never reads the store: the store has one connection, so a read
// inside a write transaction would wait forever (#1088).
func TestSitesInsideATransaction(t *testing.T) {
	p, _, _ := nodeFixture(t)
	e := &Execution{P: p, S: p.Store, Ctx: context.Background()}
	done := make(chan int, 1)
	go e.Transaction(func(tx *Execution) { done <- len(tx.P.Sites()) })
	select {
	case n := <-done:
		if n != 1 {
			t.Fatalf("sites %d", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Sites waited on the store inside a transaction")
	}
}
