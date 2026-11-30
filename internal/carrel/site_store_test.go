package carrel

import "testing"

func TestPairedSitesMergeWithConfigSites(t *testing.T) {
	s, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	tn := s.Register("sub", "alice")
	p := &Platform{Store: s, Config: Config{Site: "b09", Nodes: []NodeConfig{{Name: "pve1", Target: "x"}}}}
	if got := p.Sites(); len(got) != 1 || got[0].Name != "b09" {
		t.Fatal("the 1-site list changed", got)
	}
	id, err := s.PairedSiteAdd("private", int(num(tn["n"])), "alice", "10.1", []NodeConfig{{Name: "pve1", Target: "y"}})
	if err != nil || id != 1 {
		t.Fatal(id, err)
	}
	if len(p.Sites()) != 1 {
		t.Fatal("a pending site is listed")
	}
	if err := s.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	got := p.Sites()
	if len(got) != 2 || got[0].Name != "b09" || got[1].Name != "alice" || got[1].Kind != "private" || got[1].Prefix != "10.1" {
		t.Fatal(got)
	}
	if n := got[1].Nodes[0].Name; n != "alice.pve1" || p.siteOfNode("alice.pve1").Name != "alice" || p.siteOfNode("pve1").Name != "b09" {
		t.Fatal("node names collide", n)
	}
	if err := s.PairedSiteState(id, siteRevoked); err != nil || len(p.Sites()) != 1 {
		t.Fatal("a revoked site is listed", err)
	}
	if _, err := s.PairedSiteAdd("private", int(num(tn["n"])), "alice", "10.2", nil); err == nil {
		t.Fatal("a duplicate name was accepted")
	}
	if _, err := s.PairedSiteAdd("other", 1, "x", "", nil); err == nil {
		t.Fatal("a bad kind was accepted")
	}
}

// A serial id is never issued twice, even after its row is deleted.
func TestPairedSiteIdsAreNotReused(t *testing.T) {
	s, _ := OpenStore(":memory:")
	tn := int(num(s.Register("sub", "alice")["n"]))
	a, _ := s.PairedSiteAdd("private", tn, "a", "10.1", nil)
	s.Exec(`DELETE FROM paired_sites WHERE id=?`, a)
	b, _ := s.PairedSiteAdd("private", tn, "b", "10.2", nil)
	if b <= a {
		t.Fatal(a, b)
	}
}
