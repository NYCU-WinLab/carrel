package carrel

import (
	"context"
	"testing"
)

// The octet a private site takes never overlaps its owner's networks: a CIDR
// the owner chose, or the range its default networks come from. Another
// member's networks do not move it (#1098).
func TestAPrivateOctetSkipsTheOwnersNetworks(t *testing.T) {
	_, s, alice := pairedFixture(t)
	bob := int(num(s.Register("sub-bob", "bob")["n"]))
	s.Put("networks", "a1", alice, D{"id": "a1", "tenant_n": alice, "mode": "managed", "cidr": "10.1.5.0/24"})
	if got := s.peekPrivateOctet(nil, siteMarks{}, alice); got != 2 {
		t.Fatal("alice's network was not skipped", got)
	}
	if got := s.peekPrivateOctet(nil, siteMarks{}, bob); got != 1 {
		t.Fatal("alice's network moved bob's octet", got)
	}
	if got := s.peekPrivateOctet(nil, siteMarks{NextOctet: 10}, bob); got != 11 {
		t.Fatal("10.10 was handed out", got)
	}
	// Tenants 1 to 4 take their default networks from 10.64, tenant 5 from 10.65.
	if got := s.peekPrivateOctet(nil, siteMarks{NextOctet: 64}, 1); got != 65 {
		t.Fatal("tenant 1's default range was handed out", got)
	}
	if got := s.peekPrivateOctet(nil, siteMarks{NextOctet: 64}, 5); got != 64 {
		t.Fatal("tenant 5 lost 10.64", got)
	}
}

// A member's new network may not overlap its own private site's pool, a
// revoked one too; another member's network may.
func TestANetworkStaysOutOfItsOwnersPrivatePool(t *testing.T) {
	p, s, alice := pairedFixture(t)
	bob := int(num(s.Register("sub-bob", "bob")["n"]))
	id, err := s.PairedSiteAdd(siteKindPrivate, alice, "alice", privatePrefix(3), []NodeConfig{{Name: "pve1"}})
	if err != nil {
		t.Fatal(err)
	}
	e := &Execution{P: p, S: s, Ctx: context.Background()}
	tenant := func(n int) D { return find(s.Tenants(), func(t D) bool { return integer(t["n"]) == n }) }
	spec := D{"name": "lan", "cidr": "10.3.7.0/24"}
	for _, state := range []string{siteActive, siteRevoked} {
		if err := s.PairedSiteState(id, state); err != nil {
			t.Fatal(err)
		}
		if f := attempt(func() { e.NetworkSpec(tenant(alice), spec, nil) }); f == nil {
			t.Fatal("alice's network took her private pool", state)
		}
	}
	if f := attempt(func() { e.NetworkSpec(tenant(bob), spec, nil) }); f != nil {
		t.Fatal("bob's network was refused", f)
	}
	if f := attempt(func() { e.NetworkSpec(tenant(alice), D{"name": "lan", "cidr": "10.4.7.0/24"}, nil) }); f != nil {
		t.Fatal("a network outside the pool was refused", f)
	}
}
