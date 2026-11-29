package carrel

import (
	"context"
	"strings"
	"testing"
)

// DNS owner tags name the configured site, and a record with the tag from
// before tags named the site takes the new one once carrel touches it
// (#828).
func TestDNSOwnerTagNamesTheSite(t *testing.T) {
	p, b, _ := originFixture(t)
	dns := &statefulDNS{records: map[string][]D{}}
	p.Config.CloudflareAPI = dns.serve(t).URL
	p.Config.Site = "stg"
	e := p.execution(context.Background())
	address := p.Config.PublicAddress

	// Tenant records.
	tenant := D{"n": 1, "slug": "alice"}
	name := "*.alice.winlab.tw"
	e.DomainRecord(tenant, false)
	if got := dns.records[name][0]["comment"]; got != "carrel:stg:tenant:1" {
		t.Fatalf("new tenant record tag %v", got)
	}
	dns.records[name] = []D{{"id": "old", "type": "A", "name": name, "content": address, "comment": "carrel:b09:tenant:1"}}
	dns.log = nil
	e.DomainRecord(tenant, false)
	if len(dns.log) != 1 || !strings.HasPrefix(dns.log[0], "PATCH") || strings.Contains(dns.log[0], "content") || dns.records[name][0]["comment"] != "carrel:stg:tenant:1" {
		t.Fatalf("old tenant tag not moved to the site's: %v %v", dns.log, dns.records[name])
	}
	e.DomainRecord(tenant, false)
	if len(dns.log) != 1 {
		t.Fatalf("rewrote a record that already has the site's tag: %v", dns.log)
	}
	for _, foreign := range []string{"carrel:b09:tenant:2", "carrel:other:tenant:1", "carrel:stg:tenant:2", ""} {
		dns.records[name] = []D{{"id": "x", "type": "A", "name": name, "content": address, "comment": foreign}}
		dns.log = nil
		if err := attempt(func() { e.DomainRecord(tenant, false) }); err == nil || len(dns.log) != 0 {
			t.Errorf("tenant record tagged %q taken as carrel's: %v %v", foreign, err, dns.log)
		}
		if err := attempt(func() { e.DomainRecord(tenant, true) }); err == nil || dns.records[name] == nil {
			t.Errorf("tenant record tagged %q removed", foreign)
		}
	}

	// Grant records, once the gateway holds the grant's certificate.
	g := domainGrant{ID: "g1", TenantN: 1, Kind: "exact", Name: "video.winlab.tw"}
	crt, key := testPair(t, g.Name)
	e.storeCertificate(g.lineage(), crt, key)
	p.delivered.Store(map[string]any{g.lineage(): fingerprint(string(crt))})
	b.call = func(D, string) (any, error) {
		return D{"certificates": D{g.lineage(): fingerprint(string(crt))}}, nil
	}
	dns.records[g.Name] = []D{{"id": "old1", "type": "A", "name": g.Name, "content": address, "proxied": false, "comment": "carrel:b09:grant:g1"}}
	dns.log = nil
	e.GrantRecord(g, false)
	if len(dns.log) != 1 || !strings.HasPrefix(dns.log[0], "PATCH") || dns.records[g.Name][0]["comment"] != "carrel:stg:grant:g1" {
		t.Fatalf("old grant tag not moved to the site's: %v %v", dns.log, dns.records[g.Name])
	}
	e.GrantRecord(g, false)
	if len(dns.log) != 1 {
		t.Fatalf("rewrote a grant record that already has the site's tag: %v", dns.log)
	}
	if e.gatewayRecord(e.zoneNamed(g.zone()), g) == nil {
		t.Fatal("domain_proxy does not find the grant's record")
	}
	for _, foreign := range []string{"carrel:b09:grant:g2", "carrel:other:grant:g1"} {
		dns.records[g.Name] = []D{{"id": "x", "type": "A", "name": g.Name, "content": address, "comment": foreign}}
		dns.log = nil
		if err := attempt(func() { e.GrantRecord(g, false) }); err == nil || len(dns.log) != 0 {
			t.Errorf("grant record tagged %q taken as carrel's: %v %v", foreign, err, dns.log)
		}
		e.GrantRecord(g, true)
		if dns.records[g.Name] == nil {
			t.Errorf("grant record tagged %q removed", foreign)
		}
	}

	// A request meets another site's record, and a record with the old tag,
	// as someone else's; this site's own records are checked through its
	// grants and tenants instead.
	dns.list = true
	who := p.Store.TenantN(1)
	for comment, existing := range map[string]bool{"carrel:stg:grant:g9": false, "carrel:other:grant:g9": true, "carrel:b09:grant:g9": true} {
		dns.records = map[string][]D{"api.winlab.tw": {{"id": "y", "type": "A", "name": "api.winlab.tw", "content": address, "comment": comment}}}
		if got := e.checkGrantOverlap(who, "exact", "api.winlab.tw", "", "", "winlab.tw"); got != existing {
			t.Errorf("record tagged %q: existing %v, want %v", comment, got, existing)
		}
	}
}

// A site with no name writes the tag it always wrote, so its records stay
// as they are.
func TestDNSOwnerTagOfASiteWithNoName(t *testing.T) {
	p, _, _ := originFixture(t)
	dns := &statefulDNS{records: map[string][]D{}}
	p.Config.CloudflareAPI = dns.serve(t).URL
	p.Config.Site = ""
	e := p.execution(context.Background())
	name := "*.alice.winlab.tw"
	dns.records[name] = []D{{"id": "old", "type": "A", "name": name, "content": p.Config.PublicAddress, "comment": "carrel:b09:tenant:1"}}
	e.DomainRecord(D{"n": 1, "slug": "alice"}, false)
	if len(dns.log) != 0 {
		t.Fatalf("rewrote a record of a site with no name: %v", dns.log)
	}
	if got := p.dnsOwner("grant", "g1"); got != "carrel:b09:grant:g1" {
		t.Fatal(got)
	}
}
