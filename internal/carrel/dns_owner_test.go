package carrel

import (
	"context"
	"testing"
)

// DNS owner tags name the configured site, and a site takes only records
// with its own tag as its own: another site's tag is someone else's, even
// in a shared zone (#828).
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
	dns.log = nil
	e.DomainRecord(tenant, false)
	if len(dns.log) != 0 {
		t.Fatalf("rewrote a record that already has the site's tag: %v", dns.log)
	}
	e.DomainRecord(tenant, true)
	if dns.records[name] != nil {
		t.Fatal("did not remove its own tenant record")
	}
	for _, foreign := range []string{"carrel:b09:tenant:1", "carrel:other:tenant:1", "carrel:stg:tenant:2", ""} {
		dns.records[name] = []D{{"id": "x", "type": "A", "name": name, "content": "192.0.2.9", "comment": foreign}}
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
	dns.records = map[string][]D{}
	dns.log = nil
	e.GrantRecord(g, false)
	if got := dns.records[g.Name][0]["comment"]; got != "carrel:stg:grant:g1" || len(dns.log) != 1 {
		t.Fatalf("new grant record tag %v: %v", got, dns.log)
	}
	e.GrantRecord(g, false)
	if len(dns.log) != 1 {
		t.Fatalf("rewrote a grant record that already has the site's tag: %v", dns.log)
	}
	if e.gatewayRecord(e.zoneNamed(g.zone()), g) == nil {
		t.Fatal("domain_proxy does not find the grant's record")
	}
	for _, foreign := range []string{"carrel:b09:grant:g1", "carrel:other:grant:g1", "carrel:stg:grant:g2"} {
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
}

// A domain request skips only the records of this site's own tenants and
// grants as they are now; any other record at the name is someone else's,
// as publication would find it (#828).
func TestZoneScanTakesOnlyCurrentOwnRecords(t *testing.T) {
	p, _, _ := originFixture(t)
	dns := &statefulDNS{records: map[string][]D{}, list: true}
	p.Config.CloudflareAPI = dns.serve(t).URL
	p.Config.Site = "stg"
	e := p.execution(context.Background())
	who := p.Store.TenantN(1)
	slug := str(who["slug"])
	p.Store.Put("domain_grants", "g9", 1, domainGrant{ID: "g9", TenantN: 1, Kind: "exact", Name: "api.winlab.tw"}.D())
	for _, c := range []struct {
		name, comment string
		existing      bool
	}{
		{"api.winlab.tw", "carrel:stg:grant:g9", false},
		{"api.winlab.tw", "carrel:stg:grant:gone", true},
		{"api.winlab.tw", "carrel:other:grant:g9", true},
		{"api.winlab.tw", "carrel:b09:grant:g9", true},
		{"api.winlab.tw", "", true},
		// Carrel's own challenge, origin and probe records, on any site.
		{"_acme-challenge.api.winlab.tw", "carrel:acme", false},
		// The origin record is this site's only at its own host.
		{"api.winlab.tw", "carrel:origin", true},
		{"_carrel-probe.api.winlab.tw", "carrel:zone-probe", false},
	} {
		dns.records = map[string][]D{c.name: {{"id": "y", "type": "A", "name": c.name, "content": "192.0.2.9", "comment": c.comment}}}
		if got := e.checkGrantOverlap(who, "exact", "api.winlab.tw", "", "g9", "winlab.tw"); got != c.existing {
			t.Errorf("record %s tagged %q: existing %v, want %v", c.name, c.comment, got, c.existing)
		}
	}
	// The tag of a current tenant or grant at another name is no record of
	// theirs.
	if e.recordOfOwn(D{"type": "A", "name": "*.other.winlab.tw", "comment": "carrel:stg:tenant:1"}) {
		t.Error("took a record at another name for the tenant's")
	}
	if e.recordOfOwn(D{"type": "A", "name": "www.winlab.tw", "comment": "carrel:stg:grant:g9"}) {
		t.Error("took a record at another name for the grant's")
	}
	if !e.recordOfOwn(D{"type": "A", "name": p.Config.OriginHost(), "comment": "carrel:origin"}) {
		t.Error("did not take the origin record at this site's origin host")
	}
	// A wildcard over carrel's own records is no conflict, named site or not;
	// over another site's record it is.
	for _, site := range []string{"", "b09", "stg"} {
		p.Config.Site = site
		for _, r := range []D{
			{"id": "a", "type": "TXT", "name": "_acme-challenge.x.shop.winlab.tw", "comment": "carrel:acme"},
			{"id": "b", "type": "TXT", "name": "_carrel-probe.x.shop.winlab.tw", "comment": "carrel:zone-probe"},
		} {
			dns.records = map[string][]D{str(r["name"]): {r}}
			if err := attempt(func() { e.checkGrantOverlap(who, "wildcard", "*.shop.winlab.tw", "", "", "winlab.tw") }); err != nil {
				t.Errorf("site %q, wildcard over %v: %v", site, r["comment"], err)
			}
		}
		dns.records = map[string][]D{"x.shop.winlab.tw": {{"id": "d", "type": "A", "name": "x.shop.winlab.tw", "content": "192.0.2.9", "comment": "carrel:other:grant:g1"}}}
		if err := attempt(func() { e.checkGrantOverlap(who, "wildcard", "*.shop.winlab.tw", "", "", "winlab.tw") }); err == nil {
			t.Errorf("site %q: a wildcard covers another site's record", site)
		}
	}
	p.Config.Site = "stg"
	// A tenant's own wildcard is checked through the tenant; a record with
	// the tag of a tenant this site does not have is someone else's.
	for comment, want := range map[string]bool{"carrel:stg:tenant:1": false, "carrel:stg:tenant:99": true, "carrel:b09:tenant:1": true, "carrel:stg:tenant:x": true} {
		r := D{"type": "A", "name": "*." + slug + ".winlab.tw", "comment": comment}
		if e.recordOfOwn(r) == want {
			t.Errorf("tenant record tagged %q: own %v", comment, !want)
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

// The site's name goes into DNS owner tags: one DNS label, so a tag of one
// site never starts with another's.
func TestSiteNameIsOneLabel(t *testing.T) {
	p, _, _ := originFixture(t)
	for site, ok := range map[string]bool{"": true, "b09": true, "stg": true, "lab-2": true, "a:b": false, "B09": false, "-x": false, "a.b": false, "abcdefghijklmnopqrstuvwxyz0123456": false} {
		c := p.Config
		c.Site, c.Database = site, "carrel.db"
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("site %q: %v", site, err)
		}
	}
}
