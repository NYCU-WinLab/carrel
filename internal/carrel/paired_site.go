package carrel

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
)

// A paired site is a private site a member paired with the control plane
// (PLAN 8.4, #568). Lab sites come from config.json; paired sites live in
// the store, so pairing needs no config edit and no restart. An older
// binary does not read the kind, so it never sees them.
const pairedSiteKind = "paired_sites"

// States of a paired site. Only an active site places machines; a revoked
// one stays listed so its machine records keep their site.
const (
	sitePending = "pending"
	siteActive  = "active"
	siteRevoked = "revoked"
)

// pairedSite is a paired site's row in the site table, keyed by its id.
type pairedSite struct {
	ApprovedAt float64      `json:"approved_at,omitempty"`
	CreatedAt  float64      `json:"created_at"`
	ID         int          `json:"id"`
	Name       string       `json:"name"`
	Nodes      []NodeConfig `json:"nodes,omitempty"`
	// Octet is the second octet of the site's private pool: the owner's
	// network there is 10.<octet>.<owner_n>.0/24 (PLAN 8.4).
	Octet     int     `json:"octet,omitempty"`
	OwnerN    int     `json:"owner_n"`
	RevokedAt float64 `json:"revoked_at,omitempty"`
	State     string  `json:"state"`
}

// pairedSites are the store's paired sites in id order.
func (s *Store) pairedSites() []pairedSite {
	out := []pairedSite{}
	if s == nil {
		return out
	}
	for _, r := range s.SiteRows(pairedSiteKind) {
		var v pairedSite
		must(json.Unmarshal(encoded(r), &v))
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b pairedSite) int { return a.ID - b.ID })
	return out
}

// loadPairedSites reads the paired sites into memory. Run it after a write
// to them is committed, outside the transaction.
func (p *Platform) loadPairedSites() {
	list := p.Store.pairedSites()
	p.paired.Store(&list)
}

// pairedList is the paired sites in memory; none before the first load.
func (p *Platform) pairedList() []pairedSite {
	if v := p.paired.Load(); v != nil {
		return *v
	}
	return nil
}

// putPairedSite writes a paired site's row. The caller reloads the sites
// in memory once the write is committed (loadPairedSites).
func (s *Store) putPairedSite(v pairedSite) {
	var row D
	must(json.Unmarshal(encoded(v), &row))
	s.SitePut(pairedSiteKind, strconv.Itoa(v.ID), row)
}

// asSite is a paired site as the rest of carrel sees it: a site with no
// gateway, fetcher, service host or IPv6 of its own (PLAN 8.4).
func (v pairedSite) asSite() site {
	return site{Name: v.Name, Nodes: v.Nodes, NoGateway: true, ID: v.ID, OwnerN: v.OwnerN, Octet: v.Octet, State: v.State}
}

// withPairedSites adds the active and revoked paired sites to the lab
// sites. A paired site whose name or node a lab site already uses is left
// out and logged: the lab site keeps what it has.
func withPairedSites(lab []site, paired []pairedSite) []site {
	names, nodes := map[string]bool{}, map[string]bool{}
	for _, s := range lab {
		names[s.Name] = true
		for _, n := range s.Nodes {
			nodes[n.Name] = true
		}
	}
	out := lab
	for _, v := range paired {
		if v.State != siteActive && v.State != siteRevoked {
			continue
		}
		clash := names[v.Name]
		for _, n := range v.Nodes {
			clash = clash || nodes[n.Name]
		}
		if clash {
			slog.Error("paired_site_clash", "site", v.Name, "id", v.ID)
			continue
		}
		names[v.Name] = true
		for _, n := range v.Nodes {
			nodes[n.Name] = true
		}
		out = append(out, v.asSite())
	}
	return out
}

// pairedNodeName is the name carrel gives a node of a paired site: the
// site's name and the node's own Proxmox name, so 2 members' "pve" nodes
// never share an agent or a drain mark.
func pairedNodeName(siteName, target string) string { return siteName + "." + target }

// nextSiteSerial issues the next site id. Ids are never reused, a denied
// or removed site's included (PLAN 8.4). Run it inside the write transaction.
func (s *Store) nextSiteSerial() int {
	counter := s.SiteGet("serials", "site")
	n := integer(fallback(counter, "next", 1))
	s.SitePut("serials", "site", D{"next": n + 1})
	return n
}

// privateOctets is the pool of second octets for private sites, in the
// order they are issued: 10.1 to 10.99 without 10.10, the old host's
// network (PLAN 8.4).
func privateOctets() []int {
	out := []int{}
	for o := 1; o <= 99; o++ {
		if o != 10 {
			out = append(out, o)
		}
	}
	return out
}

// nextOctet issues the next private octet. An octet stays with its site id
// after the site is removed, so the pool only shrinks; when it is empty the
// call is refused. Run it inside the write transaction.
func (s *Store) nextOctet() int {
	pool := privateOctets()
	counter := s.SiteGet("serials", "octet")
	i := integer(fallback(counter, "next", 0))
	if i >= len(pool) {
		fail("capacity_exhausted", fmt.Sprintf("Every private site address block is issued (%d)", len(pool)), D{"recovery": "contact_administrator", "limit": len(pool)})
	}
	s.SitePut("serials", "octet", D{"next": i + 1})
	return pool[i]
}
