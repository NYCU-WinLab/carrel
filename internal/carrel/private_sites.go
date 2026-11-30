package carrel

import (
	"fmt"
	"net/netip"
	"strings"
)

// An admin approves a private site request filed by a redeem (#1093): the
// approval issues the site id, the second octet of its address pool and its
// name, and stores the site active, all in 1 transaction with the request
// and its audit row. The certificate the site's agent signs in with is
// issued later, when the agent fetches it with the same key (#1093, part 2),
// so it is never older than the fetch.
const (
	// privatePoolKind holds the next octet to hand out. An octet stays
	// with its site id after the site is removed (PLAN 8.4), so the pool is
	// a high-water mark, never a free-slot scan.
	privatePoolKind = "private_site_pool"
	privatePoolID   = "octets"
	// The pool is 10.1 to 10.99 without 10.10, the old host's network.
	firstPrivateOctet = 1
	lastPrivateOctet  = 99
	skippedOctet      = 10
)

// privatePrefix is the address pool of the private site with octet o.
func privatePrefix(o int) string { return fmt.Sprintf("10.%d.0.0/16", o) }

// privateOctet reads the octet back from a stored prefix.
func privateOctet(prefix string) (int, bool) {
	p, err := netip.ParsePrefix(prefix)
	if err != nil || p.Bits() != 16 || !p.Addr().Is4() {
		return 0, false
	}
	b := p.Addr().As4()
	if b[0] != 10 || b[2] != 0 || b[3] != 0 {
		return 0, false
	}
	return int(b[1]), true
}

// nextPrivateOctet takes the next octet of the pool and moves the mark past
// it. It runs in the approval's transaction, so a rollback gives it back.
// The mark never falls below an octet a row already holds, so a row written
// some other way is never handed out twice.
func (s *Store) nextPrivateOctet() int {
	next := firstPrivateOctet
	if r := s.SiteGet(privatePoolKind, privatePoolID); r != nil {
		next = max(next, integer(r["next"]))
	}
	for _, v := range s.queryPairedSites() {
		if o, ok := privateOctet(v.Prefix); ok {
			next = max(next, o+1)
		}
	}
	if next == skippedOctet {
		next++
	}
	if next > lastPrivateOctet {
		fail("capacity_exhausted", "The private site address pool 10.1 to 10.99 is used up", D{"pool": "private_site_octets",
			"limit": maxPrivateSites, "recovery": "contact_administrator"})
	}
	s.SitePut(privatePoolKind, privatePoolID, D{"next": next + 1})
	return next
}

// privateSiteName is the name of a member's new private site: their slug,
// or the slug and the first free suffix when an earlier site, revoked or
// not, holds the slug. A site agent never names its site (PLAN 8.4).
func (e *Execution) privateSiteName(slug string, n int, rows []site) string {
	taken := map[string]bool{}
	for _, s := range e.P.configSites() {
		taken[s.Name] = true
	}
	for _, v := range rows {
		taken[v.Name] = true
	}
	base := slug
	if !sitePattern.MatchString(base) {
		base = fmt.Sprintf("member-%d", n)
	}
	for k := 1; k <= maxPrivateSites+1; k++ {
		name := base
		if k > 1 {
			suffix := fmt.Sprintf("-%d", k)
			name = strings.TrimRight(base[:min(len(base), 32-len(suffix))], "-") + suffix
		}
		if sitePattern.MatchString(name) && !taken[name] {
			return name
		}
	}
	fail("conflict", "No free name is left for this member's private site", D{"recovery": "contact_administrator"})
	return ""
}

// approvePrivateSite approves or previews a private site request. Days can
// pass between the redeem and the approval, so the tenant, the allowance
// and the key are checked again here.
func (e *Execution) approvePrivateSite(dry bool, w, r, t D) D {
	n := integer(r["tenant_n"])
	if t == nil || t["status"] != "active" || !strings.HasPrefix(str(t["subject"]), "user:") {
		fail("conflict", "The member's personal tenant is not active; reject the request", D{"recovery": "revise_request"})
	}
	for _, v := range e.S.pairedSites() {
		if v.Kind == siteKindPrivate && v.Owner == n && (v.State == sitePending || v.State == siteActive) {
			fail("conflict", "The member already has a private site; revoke it first or reject the request", D{"site": v.Name, "recovery": "revise_request"})
		}
	}
	_, key, err := checkPairingCSR(str(r["csr"]))
	if err != nil || !secureEqual(key, str(r["key_sha256"])) {
		fail("conflict", "The request's certificate request does not match its key; reject it", D{"recovery": "revise_request"})
	}
	nodes, err := pairedNodes(siteKindPrivate, "private", []NodeConfig{{Name: str(r["node"])}})
	if err != nil {
		fail("conflict", "The request names no usable node; reject it", D{"recovery": "revise_request"})
	}
	if dry {
		r["status"] = "planned_approval"
		return D{"request": publicRequests([]D{r})[0], "dry_run": true,
			"site": D{"name": e.privateSiteName(str(t["slug"]), n, e.S.pairedSites()), "kind": siteKindPrivate}}
	}
	var out D
	// The row is written in the transaction; the cache follows once it is
	// committed or rolled back.
	defer e.S.reloadPairedSites()
	e.Transaction(func(tx *Execution) {
		name := tx.privateSiteName(str(t["slug"]), n, tx.S.queryPairedSites())
		octet := tx.S.nextPrivateOctet()
		id, err := tx.S.insertPairedSite(siteKindPrivate, n, siteActive, name, privatePrefix(octet), nodes)
		if err != nil {
			fail("backend_unavailable", "The store could not be written", D{"recovery": "retry_infrastructure"})
		}
		// storedSites leaves out a row whose carrel node name a config
		// node uses as its name or target; refuse that here instead.
		carrel := pairedNodeName(id, nodes[0].Name)
		for _, c := range tx.P.configSites() {
			for _, cn := range c.Nodes {
				if cn.Name == carrel || cn.Target == carrel {
					fail("conflict", "A lab node already uses the node name "+carrel+"; rename that node or reject the request", D{"recovery": "revise_request"})
				}
			}
		}
		r["status"], r["decided_by"] = "approved", w["sub"]
		r["site_id"], r["site"], r["prefix"] = id, name, privatePrefix(octet)
		tx.Put("requests", r["id"], n, r)
		tx.S.Log(str(w["sub"]), n, "private_site_approve", D{"request": r["id"], "site": name, "site_id": id, "prefix": privatePrefix(octet)}, "ok")
		out = D{"request": publicRequests([]D{r})[0], "dry_run": false,
			"site": D{"id": id, "name": name, "kind": siteKindPrivate, "state": siteActive, "prefix": privatePrefix(octet), "node": carrel}}
	})
	return out
}
