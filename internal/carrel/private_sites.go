package carrel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"time"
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

// privateOctet reads the octet back from a private site's stored prefix:
// only one of the pool, so a lab row's prefix never moves the mark.
func privateOctet(v site) (int, bool) {
	if v.Kind != siteKindPrivate {
		return 0, false
	}
	p, err := netip.ParsePrefix(v.Prefix)
	if err != nil || !p.Addr().Is4() || p.Bits() < 16 {
		return 0, false
	}
	b := p.Addr().As4()
	o := int(b[1])
	if b[0] != 10 || o < firstPrivateOctet || o > lastPrivateOctet || o == skippedOctet {
		return 0, false
	}
	return o, true
}

// siteMarks are the next site id and octet a private site approval may
// hand out, kept in a file outside the store: a restore of an older store
// rewinds the store's own marks and its audit log, never this file (#1155).
type siteMarks struct {
	NextSiteID int `json:"next_site_id"`
	NextOctet  int `json:"next_octet"`
}

func (e *Execution) readSiteMarks() siteMarks {
	path := e.P.Config.SiteMarksFile
	if path == "" {
		fail("unavailable", "Private site approval needs site_marks_file", D{"recovery": "contact_administrator"})
	}
	var m siteMarks
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return m
	}
	if err != nil || json.Unmarshal(raw, &m) != nil {
		slog.Error("site_marks_unreadable", "path", path, "error", err)
		fail("unavailable", "The private site marks cannot be read", D{"recovery": "contact_administrator"})
	}
	return m
}

// writeSiteMarks replaces the file before the approval commits; a commit
// that then fails only skips an id and an octet.
func (e *Execution) writeSiteMarks(m siteMarks) {
	path := e.P.Config.SiteMarksFile
	err := func() error {
		f, err := os.OpenFile(path+".next", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(encoded(m)); err != nil {
			f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		return os.Rename(path+".next", path)
	}()
	if err != nil {
		slog.Error("site_marks_unwritable", "path", path, "error", err)
		fail("backend_unavailable", "The private site marks cannot be written", D{"recovery": "retry_infrastructure"})
	}
}

// peekPrivateOctet is the octet the next approval takes, read only; an
// empty pool fails with capacity_exhausted. The mark never falls below the
// marks file nor an octet a private row already holds, so no octet is
// handed out twice.
func (s *Store) peekPrivateOctet(rows []site, m siteMarks, owner int) int {
	next := max(firstPrivateOctet, m.NextOctet)
	if r := s.SiteGet(privatePoolKind, privatePoolID); r != nil {
		next = max(next, integer(r["next"]))
	}
	for _, v := range rows {
		if o, ok := privateOctet(v); ok {
			next = max(next, o+1)
		}
	}
	taken := s.networkPrefixes(owner)
	for next == skippedOctet || octetOverlaps(next, owner, taken) {
		next++
	}
	if next > lastPrivateOctet {
		fail("capacity_exhausted", "The private site address pool is used up", D{"pool": "private_site_octets",
			"limit": maxPrivateSites, "recovery": "contact_administrator"})
	}
	return next
}

// nextPrivateOctet takes that octet and moves the store's mark past it, in
// the approval's transaction, so a rollback gives it back.
func (s *Store) nextPrivateOctet(rows []site, m siteMarks, owner int) int {
	next := s.peekPrivateOctet(rows, m, owner)
	s.SitePut(privatePoolKind, privatePoolID, D{"next": next + 1})
	return next
}

// nextSiteID is the id the new site takes: past the store's sequence,
// every row and the marks file.
func (s *Store) nextSiteID(rows []site, m siteMarks) int {
	next := max(1, m.NextSiteID)
	for _, r := range s.Rows(`SELECT seq FROM sqlite_sequence WHERE name='paired_sites'`) {
		next = max(next, int(num(r["seq"]))+1)
	}
	for _, v := range rows {
		next = max(next, v.ID+1)
	}
	return next
}

// privateAllowance refuses a member who already has a pending or active
// private site, read from the rows of the approval's transaction.
func privateAllowance(rows []site, n int) {
	for _, v := range rows {
		if v.Kind == siteKindPrivate && v.Owner == n && (v.State == sitePending || v.State == siteActive) {
			fail("conflict", "The member already has a private site; revoke it first or reject the request", D{"site": v.Name, "recovery": "revise_request"})
		}
	}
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
	for k := 1; k <= len(taken)+1; k++ {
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
	privateAllowance(e.S.pairedSites(), n)
	_, key, err := checkPairingCSR(str(r["csr"]))
	if err != nil || !secureEqual(key, str(r["key_sha256"])) {
		fail("conflict", "The request's certificate request does not match its key; reject it", D{"recovery": "revise_request"})
	}
	nodes, err := pairedNodes(siteKindPrivate, "private", []NodeConfig{{Name: str(r["node"])}})
	if err != nil {
		fail("conflict", "The request names no usable node; reject it", D{"recovery": "revise_request"})
	}
	if dry {
		e.S.peekPrivateOctet(e.S.pairedSites(), e.readSiteMarks(), n)
		r["status"] = "planned_approval"
		return D{"request": publicRequests([]D{r})[0], "dry_run": true,
			"site": D{"name": e.privateSiteName(str(t["slug"]), n, e.S.pairedSites()), "kind": siteKindPrivate}}
	}
	var out D
	// The row is written in the transaction; the cache follows once it is
	// committed or rolled back.
	defer e.S.reloadPairedSites()
	e.Transaction(func(tx *Execution) {
		// Read the rows again here: the checks above read the cache.
		rows := tx.S.queryPairedSites()
		privateAllowance(rows, n)
		marks := tx.readSiteMarks()
		octet := tx.S.nextPrivateOctet(rows, marks, n)
		name := tx.privateSiteName(str(t["slug"]), n, rows)
		id := tx.S.nextSiteID(rows, marks)
		if _, err := tx.S.q.ExecContext(context.Background(), `INSERT INTO paired_sites(id,kind,tenant,state,name,prefix,nodes) VALUES(?,?,?,?,?,?,?)`,
			id, siteKindPrivate, n, siteActive, name, privatePrefix(octet), string(encoded(nodes))); err != nil {
			fail("backend_unavailable", "The store could not be written", D{"recovery": "retry_infrastructure"})
		}
		// storedSites leaves out a row whose carrel node name a config
		// node or a stored lab node uses as its name or target; refuse
		// that here instead.
		carrel := pairedNodeName(id, nodes[0].Name)
		taken := []NodeConfig{}
		for _, c := range tx.P.configSites() {
			taken = append(taken, c.Nodes...)
		}
		for _, v := range rows {
			// As in storedSites, an active row takes precedence over a
			// pending or revoked one, so only an active row blocks.
			if v.State != siteActive {
				continue
			}
			for _, vn := range v.Nodes {
				taken = append(taken, NodeConfig{Name: pairedNodeName(v.ID, vn.Name), Target: vn.Target})
			}
		}
		for _, cn := range taken {
			if cn.Name == carrel || cn.Target == carrel {
				fail("conflict", "A lab node already uses the node name "+carrel+"; rename that node or reject the request", D{"recovery": "revise_request"})
			}
		}
		// Last before the commit: a later failure only skips the marks.
		tx.writeSiteMarks(siteMarks{NextSiteID: id + 1, NextOctet: octet + 1})
		r["status"], r["decided_by"] = "approved", w["sub"]
		r["site_id"], r["site"], r["prefix"] = id, name, privatePrefix(octet)
		tx.Put("requests", r["id"], n, r)
		tx.S.Log(str(w["sub"]), n, "private_site_approve", D{"request": r["id"], "site": name, "site_id": id, "prefix": privatePrefix(octet)}, "ok")
		out = D{"request": publicRequests([]D{r})[0], "dry_run": false,
			"site": D{"id": id, "name": name, "kind": siteKindPrivate, "state": siteActive, "prefix": privatePrefix(octet), "node": carrel}}
	})
	e.P.siteMarksChanged()
	// The copy runs in the background, so this is the result of the last
	// attempt, not of the one this approval woke.
	out["site_marks_offsite"] = e.P.siteMarksOffsite()
	return out
}

// defaultNetworks is the range NetworkSpec hands tenant n's networks from
// when the member names no CIDR: a /18 from 10.64.0.0 (lifecycle.go).
func defaultNetworks(n int) netip.Prefix {
	a := uint32(0x0a400000 + (n-1)*128*128)
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)}), 18)
}

// octetOverlaps reports whether private octet o's /16 would share addresses
// with one of the owner's networks: its default range, or a CIDR it chose.
// The site's routes live in the owner's routing table only, so only the
// owner's networks can collide; such an octet is passed over.
func octetOverlaps(o, owner int, taken []netip.Prefix) bool {
	p := netip.MustParsePrefix(privatePrefix(o))
	if p.Overlaps(defaultNetworks(owner)) {
		return true
	}
	for _, t := range taken {
		if p.Overlaps(t) {
			return true
		}
	}
	return false
}

// networkPrefixes are the CIDRs of the tenant's managed networks.
func (s *Store) networkPrefixes(n int) []netip.Prefix {
	out := []netip.Prefix{}
	for _, v := range s.Objects("networks", n) {
		if p, err := netip.ParsePrefix(str(v["cidr"])); err == nil && v["mode"] == "managed" {
			out = append(out, p)
		}
	}
	return out
}

// refusePrivatePool fails the tenant's new network when it overlaps the
// address pool of the tenant's own private site, revoked ones too: a site
// keeps its octet (PLAN 8.4).
func (e *Execution) refusePrivatePool(n int, prefix netip.Prefix) {
	for _, v := range e.S.pairedSites() {
		if v.Kind != siteKindPrivate || v.Owner != n {
			continue
		}
		if p, err := netip.ParsePrefix(v.Prefix); err == nil && p.Overlaps(prefix) {
			fail("invalid", "Private subnet overlaps a private site's address pool", D{"recovery": "revise_request"})
		}
	}
}

// siteMarksChanged wakes the sync that copies the marks to the backup host.
func (p *Platform) siteMarksChanged() {
	if p.siteMarksWake == nil {
		return
	}
	select {
	case p.siteMarksWake <- struct{}{}:
	default:
	}
}

// siteMarksOffsite is the result of the latest copy of the marks to the
// backup host: ok, when it was tried (sent_at, unix seconds), the marks it
// carried and, on failure, the error. status is "pending" before the first try.
func (p *Platform) siteMarksOffsite() D {
	if l := p.siteMarksLast.Load(); l != nil {
		return *l
	}
	return D{"status": "pending"}
}

// siteMarksHostProblem says why there is no backup host to copy to; tests
// replace it, as their backend has no SSH configuration.
var siteMarksHostProblem = (*Platform).backupHostProblem

// siteMarksSyncEvery is how often the sync sends the marks again.
var siteMarksSyncEvery = time.Hour

// startSiteMarksSync copies the marks to the backup host at start (which
// seeds a site upgraded with marks already handed out), after each approval,
// and every hour (#1236). site-marks.json lives in CT 100,
// so a rebuilt CT 100 would otherwise hand the same id and octet out again.
// It runs outside the writer: a slow backup host holds nothing.
func (p *Platform) startSiteMarksSync() {
	// A backup host added later is found on the next pass.
	if p.Config.SiteMarksFile == "" {
		return
	}
	p.siteMarksWake = make(chan struct{}, 1)
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			p.syncSiteMarks()
			select {
			case <-p.ctx.Done():
				return
			case <-p.siteMarksWake:
			case <-time.After(siteMarksSyncEvery):
			}
		}
	}()
}

// syncSiteMarks sends the marks, every pass: a backup host replaced since
// the last copy gets them again within the hour. It says whether a copy
// landed, or there was nothing to send.
func (p *Platform) syncSiteMarks() bool {
	if siteMarksHostProblem(p) != "" {
		return false
	}
	var m siteMarks
	if problem := attempt(func() { m = p.execution(p.ctx).readSiteMarks() }); problem != nil {
		return false
	}
	if m == (siteMarks{}) {
		return true
	}
	ctx, cancel := context.WithTimeout(p.ctx, 30*time.Second)
	defer cancel()
	if _, err := p.Backend.Call(ctx, D{"op": "site_marks", "next_site_id": m.NextSiteID, "next_octet": m.NextOctet}, "carrel-backup"); err != nil {
		slog.Warn("site_marks_offsite_failed", "error", err.Error(), "next_site_id", m.NextSiteID, "next_octet", m.NextOctet)
		p.siteMarksLast.Store(&D{"status": "failed", "sent_at": time.Now().Unix(), "next_site_id": m.NextSiteID, "next_octet": m.NextOctet, "error": err.Error()})
		return false
	}
	slog.Info("site_marks_offsite", "next_site_id", m.NextSiteID, "next_octet", m.NextOctet)
	p.siteMarksLast.Store(&D{"status": "ok", "sent_at": time.Now().Unix(), "next_site_id": m.NextSiteID, "next_octet": m.NextOctet})
	return true
}
