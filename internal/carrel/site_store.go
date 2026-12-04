package carrel

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
)

// Paired sites live in the paired_sites table, not in config.json, so that
// pairing works through MCP and the API without an admin edit and a restart
// (#1088). Sites merges the active rows with the config's sites.

// Kinds and states of a paired site row.
const (
	siteKindLab     = "lab"
	siteKindPrivate = "private"

	sitePending = "pending"
	siteActive  = "active"
	siteRevoked = "revoked"
)

// pairedNodeName is the name carrel gives a node of a stored site: its site
// id and the node's own name, such as s7-pve1. The agent hub, routes and
// drain marks key on the node name, so 2 sites that both have a "pve1" must
// not share one. Ids are never reused, and the name stays a node name
// (nodeName); the id exists only after the insert, so the name is made as
// rows are read.
func pairedNodeName(id int, node string) string { return fmt.Sprintf("s%d-%s", id, node) }

// labNodeTarget reports whether a stored node's target is one a config
// node could have (Config.Validate): a node name, over SSH or the agent.
// carrel's own targets (carrel-gateway, carrel-jump, carrel-backup) are
// refused, so a stored node never takes their route.
func labNodeTarget(n NodeConfig) bool {
	return nodeName.MatchString(n.Target) && !strings.HasPrefix(n.Target, "carrel-") &&
		(n.Transport == "" || n.Transport == "ssh" || n.Transport == "agent")
}

// maxPairedNodeName keeps a carrel node name within nodeName's 63
// characters for any site id up to 10 digits.
const maxPairedNodeName = 40

// pairedCache is the paired sites in every state, shared by a store and the
// transaction views of it. Writes reload it; they refuse to run inside a
// transaction, so a rollback cannot leave it ahead of the table.
type pairedCache struct {
	mu    sync.RWMutex
	sites []site
	// reload keeps 2 reloads from crossing, so an older read never replaces
	// a newer one. mu is not held across the query: a transaction holds the
	// one connection while it reads the cache.
	reload sync.Mutex
}

func (s *Store) reloadPairedSites() {
	s.paired.reload.Lock()
	defer s.paired.reload.Unlock()
	rows := s.queryPairedSites()
	s.paired.mu.Lock()
	s.paired.sites = rows
	s.paired.mu.Unlock()
}

func (s *Store) outsideTransaction() error {
	if s.q != sqlAccess(s.DB) {
		return fmt.Errorf("paired sites are written outside a transaction")
	}
	return nil
}

// PairedSiteAdd stores a new pending site and returns its serial id. The
// nodes are stored by their own names; pairedNodeName namespaces them.
func (s *Store) PairedSiteAdd(kind string, tenant int, name, prefix string, nodes []NodeConfig) (int, error) {
	if err := s.outsideTransaction(); err != nil {
		return 0, err
	}
	if kind != siteKindLab && kind != siteKindPrivate {
		return 0, fmt.Errorf("site kind %q is neither lab nor private", kind)
	}
	if !sitePattern.MatchString(name) {
		return 0, fmt.Errorf("site name %q is not a site name", name)
	}
	stored, err := pairedNodes(kind, name, nodes)
	if err != nil {
		return 0, err
	}
	id, err := s.insertPairedSite(kind, tenant, sitePending, name, prefix, stored)
	s.reloadPairedSites()
	return id, err
}

// insertPairedSite writes a row and returns its id. It runs inside a
// transaction too; the caller reloads the cache once the row is committed.
func (s *Store) insertPairedSite(kind string, tenant int, state, name, prefix string, nodes []NodeConfig) (int, error) {
	res, err := s.q.ExecContext(context.Background(), `INSERT INTO paired_sites(kind,tenant,state,name,prefix,nodes) VALUES(?,?,?,?,?,?)`,
		kind, tenant, state, name, prefix, string(encoded(nodes)))
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	return int(id), err
}

// pairedNodes checks a site's nodes and returns them as stored.
func pairedNodes(kind, name string, nodes []NodeConfig) ([]NodeConfig, error) {
	stored, seen := []NodeConfig{}, map[string]bool{}
	for _, n := range nodes {
		// A private node's target is ignored (storedSites), so only a lab
		// node's counts.
		if kind == siteKindPrivate {
			n.Target = ""
		}
		if seen["n:"+n.Name] || (n.Target != "" && seen["t:"+n.Target]) {
			return nil, fmt.Errorf("site %s names node %q or target %q twice", name, n.Name, n.Target)
		}
		seen["n:"+n.Name], seen["t:"+n.Target] = true, true
		// The carrel name adds s<id>- in front, so the own name leaves room.
		if !nodeName.MatchString(n.Name) || len(n.Name) > maxPairedNodeName {
			return nil, fmt.Errorf("node name %q of site %s is not a node name of at most %d characters", n.Name, name, maxPairedNodeName)
		}
		if kind == siteKindLab && !labNodeTarget(n) {
			return nil, fmt.Errorf("node %s of site %s needs a node-name target that is not carrel's own, over ssh or agent", n.Name, name)
		}
		stored = append(stored, n)
	}
	return stored, nil
}

// PairedSiteState moves a site to pending, active or revoked.
func (s *Store) PairedSiteState(id int, state string) error {
	if err := s.outsideTransaction(); err != nil {
		return err
	}
	if state != sitePending && state != siteActive && state != siteRevoked {
		return fmt.Errorf("site state %q is not pending, active or revoked", state)
	}
	res, err := s.q.ExecContext(context.Background(), `UPDATE paired_sites SET state=? WHERE id=?`, state, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no paired site %d", id)
	}
	s.reloadPairedSites()
	return nil
}

// pairedSites are the stored sites in every state, in id order.
func (s *Store) pairedSites() []site {
	s.paired.mu.RLock()
	defer s.paired.mu.RUnlock()
	return append([]site(nil), s.paired.sites...)
}

// queryPairedSites reads every row. A row carrel cannot read is no site; it
// is logged and must not stop the start.
func (s *Store) queryPairedSites() []site {
	out := []site{}
	for _, r := range s.Rows(`SELECT id,kind,tenant,state,name,prefix,nodes FROM paired_sites ORDER BY id`) {
		var nodes []NodeConfig
		if err := json.Unmarshal([]byte(str(r["nodes"])), &nodes); err != nil {
			slog.Error("paired_site_unreadable", "id", num(r["id"]), "error", err)
			continue
		}
		out = append(out, site{Name: str(r["name"]), Kind: str(r["kind"]), Owner: int(num(r["tenant"])), ID: int(num(r["id"])),
			State: str(r["state"]), Prefix: str(r["prefix"]), Nodes: nodes})
	}
	return out
}

// storedSites are the stored sites carrel can use, in id order: each row
// with a valid name, an owner and nodes whose carrel names (pairedNodeName)
// are node names. A row whose site name, node name or node target a config
// site or an earlier row already uses is left out and logged, so a stored
// site never stands in for a lab site or takes a lab node's agent route.
//
// A private site's node is rebuilt from its own name alone: its target is
// its carrel name and it is reached only through its agent, whatever the
// row stored (PLAN 8.4).
func (p *Platform) storedSites() []site {
	if p.Store == nil {
		return nil
	}
	names, nodes, targets := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, s := range p.configSites() {
		names[s.Name] = true
		for _, n := range s.Nodes {
			nodes[n.Name], targets[n.Target] = true, true
		}
	}
	// Active rows reserve their names and targets first, so a pending or
	// revoked row never pushes an active one out.
	rows := p.Store.pairedSites()
	slices.SortStableFunc(rows, func(a, b site) int { return boolOrder(a.State != siteActive, b.State != siteActive) })
	out := []site{}
	for _, v := range rows {
		clash := names[v.Name] || v.ID <= 0 || v.Owner <= 0 || !sitePattern.MatchString(v.Name) || len(v.Nodes) == 0
		built, seen := []NodeConfig{}, map[string]bool{}
		for _, n := range v.Nodes {
			name := pairedNodeName(v.ID, n.Name)
			if v.Kind == siteKindPrivate {
				n = NodeConfig{Name: n.Name, Target: name, Transport: "agent"}
			}
			clash = clash || !nodeName.MatchString(n.Name) || !nodeName.MatchString(name) || nodes[name] || !labNodeTarget(n) ||
				targets[n.Target] || seen["n:"+name] || seen["t:"+n.Target]
			seen["n:"+name], seen["t:"+n.Target] = true, true
			n.Name = name
			built = append(built, n)
		}
		if clash {
			// Sites runs on every node lookup: log a refused row once.
			if _, logged := p.refusedSites.LoadOrStore(v.ID, true); !logged {
				slog.Error("paired_site_refused", "site", v.Name, "id", v.ID)
			}
			continue
		}
		names[v.Name] = true
		for _, n := range built {
			nodes[n.Name], targets[n.Target] = true, true
		}
		v.Nodes = built
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b site) int { return a.ID - b.ID })
	return out
}

func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// privateSites are the usable private sites in one of the given states.
// They are never in Sites: a member's host gets no other tenant's state,
// no plugin, backup or quota sweep and no agent route until a caller that
// is scoped to its owner asks for it (PLAN 8.4, #1090).
func (p *Platform) privateSites(states ...string) []site {
	// A restore holds every private site (#1237): the archive may show one
	// active that was revoked after it, so none gets a peer, a route, an
	// agent sign-in or a certificate until an admin lifts the hold. A caller
	// that also asks for other states (site_revoke, site listings) still
	// sees them.
	if len(states) == 1 && states[0] == siteActive && p.privateSitesHeld.Load() {
		return []site{}
	}
	out := []site{}
	for _, s := range p.storedSites() {
		if s.Kind == siteKindPrivate && slices.Contains(states, s.State) {
			out = append(out, s)
		}
	}
	return out
}

// siteHeld is how an active private site shows while the restore hold is
// set (#1246): its row says active, but it has no route or peer.
const siteHeld = "held"

// privateSiteState is a private site's state as members and admins see it.
func (p *Platform) privateSiteState(s site) string {
	if s.State == siteActive && p.privateSitesHeld.Load() {
		return siteHeld
	}
	return s.State
}

// restoreHoldKind is the site row a restore from the nightly archive leaves
// (install-control.py) and reconcile_run with restore_done removes (#1237).
const restoreHoldKind, restoreHoldID = "restore", "private_sites_hold"

// loadRestoreHold reads the hold at startup.
func (p *Platform) loadRestoreHold() {
	held := p.Store.SiteGet(restoreHoldKind, restoreHoldID) != nil
	p.privateSitesHeld.Store(held)
	if held {
		slog.Warn("private_sites_held", "reason", "restored from the nightly archive; reapply later revocations, then reconcile_run with restore_done")
	}
}

// releaseRestoreHold lifts the hold for a reconcile_run with restore_done:
// the reconcile sees the sites again, but the row stays until
// commitRestoreRelease, so a crash in the pass restarts held and a redeem
// still waits (#1246). A reconcile_run the archive caught never gets here:
// the installer ends it (#1237).
func (p *Platform) releaseRestoreHold() (D, bool) {
	hold := p.Store.SiteGet(restoreHoldKind, restoreHoldID)
	if hold == nil && !p.privateSitesHeld.Load() {
		return nil, false
	}
	p.privateSitesHeld.Store(false)
	return hold, true
}

// commitRestoreRelease ends the hold once every node took the release.
func (p *Platform) commitRestoreRelease() {
	p.Store.SiteRemove(restoreHoldKind, restoreHoldID)
}

// restoreHeld says whether the hold is in force or a release of it is still
// unconfirmed: the row is the authority for certificates.
func (p *Platform) restoreHeld() bool {
	return p.privateSitesHeld.Load() || p.Store.SiteGet(restoreHoldKind, restoreHoldID) != nil
}

// reapplyRestoreHold puts a lifted hold back as it was.
func (p *Platform) reapplyRestoreHold(hold D) {
	if hold == nil {
		hold = D{"at": now()}
	}
	p.Store.SitePut(restoreHoldKind, restoreHoldID, hold)
	p.privateSitesHeld.Store(true)
}
