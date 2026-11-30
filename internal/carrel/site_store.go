package carrel

import (
	"context"
	"encoding/json"
	"fmt"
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

// pairedNodeName is the name a node of a paired site is stored under: the
// site, a dot and the node's own name. The agent hub keys on the bare node
// name, so two sites that both have a "pve1" must not collide. A site name
// is a slug and has no dot, so the first dot splits the two.
func pairedNodeName(site, node string) string { return site + "." + node }

// pairedCache is the active paired sites, shared by a store and the
// transaction views of it. Writes reload it; they refuse to run inside a
// transaction, so a rollback cannot leave it ahead of the table.
type pairedCache struct {
	mu    sync.RWMutex
	sites []site
}

func (s *Store) reloadPairedSites() {
	rows := s.queryActivePairedSites()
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
// nodes are given by their own names and stored namespaced by the site.
func (s *Store) PairedSiteAdd(kind string, tenant int, name, prefix string, nodes []NodeConfig) (int, error) {
	if err := s.outsideTransaction(); err != nil {
		return 0, err
	}
	if kind != siteKindLab && kind != siteKindPrivate {
		return 0, fmt.Errorf("site kind %q is neither lab nor private", kind)
	}
	if name == "" || strings.ContainsAny(name, "./ ") {
		return 0, fmt.Errorf("site name %q is empty or has a dot, slash or space", name)
	}
	stored := []NodeConfig{}
	for _, n := range nodes {
		if n.Name == "" {
			return 0, fmt.Errorf("a node of site %s has no name", name)
		}
		n.Name = pairedNodeName(name, n.Name)
		stored = append(stored, n)
	}
	res, err := s.q.ExecContext(context.Background(), `INSERT INTO paired_sites(kind,tenant,state,name,prefix,nodes) VALUES(?,?,?,?,?,?)`,
		kind, tenant, sitePending, name, prefix, string(encoded(stored)))
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	s.reloadPairedSites()
	return int(id), err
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

// activePairedSites are the stored sites that count: a pending or revoked
// row is kept but never listed.
func (s *Store) activePairedSites() []site {
	s.paired.mu.RLock()
	defer s.paired.mu.RUnlock()
	return append([]site(nil), s.paired.sites...)
}

func (s *Store) queryActivePairedSites() []site {
	out := []site{}
	for _, r := range s.Rows(`SELECT id,kind,tenant,name,prefix,nodes FROM paired_sites WHERE state='active' ORDER BY id`) {
		var nodes []NodeConfig
		if err := json.Unmarshal([]byte(str(r["nodes"])), &nodes); err != nil {
			continue
		}
		out = append(out, site{Name: str(r["name"]), Kind: str(r["kind"]), Owner: int(num(r["tenant"])), ID: int(num(r["id"])),
			Prefix: str(r["prefix"]), Nodes: nodes})
	}
	return out
}
