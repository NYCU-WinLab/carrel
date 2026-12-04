package carrel

import (
	"fmt"
	"log/slog"
	"net/netip"
)

// siteKeysKind holds each private site's WireGuard public key, by site id:
// the key its agent reports on every poll (#1108). The exit node keeps its
// own private key; carrel never holds one.
const siteKeysKind = "site_keys"

// recordSiteKey keeps the key a private site's agent reports. Only an
// active private site's node may set it, and only a well formed key; a key
// another site already uses is refused, since 2 peers cannot share one.
func (p *Platform) recordSiteKey(node, key string) {
	if !wgKey.MatchString(key) {
		return
	}
	for _, s := range p.privateSites(siteActive) {
		if !s.has(node) {
			continue
		}
		if str(p.Store.SiteGet(siteKeysKind, str(s.ID))["key"]) == key {
			return
		}
		for _, other := range p.privateSites(siteActive) {
			if other.ID != s.ID && str(p.Store.SiteGet(siteKeysKind, str(other.ID))["key"]) == key {
				slog.Warn("site_key_taken", "site", s.Name)
				return
			}
		}
		// A poll never waits for the writer: an operation that holds it may
		// be waiting for this very agent's job. The next poll tries again.
		if !p.writer.TryLock() {
			return
		}
		for _, other := range p.privateSites(siteActive) {
			if other.ID != s.ID && str(p.Store.SiteGet(siteKeysKind, str(other.ID))["key"]) == key {
				p.writer.Unlock()
				slog.Warn("site_key_taken", "site", s.Name)
				return
			}
		}
		p.Store.SitePut(siteKeysKind, str(s.ID), D{"key": key})
		p.writer.Unlock()
		slog.Info("site_key_recorded", "site", s.Name)
		return
	}
}

// sitePeers are the exit node's private-site peers (PLAN 8.4, #1108): one
// per active private site whose agent reported its key, with the owner's
// /24 in the site's pool and the owner's lab /24. A pending or revoked
// site, or one with no key yet, has none. No IPv6 for private sites.
func (e *Execution) sitePeers() []D {
	out, keys := []D{}, map[string]bool{}
	for _, s := range e.P.privateSites(siteActive) {
		key := str(e.S.SiteGet(siteKeysKind, str(s.ID))["key"])
		prefix := privateTenantPrefix(s.Prefix, s.Owner)
		p, err := netip.ParsePrefix(s.Prefix)
		// A repeated key would fail the exit node's whole star, so only the
		// first site keeps it.
		if key == "" || prefix == "" || err != nil || keys[key] || !e.ownerActive(s) {
			continue
		}
		keys[key] = true
		// network_access is sent, never left to the node's default (#1146):
		// a site reaches its owner's lab /24, as PLAN 8.4 says.
		out = append(out, D{"site": int(p.Addr().As4()[1]), "public_key": key, "prefix": prefix,
			"owner_lab_prefix": fmt.Sprintf("10.200.%d.0/24", s.Owner), "network_access": "tenant"})
	}
	return out
}

// siteJumpAddress is the platform SSH jump host (CT 102), which a private
// site reaches over its tunnel.
const siteJumpAddress = "10.200.0.4"

// sitePort is the exit node's WireGuard port for the private sites
// (node-agent.py SITE_PORT).
const sitePort = 31300

// recordSiteHub keeps the exit node's key for the private-site star, from
// the home site's reconcile reply (#1182), as recordIPv6 does for its
// tunnel. No report means no site peer, so nothing is kept.
func (e *Execution) recordSiteHub(node any) {
	report := obj(obj(node)["sites"])
	switch {
	case wgKey.MatchString(str(report["public_key"])):
		e.S.SitePut("site_hub", "exit", D{"public_key": str(report["public_key"]), "port": integer(report["port"])})
	case report["error"] != nil:
		slog.Warn("site_hub_failed", "error", str(report["error"]))
	default:
		e.S.SiteRemove("site_hub", "exit")
	}
}

// labPeer is a private site's end of its tunnel (#1182): the exit node's key
// and address, and the lab addresses the site may reach through it, its
// owner's lab /24 and the jump host. nil until the exit node has reported.
func (e *Execution) labPeer(st site) D {
	hub := e.S.SiteGet("site_hub", "exit")
	address := e.P.home().PublicAddress
	if !wgKey.MatchString(str(hub["public_key"])) || address == "" {
		return nil
	}
	allowed := []string{fmt.Sprintf("10.200.%d.0/24", st.Owner), siteJumpAddress + "/32"}
	// Public flows to the site's machines come from these (#1102). Only
	// then: a site agent older than that refuses the addresses.
	port, name := e.siteEntries(st)
	if port {
		allowed = append(allowed, siteEntryAddress+"/32")
	}
	if name {
		allowed = append(allowed, siteGatewayAddress+"/32")
	}
	return D{"public_key": str(hub["public_key"]), "endpoint": fmt.Sprintf("%s:%d", address, sitePort), "allowed_ips": allowed}
}
