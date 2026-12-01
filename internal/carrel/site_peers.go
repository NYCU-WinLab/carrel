package carrel

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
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
	out := []D{}
	for _, s := range e.P.privateSites(siteActive) {
		key := str(e.S.SiteGet(siteKeysKind, str(s.ID))["key"])
		prefix := privateTenantPrefix(s.Prefix, s.Owner)
		p, err := netip.ParsePrefix(s.Prefix)
		if key == "" || prefix == "" || err != nil {
			continue
		}
		out = append(out, D{"site": int(p.Addr().As4()[1]), "public_key": key, "prefix": prefix,
			"owner_lab_prefix": fmt.Sprintf("10.200.%d.0/24", s.Owner)})
	}
	return out
}

// siteHubKind holds the exit node's site key and port, as its last
// reconcile reported them (#1182).
const (
	siteHubKind = "site_hub"
	siteHubPort = 31300
	labJumpHost = "10.200.0.4/32"
)

// recordSiteHub keeps the exit node's site key and port from the home
// site's reconcile reply, as recordIPv6 does for the IPv6 tunnel. A reply
// with no key (an error, or an older agent) leaves the last good one.
func (e *Execution) recordSiteHub(node any) {
	report := obj(obj(node)["sites"])
	key := str(report["public_key"])
	if !wgKey.MatchString(key) {
		return
	}
	port := integer(report["port"])
	if port < 1 || port > 65535 {
		return
	}
	e.S.SitePut(siteHubKind, "hub", D{"key": key, "port": port})
}

// labPeer is a private site's peer for the lab: the exit node's key, its
// endpoint and the lab addresses the site may reach, the owner's lab /24
// and the jump host. It is nil until the exit node reported its key, which
// follows the site's own key (#1108). network_access stays per machine on
// the lab side.
func (e *Execution) labPeer(st site) D {
	hub := e.S.SiteGet(siteHubKind, "hub")
	key := str(hub["key"])
	address := e.P.home().PublicAddress
	if key == "" || address == "" || st.Kind != siteKindPrivate ||
		str(e.S.SiteGet(siteKeysKind, str(st.ID))["key"]) == "" {
		return nil
	}
	port := integer(hub["port"])
	if port == 0 {
		port = siteHubPort
	}
	return D{"public_key": key, "endpoint": net.JoinHostPort(address, strconv.Itoa(port)),
		"allowed_ips": []string{fmt.Sprintf("10.200.%d.0/24", st.Owner), labJumpHost}}
}
