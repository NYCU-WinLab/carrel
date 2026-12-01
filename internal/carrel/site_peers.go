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
