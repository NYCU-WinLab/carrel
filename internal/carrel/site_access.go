package carrel

import (
	"encoding/json"
	"slices"
	"strings"
)

// Site access (PLAN 6.10, #1409): who may use a lab site. The rule is a
// site-table row of kind siteAccessKind keyed by site name, like a zone, so
// it works for config and stored sites alike. No row means open. usableSites
// applies it.

const siteAccessKind = "site_access"

// Site access modes.
const (
	siteOpen    = "open"    // every tenant
	siteLimited = "limited" // only the tenants and groups the rule names
	siteRequest = "request" // like limited until a grant opens it to more
)

// siteAccess is the access rule of one site. Groups are path.Match patterns
// over group names with any leading "/" removed, as MemberGroups in oidc.go.
type siteAccess struct {
	Site    string   `json:"site"`
	Mode    string   `json:"mode"`
	Tenants []int    `json:"tenants,omitempty"`
	Groups  []string `json:"groups,omitempty"`
}

// siteAccessOf reads the rule of a site. A missing row, or a row with no
// known mode, is open.
func (e *Execution) siteAccessOf(site string) siteAccess {
	r := siteAccess{Site: site, Mode: siteOpen}
	row := e.S.SiteGet(siteAccessKind, site)
	if row == nil {
		return r
	}
	must(json.Unmarshal(encoded(row), &r))
	r.Site = site
	if r.Mode != siteLimited && r.Mode != siteRequest {
		r.Mode = siteOpen
	}
	return r
}

// siteOpenTo reports whether the tenant may use the site. A tenant record
// is matched by its number "n" and by its "groups" list, if it has one.
func (e *Execution) siteOpenTo(site string, tenant D) bool {
	r := e.siteAccessOf(site)
	if r.Mode == siteOpen {
		return true
	}
	if slices.Contains(r.Tenants, integer(tenant["n"])) {
		return true
	}
	for _, g := range arr(tenant["groups"]) {
		if s, ok := g.(string); ok && matchesAny(r.Groups, strings.TrimPrefix(s, "/")) {
			return true
		}
	}
	return false
}

// catalogTenant is the tenant a catalog_get call speaks for, or nil when the
// caller has none registered yet.
func (e *Execution) catalogTenant(w, a D) D {
	name := str(a["tenant"])
	for _, s := range subjects(w) {
		t := e.S.Tenant(s[0])
		if t != nil && ((name == "" && s[0] == "user:"+str(w["sub"])) || name == str(t["slug"])) {
			return t
		}
	}
	return nil
}

// catalogSites is p.sites() with each site's access for tenant t (#1418):
// the mode and whether t may use the site. It lists closed sites too, so a
// tenant can see what to ask for, but never the tenants or group patterns of
// the rule. With no tenant the open sites are usable. A request site that t
// cannot use yet points at the request tool.
func (e *Execution) catalogSites(t D) []D {
	list := e.P.sites()
	for _, s := range list {
		name := str(s["name"])
		mode := e.siteAccessOf(name).Mode
		usable := mode == siteOpen || (t != nil && e.siteOpenTo(name, t))
		access := D{"mode": mode, "usable": usable}
		if mode == siteRequest && !usable {
			access["request_with"] = "request_create"
			access["kind"] = "site"
		}
		s["access"] = access
	}
	return list
}
