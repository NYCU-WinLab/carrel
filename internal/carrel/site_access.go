package carrel

import (
	"encoding/json"
	"slices"
	"strings"
)

// Site access (PLAN 6.10, #1409): who may use a lab site. The rule is a
// site-table row of kind siteAccessKind keyed by site name, like a zone, so
// it works for config and stored sites alike. No row means open. Nothing
// reads it yet; usableSites will.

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
