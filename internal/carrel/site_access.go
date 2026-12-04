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

// siteRequestKind is the kind of a member's request for a site; its
// approval adds the tenant to the site's rule.
const siteRequestKind = "site"

// labSite is the lab site with this name; any other name, a private site
// included, is refused with the list of lab sites.
func (e *Execution) labSite(name string) site {
	s, ok := e.P.siteNamed(name)
	if !ok {
		names := []string{}
		for _, s := range e.P.Sites() {
			names = append(names, s.Name)
		}
		fail("invalid", "Unknown site "+name+"; the sites are "+strings.Join(names, ", "), D{"sites": names, "recovery": "revise_request"})
	}
	return s
}

// putSiteAccess writes the rule of a site.
func (e *Execution) putSiteAccess(r siteAccess) {
	e.S.SitePut(siteAccessKind, r.Site, decode(string(encoded(r))))
}

// SiteAccessSet runs site_access_set: it sets the mode of a site, and the
// tenants (by slug) it names. A list left out stays as it is, an empty one
// clears it, so a mode can change without losing grants. A non-empty groups
// list is refused until group rules are enforced.
func (e *Execution) SiteAccessSet(a D) D {
	dry := boolean(a["dry_run"])
	name := str(a["site"])
	e.labSite(name)
	r := e.siteAccessOf(name)
	r.Mode = str(a["mode"])
	if r.Mode != siteOpen && r.Mode != siteLimited && r.Mode != siteRequest {
		fail("invalid", "mode is open, limited or request", D{"recovery": "revise_request"})
	}
	if a["tenants"] != nil {
		r.Tenants = []int{}
		for _, v := range arr(a["tenants"]) {
			t := find(e.S.Tenants(), func(t D) bool { return t["slug"] == v })
			if t == nil {
				fail("not_found", "Tenant not found: "+str(v))
			}
			if n := integer(t["n"]); !slices.Contains(r.Tenants, n) {
				r.Tenants = append(r.Tenants, n)
			}
		}
	}
	// Group rules are not enforced yet: tenant records carry no groups, so a
	// group rule would match nobody (#1409). Only an empty list, which clears
	// stored groups, is accepted.
	if a["groups"] != nil {
		if len(arr(a["groups"])) > 0 {
			fail("invalid", "Group rules are not enforced yet; name tenants instead, or pass an empty groups list to clear stored groups", D{"recovery": "revise_request"})
		}
		r.Groups = []string{}
	}
	if !dry {
		e.putSiteAccess(r)
	}
	return D{"site_access": decode(string(encoded(r))), "dry_run": dry}
}

// checkSiteRequest refuses a request for a site the tenant cannot ask for:
// an unknown or private one, one with another mode than request, one it
// already uses, or one it has a pending request for. ignore is the request
// being decided.
func (e *Execution) checkSiteRequest(name string, t D, ignore string) {
	e.labSite(name)
	switch mode := e.siteAccessOf(name).Mode; {
	case mode == siteOpen:
		fail("conflict", "Site "+name+" is open to every tenant", D{"recovery": "revise_request"})
	case mode == siteLimited:
		fail("forbidden", "Site "+name+" is limited; an admin sets who may use it", D{"recovery": "revise_request"})
	}
	if e.siteOpenTo(name, t) {
		fail("conflict", "This tenant can already use site "+name, D{"recovery": "revise_request"})
	}
	for _, r := range e.S.Objects("requests", integer(t["n"])) {
		if r["kind"] == siteRequestKind && r["status"] == "pending" && r["site"] == name && r["id"] != ignore {
			fail("conflict", "A pending request already asks for this site", D{"recovery": "revise_request"})
		}
	}
}

var siteRequestFlow = requestKind{
	name: siteRequestKind, noun: "site",
	fingerprint: func(a D) D { return D{"site": a["site"], "reason": a["reason"]} },
	check: func(e *Execution, a, t D) D {
		e.checkSiteRequest(str(a["site"]), t, "")
		return D{"site": str(a["site"])}
	},
}

// SiteRequest files a request to use a site whose mode is request.
func (e *Execution) SiteRequest(a, w, t D) D { return e.FileRequest(siteRequestFlow, a, w, t) }

// approveSiteRequest decides a site request. An approval adds the tenant to
// the site's rule, after the rules are checked again; a rejection only marks
// the request.
func (e *Execution) approveSiteRequest(tool string, dry bool, w, r, t D) D {
	name := str(r["site"])
	if tool == "request_approve" {
		e.checkSiteRequest(name, t, str(r["id"]))
	}
	e.decideRequest(tool, dry, w, r, func(tx *Execution) {
		rule := tx.siteAccessOf(name)
		rule.Tenants = append(rule.Tenants, integer(t["n"]))
		tx.putSiteAccess(rule)
	})
	return D{"request": publicRequests([]D{r})[0], "dry_run": dry}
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
			access["request_with"] = "site_request"
			access["kind"] = "site"
		}
		s["access"] = access
	}
	return list
}
