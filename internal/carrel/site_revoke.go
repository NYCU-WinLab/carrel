package carrel

import "slices"

// RevokeSite ends a private site (PLAN 8.4, #1103). Its certificate is
// refused at its agent's next request, the next reconcile drops its peer
// on the exit node and its routes, and its WireGuard key is forgotten. Its
// machine records stay: the member sees them, and an admin can still read
// them. Revoking a revoked site changes nothing.
func (e *Execution) RevokeSite(a D) D {
	dry := boolean(a["dry_run"])
	name := str(a["site"])
	var st *site
	names := []string{}
	for _, s := range e.P.privateSites(sitePending, siteActive, siteRevoked) {
		names = append(names, s.Name)
		if s.Name == name {
			st = &s
		}
	}
	if st == nil {
		slices.Sort(names)
		fail("not_found", "No private site has that name", D{"sites": names, "recovery": "revise_request"})
	}
	if !dry && a["confirm"] != st.Name {
		fail("invalid", "confirm must equal the site name")
	}
	kept := 0
	for _, m := range e.S.Objects("machines", st.Owner) {
		if st.has(str(m["node"])) {
			kept++
		}
	}
	out := D{"site": st.Name, "state_before": e.P.privateSiteState(*st), "machines_kept": kept, "dry_run": dry}
	if st.State == siteRevoked || dry {
		out["state"] = st.State
		if dry {
			out["state"] = siteRevoked
		}
		return out
	}
	must(e.S.PairedSiteState(st.ID, siteRevoked))
	e.S.SiteRemove(siteKeysKind, str(st.ID))
	// The exit node drops the site's peer and routes now, not at the next
	// maintenance pass; a failure there is retried by that pass.
	_ = attempt(func() { e.Reconcile() })
	out["state"] = siteRevoked
	return out
}
