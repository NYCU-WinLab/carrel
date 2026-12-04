package carrel

import "slices"

// ForgetPluginRecord drops a plugin object record whose machine is gone
// (#680.1). A record of a kind that holds delete outlives its machine when the
// sweep drops a VM that vanished outside carrel: it keeps charging the tenant
// and counting against node disk, and the plugin's own delete needs the
// machine, so no member can clear it. An admin who has checked the storage
// forgets the record here. Only the record goes: carrel asks no plugin to
// delete anything, so an object that still exists must be removed by hand.
// It runs under the writer lock, so no machine can take the VMID meanwhile.
func (e *Execution) ForgetPluginRecord(a D) D {
	t := find(e.S.Tenants(), func(t D) bool { return t["slug"] == a["tenant"] })
	if t == nil {
		fail("not_found", "Tenant not found")
	}
	n, vmid, name := integer(t["n"]), integer(a["vmid"]), str(a["record"])
	plugin, kind := str(a["plugin"]), str(a["kind"])
	if a["confirm"] != name {
		fail("invalid", "confirm must equal the record name", D{"recovery": "revise_request"})
	}
	// Two plugins may each keep a record of the same name on one VMID: the
	// plugin and kind name exactly one.
	var found *pluginObject
	for _, o := range rowsOf[pluginObject](e.S, pluginObjectRows, n) {
		if o.Plugin == plugin && o.Kind == kind && o.VMID == vmid && o.Name == name && !o.Gone && !isFrozenRecord(o) {
			found = &o
			break
		}
	}
	if found == nil {
		fail("not_found", "No plugin record of that name on that VMID in the tenant", D{"recovery": "revise_request"})
	}
	if m := e.S.Get("machines", str(vmid)); m != nil || frozenRow(e.S, vmid) != nil {
		fail("conflict", "The machine still exists; delete the object through its plugin", D{"recovery": "revise_request"})
	}
	if found.DeletingBy != "" {
		// A delete that failed after its start was sent, with no end heard,
		// may still run on the node until the plugin run limit ends it. Past
		// that limit, or once its row is pruned (30 days), nothing runs.
		if op := e.S.Get("operations", found.DeletingBy); op != nil {
			plug := obj(op["plugin"])
			unended := boolean(plug["start_sent"]) && !boolean(plug["ended"])
			since := num(plug["started_at"])
			if since == 0 {
				since = num(op["updated_at"])
			}
			if !slices.Contains(terminal, str(op["state"])) || (unended && now()-since < pluginMaxRun.Seconds()) {
				fail("conflict", "A delete of this record may still run on its node; wait for it to end, at most the plugin run limit of 2 hours", D{"recovery": "retry", "operation": found.DeletingBy, "retry_after_seconds": int(pluginMaxRun.Seconds())})
			}
		}
	}
	out := D{"tenant": t["slug"], "vmid": vmid, "record": merge(pluginObjectView(*found), D{"plugin": found.Plugin, "kind": found.Kind, "holds": found.Holds, "charge": anyMap(found.Charge)}), "storage": "unchanged: carrel deletes no object, remove one that still exists by hand"}
	if boolean(a["dry_run"]) {
		return merge(out, D{"dry_run": true, "forgotten": false})
	}
	e.S.Remove(pluginObjectRows, found.ID)
	return merge(out, D{"dry_run": false, "forgotten": true, "quota_after": e.Quota(t, "")})
}
