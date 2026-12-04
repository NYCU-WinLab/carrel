package carrel

import (
	"log/slog"
	"sort"
	"strings"
	"time"
)

func (e *Execution) Admin(tool string, a, w D) D {
	dry := boolean(a["dry_run"])
	switch tool {
	case "tenant_list", "usage_report":
		out := []D{}
		grace := map[int]D{}
		if tool == "tenant_list" {
			for _, r := range e.S.Rows("SELECT n,grace_started_at,grace_reason FROM tenants") {
				grace[integer(r["n"])] = r
			}
		}
		for _, t := range e.S.Tenants() {
			if tool == "tenant_list" {
				out = append(out, merge(t, D{"quota": e.Quota(t, "")}, e.graceFields(grace[integer(t["n"])])))
			} else {
				out = append(out, D{"slug": t["slug"], "quota": e.Quota(t, "")})
			}
		}
		if tool == "usage_report" {
			return D{"tenants": out, "skills": e.skillUsage()}
		}
		return D{"tenants": out}
	case "node_list":
		nodes := []D{}
		for _, n := range e.P.Nodes() {
			entry := D{"name": n.Name, "target": n.Target, "drained": e.drained(n.Name)}
			if e.P.onAgent(n.Name) {
				// The agent's own report: a node left on another protocol or
				// release shows here (#561), also when it cannot run inventory.
				status := e.P.Hub.Status(n.Name, time.Now())
				entry["agent"] = status
				if status["connected"] != true {
					entry["error"] = D{"code": "agent_not_connected", "message": "The node's agent is not polling; see agent.protocol and agent.last_poll"}
					nodes = append(nodes, entry)
					continue
				}
			}
			// capacity is what admission makes of the inventory: committed
			// against limits, and how full the node's storage really is.
			var inventory any
			if r := attempt(func() { inventory = e.Call(D{"op": "inventory"}, n.Target) }); r != nil {
				if !e.P.onAgent(n.Name) {
					panic(r)
				}
				// An agent node that stops answering does not hide the others.
				code := "backend_unavailable"
				if f, ok := r.(Failure); ok {
					code, _ = obj(f.Result["error"])["code"].(string)
				}
				entry["error"] = D{"code": code, "message": "The node's agent did not answer inventory"}
				nodes = append(nodes, entry)
				continue
			}
			reservations, snapshots := e.nodeLoad(n, nil)
			programs := obj(obj(inventory)["programs"])
			entry = merge(entry, D{"capacity": summarize(obj(inventory), reservations, snapshots, time.Now(), n.Private), "inventory": inventory,
				"programs": programs, "programs_current": programs["version"] == Version && programs["intact"] == true})
			// Whether the node holds the last state this control plane sent
			// it; unknown until this process has reconciled the node (#603).
			if sent, ok := e.P.desired.Load(n.Name); ok {
				entry["desired_current"] = obj(obj(inventory)["desired"])["revision"] == sent
			}
			// The Proxmox services the node needs; unknown for a node whose
			// programs predate the report (#879).
			if services, ok := obj(inventory)["services"].(map[string]any); ok {
				entry["services_ok"] = servicesActive(services)
			}
			nodes = append(nodes, entry)
		}
		// A node whose programs came from another release than the control
		// plane is listed, so a half finished upgrade or rollback shows (#555).
		stale := []any{}
		for _, n := range nodes {
			if n["programs_current"] != true {
				stale = append(stale, n["name"])
			}
		}
		// A node behind on its desired state: its last reconcile failed, so
		// a reboot would replay an older one.
		lagging := []any{}
		for _, n := range nodes {
			if n["desired_current"] == false {
				lagging = append(lagging, n["name"])
			}
		}
		if len(lagging) > 0 {
			slog.Warn("nodes_lagging", "nodes", lagging)
		}
		// A node with a Proxmox service down reports guests as unknown and may
		// have lost its firewall rules (#879).
		degraded := []any{}
		for _, n := range nodes {
			if n["services_ok"] == false {
				degraded = append(degraded, n["name"])
			}
		}
		if len(degraded) > 0 {
			slog.Warn("nodes_services_down", "nodes", degraded)
		}
		if len(nodes) == 1 {
			out := D{"inventory": nodes[0]["inventory"], "capacity": nodes[0]["capacity"], "control_plane": Build(), "programs": nodes[0]["programs"], "stale_nodes": stale, "lagging_nodes": lagging, "degraded_nodes": degraded}
			for _, k := range []string{"agent", "error", "desired_current", "services_ok"} {
				if v, ok := nodes[0][k]; ok {
					out[k] = v
				}
			}
			return out
		}
		return D{"inventory": nodes[0]["inventory"], "nodes": nodes, "control_plane": Build(), "stale_nodes": stale, "lagging_nodes": lagging, "degraded_nodes": degraded}
	case "machine_migrate":
		return e.PlanMigration(a)
	case "node_drain", "node_undrain":
		return e.DrainNode(tool, a, w)
	case "site_revoke":
		return e.RevokeSite(a)
	case "site_access_set":
		return e.SiteAccessSet(a)
	case "machine_ca_backfill":
		return e.CABackfill(a, w)
	case "machine_unfence":
		return e.UnfenceMachine(a, w)
	case "plugin_record_forget":
		return e.ForgetPluginRecord(a)
	case "platform_power":
		return e.PlatformPower(a, w)
	case "reconcile_run":
		if dry {
			counts := D{}
			for k, v := range e.S.Desired() {
				counts[k] = len(arr(v))
			}
			return D{"dry_run": true, "result": counts}
		}
		var released bool
		var hold D
		if boolean(a["restore_done"]) {
			if hold, released = e.P.releaseRestoreHold(); released {
				// The reconcile must see the sites to give them back their
				// peers; one that fails leaves them held, for a retry.
				defer func() {
					if problem := recover(); problem != nil {
						if _, failed := e.holdAgain(hold); failed != nil {
							slog.Warn("private_sites_withdraw_failed", "error", describe(failed))
						}
						panic(problem)
					}
				}()
			}
		}
		r := e.Reconcile()
		var missed []string
		var withdrawn D
		var withdrawFailure any
		if released {
			// A node that missed the release, or an exit node that could not
			// apply the sites, would serve them half (#1246): hold them all
			// again, and end the hold only after a clean pass.
			for _, n := range arr(r["unreachable_nodes"]) {
				missed = append(missed, str(n))
			}
			missed = append(missed, e.siteApplyFailures(r)...)
			if len(missed) > 0 {
				withdrawn, withdrawFailure = e.holdAgain(hold)
				released = false
			} else {
				e.P.commitRestoreRelease()
			}
		}
		e.RefreshStorage()
		out := D{"dry_run": false, "result": r, "cloud_init_collected": e.CollectCloudInit(), "disk_volumes_collected": e.CollectDiskVolumes()}
		if released {
			out["private_sites_released"] = true
		} else if e.P.privateSitesHeld.Load() {
			out["private_sites_held"] = true
			if len(missed) > 0 {
				out["release_missed_nodes"] = missed
				out["next_action"] = "Bring back or fix the nodes in release_missed_nodes, then run reconcile_run with restore_done again"
				if withdrawFailure != nil {
					out["private_sites_withdraw_error"] = describe(withdrawFailure)
				} else if left := e.siteApplyFailures(withdrawn); len(left) > 0 {
					out["private_sites_withdraw_error"] = "the exit node could not withdraw the sites: " + strings.Join(left, ", ")
				}
			}
		}
		if gone := e.SweepDeletedMachines(); len(gone) > 0 {
			out["deleted_records_removed"] = gone
		}
		// Also a side task: a plugin that does not answer keeps every record.
		var dropped []D
		if problem := attempt(func() { dropped = e.SweepMissingSnapshots() }); problem != nil {
			out["snapshot_records_error"] = describe(problem)
		} else if len(dropped) > 0 {
			out["snapshot_records_dropped"] = dropped
		}
		// The sweep is a side task: a backup server that does not answer
		// must not fail a reconcile that already ran.
		var swept D
		if problem := attempt(func() { swept = e.SweepBackups() }); problem != nil {
			swept = D{"error": describe(problem)}
		}
		if swept != nil {
			out["backups_swept"] = swept
		}
		return out
	case "zone_add", "zone_list", "zone_remove":
		return e.ZoneAction(tool, a, w)
	case "source_add":
		return e.SourceAction(a, w)
	case "machine_import":
		return e.MachineImport(a, w)
	case "domain_proxy":
		return e.DomainProxy(a, w)
	case "domain_transfer":
		return e.DomainTransfer(a, w)
	case "request_list_all":
		return D{"requests": publicRequests(e.S.Objects("requests"))}
	case "request_approve", "request_reject":
		r := e.S.Get("requests", str(a["id"]))
		if r == nil {
			fail("not_found", "Request not found")
		}
		if r["status"] != "pending" {
			fail("conflict", "Request is already decided")
		}
		t := e.S.TenantN(integer(r["tenant_n"]))
		if r["kind"] != "domain" && boolean(a["adopt"]) {
			fail("invalid", "adopt applies only to domain requests", D{"recovery": "revise_request"})
		}
		if r["kind"] == "domain" {
			return e.approveDomain(tool, a, w, r, t)
		}
		if r["kind"] == "public_ip" {
			return e.approvePublicIP(tool, a, w, r, t)
		}
		if r["kind"] == "port" {
			return e.approvePort(tool, a, w, r, t)
		}
		if r["kind"] == siteRequestKind {
			return e.approveSiteRequest(tool, dry, w, r, t)
		}
		if r["kind"] == privateSiteRequest {
			if tool == "request_approve" {
				return e.approvePrivateSite(dry, w, r, t)
			}
			e.decideRequest(tool, dry, w, r, nil)
			return D{"request": publicRequests([]D{r})[0], "dry_run": dry}
		}
		dim := str(r["dimension"])
		site := str(r["site"])
		if tool == "request_approve" {
			if site != "" {
				e.quotaSite(t, dim, r)
			}
			e.validateQuotaLimit(t, dim, r["amount"], true, site)
			validateGrantExpiry(r["until"])
			e.checkExpiring(t, dim, site)
		}
		// Read before the transaction: it holds the store's only connection.
		previous := e.limitAt(t, dim, site)
		_, overridden := e.S.Get(SiteQuotaKind, siteQuotaID(integer(t["n"]), site))[dim]
		if !dry {
			e.Transaction(func(tx *Execution) {
				if tool == "request_approve" {
					r["previous_limit"] = previous
					if site != "" {
						r["previous_override"] = overridden
						tx.setSiteLimit(t, site, dim, r["amount"])
					} else {
						limits := obj(t["quota"])
						limits[dim] = r["amount"]
						tx.S.Exec("UPDATE tenants SET quota=? WHERE n=?", string(encoded(limits)), t["n"])
					}
					r["status"] = "approved"
				} else {
					r["status"] = "rejected"
				}
				r["decided_by"] = w["sub"]
				tx.Put("requests", r["id"], integer(t["n"]), r)
			})
		} else if tool == "request_approve" {
			if site == "" {
				obj(t["quota"])[dim] = r["amount"]
			}
			r["status"] = "planned_approval"
		} else {
			r["status"] = "planned_rejection"
		}
		return D{"request": without(r, "idempotency_key", "fingerprint"), "dry_run": dry, "quota_after": e.Quota(t, "")}
	}
	t := find(e.S.Tenants(), func(t D) bool { return t["slug"] == a["tenant"] })
	if t == nil {
		fail("not_found", "Tenant not found")
	}
	switch tool {
	case "quota_set":
		dim := str(a["dimension"])
		site := e.quotaSite(t, dim, a)
		e.validateQuotaLimit(t, dim, a["amount"], false, site)
		e.checkExpiring(t, dim, site)
		limits := merge(obj(t["quota"]), D{dim: a["amount"]})
		if num(limits["public_ports"]) > 10 || num(limits["networks"]) > 99 || num(limits["machines"]) > 100 {
			fail("invalid", "Quota exceeds address plan")
		}
		if num(limits[dim]) < num(e.Usage(t, site)[dim]) {
			fail("conflict", "New limit is below existing allocations")
		}
		if site != "" {
			// The tenant's own limits stay as they are: the site's row holds the change.
			if !dry {
				e.setSiteLimit(t, site, dim, a["amount"])
			}
			after := e.Quota(t, site)
			if dry {
				// Nothing was written: show the site's numbers as they would stand.
				obj(after["limit"])[dim] = a["amount"]
				obj(after["remaining"])[dim] = num(a["amount"]) - num(obj(after["used"])[dim])
			}
			return D{"dry_run": dry, "site": site, "quota_after": after}
		}
		if !dry {
			e.S.Exec("UPDATE tenants SET quota=? WHERE n=?", string(encoded(limits)), t["n"])
		}
		t["quota"] = limits
	case "tenant_suspend":
		if !dry {
			e.suspendTenant(t)
		}
	case "tenant_resume":
		// The way back from tenant_suspend and the alumni schedule (#856).
		// Machines stay stopped; the owner starts them. A grace still
		// recorded is cleared, so the schedule starts a new one if Keycloak
		// still says the tenant left.
		if t["status"] != "suspended" {
			fail("conflict", "Tenant is not suspended", D{"recovery": "revise_request"})
		}
		if !dry {
			e.S.Exec("UPDATE tenants SET status='active',grace_started_at=NULL,grace_reason=NULL WHERE n=? AND status='suspended'", t["n"])
			e.P.invalidateInventory()
			if err := attempt(func() { e.Reconcile() }); err != nil {
				slog.Warn("resume_reconcile_failed", "tenant", t["n"], "error", describe(err))
			}
			t["status"] = "active"
		}
	}
	return D{"dry_run": dry, "quota_after": e.Quota(t, "")}
}
func validateDimension(dim string) {
	if _, ok := DefaultQuota[dim]; !ok {
		fail("invalid", "Quota dimension is not available")
	}
}
func (e *Execution) checkExpiring(t D, dim, site string) {
	if find(e.S.Objects("requests", integer(t["n"])), func(r D) bool {
		return r["status"] == "approved" && str(r["until"]) != "" && r["dimension"] == dim && str(r["site"]) == site
	}) != nil {
		fail("conflict", "An expiring grant controls this dimension")
	}
}
func (e *Execution) ExpireGrants() {
	for _, r := range e.S.Objects("requests") {
		if r["status"] != "approved" || str(r["until"]) == "" || parseExpiry(str(r["until"])).After(time.Now()) {
			continue
		}
		t := e.S.TenantN(integer(r["tenant_n"]))
		site := str(r["site"])
		if site == "" {
			obj(t["quota"])[str(r["dimension"])] = r["previous_limit"]
		}
		e.Transaction(func(tx *Execution) {
			if site != "" {
				// A site that had no override of its own follows the tenant limit again.
				var restore any = r["previous_limit"]
				if had, _ := r["previous_override"].(bool); !had {
					restore = nil
				}
				tx.setSiteLimit(t, site, str(r["dimension"]), restore)
			} else {
				tx.S.Exec("UPDATE tenants SET quota=? WHERE n=?", string(encoded(t["quota"])), t["n"])
			}
			r["status"] = "expired"
			tx.Put("requests", r["id"], integer(t["n"]), r)
		})
		e.S.Log("system", t["n"], "quota_expired", D{"request": r["id"]}, "ok")
	}
}

// graceFields shows a tenant's alumni grace: when it started (RFC 3339 or
// null), why, and the date the machines stop (start plus alumni_grace_days).
func (e *Execution) graceFields(t D) D {
	out := D{"grace_started_at": nil, "grace_reason": nil, "stop_after": nil}
	if t["grace_started_at"] == nil {
		return out
	}
	start := time.Unix(int64(integer(t["grace_started_at"])), 0).UTC()
	days := e.P.Config.AlumniGraceDays
	if days <= 0 {
		days = defaultAlumniGrace
	}
	out["grace_started_at"] = start.Format(time.RFC3339)
	out["stop_after"] = start.AddDate(0, 0, days).Format(time.RFC3339)
	if t["grace_reason"] != nil {
		out["grace_reason"] = str(t["grace_reason"])
	}
	return out
}

// servicesActive reports whether every service a node lists is active. An
// empty list is not healthy: the node should always name at least pve-cluster.
func servicesActive(services map[string]any) bool {
	if len(services) == 0 {
		return false
	}
	for _, state := range services {
		if state != "active" {
			return false
		}
	}
	return true
}

// suspendTenant stops every machine of the tenant and suspends it, as
// tenant_suspend does; the alumni schedule uses it too (#864).
func (e *Execution) suspendTenant(t D) {
	for _, m := range e.S.Objects("machines", integer(t["n"])) {
		// A database branch still copying has no VM to stop yet; its create
		// step refuses the suspended tenant (RequireActive), #1265. Once
		// copied, create may have reached the node, so it stops as any VM.
		if m["branch_copy"] == "pending" {
			continue
		}
		stop := func() { e.Call(D{"op": "action", "machine": m, "action": "stop"}) }
		// A private site's host may be off or revoked: the suspension
		// stands, and the site loses its tunnel and entries. A copied
		// branch may still be the untagged clone, which the node refuses
		// to touch; it has onboot 0 and create refuses the tenant now.
		if e.P.siteOf(m).Kind == siteKindPrivate || m["branch_copy"] != nil {
			if err := attempt(stop); err != nil {
				slog.Warn("suspend_private_stop_failed", "tenant", t["n"], "vmid", m["vmid"], "error", describe(err))
			}
		} else {
			stop()
		}
		m = merge(m, D{"state": "stopped", "power_state": "stopped", "onboot": false, "ssh_ready": false})
		e.Put("machines", m["vmid"], integer(t["n"]), m)
		e.P.notifyReport(integer(m["vmid"]))
	}
	e.S.Exec("UPDATE tenants SET status='suspended' WHERE n=?", t["n"])
	e.P.invalidateInventory()
	// The gateway answers delegated names it knows itself (#166):
	// it must forget the suspended tenant's names now. The suspension
	// stands if it is unreachable; the maintenance pass retries.
	if err := attempt(func() { e.Reconcile() }); err != nil {
		slog.Warn("suspend_reconcile_failed", "tenant", t["n"], "error", describe(err))
	}
}

// holdAgain puts a lifted restore hold back after a reconcile_run with
// restore_done that a node missed, and reconciles once more with the hold
// set, so the nodes that took the release drop the sites' peers again
// (#1246). It returns that pass and its failure: the hold stays either way,
// and the next reconcile withdraws the peers.
func (e *Execution) holdAgain(hold D) (D, any) {
	e.P.reapplyRestoreHold(hold)
	var r D
	failure := attempt(func() { r = e.Reconcile() })
	return r, failure
}

// siteApplyFailures names the nodes whose reconcile reply says the
// private-site star could not be applied (node-agent.py "sites"). The exit
// node's reply is result.node on every site size, and also in result.nodes
// when the lab has more than 1 node.
func (e *Execution) siteApplyFailures(r D) []string {
	failed := map[string]bool{}
	for name, node := range obj(r["nodes"]) {
		if obj(obj(node)["sites"])["error"] != nil {
			failed[name] = true
		}
	}
	if obj(obj(r["node"])["sites"])["error"] != nil {
		failed[e.P.home().first().Name] = true
	}
	out := []string{}
	for name := range failed {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
