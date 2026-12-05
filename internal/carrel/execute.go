package carrel

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
)

func (p *Platform) Execute(ctx context.Context, tool string, a, w D) (result D) {
	e := p.execution(ctx)
	defer func() {
		if r := recover(); r != nil {
			logPanic("execute", r, "tool", tool)
			result = p.failureResult(r)
			_ = attempt(func() { e.S.Log(str(w["sub"]), nil, tool, a, str(obj(result["error"])["code"])) })
		}
	}()
	validateBootstrapArguments(tool, a)
	a = e.withPortalKeys(tool, a, w)
	a = e.withCAPrincipal(tool, a, w)
	if !coreTools[tool] {
		if pt := p.pluginTools()[tool]; pt != nil {
			return e.submitPlugin(pt, a, w)
		}
		e.refuseUnreported(tool, w)
	}
	if named("async_tools", tool) && !boolean(a["dry_run"]) {
		var t D
		if named("admin_tools", tool) {
			if !boolean(w["admin"]) {
				fail("forbidden", "admin membership required")
			}
			t = find(e.S.Tenants(), func(t D) bool { return t["slug"] == a["tenant"] })
			if t == nil && (tool == "tenant_suspend" || tool == "machine_migrate") {
				fail("not_found", "Tenant not found")
			}
			if t == nil {
				e.Register(w, "", false)
				t = e.Tenant(w, "")
			}
		} else {
			e.Register(w, str(a["tenant"]), false)
			t = e.Tenant(w, str(a["tenant"]))
		}
		if t["status"] != "active" && tool != "tenant_suspend" {
			fail("forbidden", "Tenant is suspended")
		}
		p.writer.Lock()
		var op D
		err := attempt(func() {
			op = p.Operations.Submit(tool, a, w, t)
			if tool == "tenant_suspend" {
				e.S.Exec("UPDATE tenants SET status='suspending' WHERE n=? AND status='active'", t["n"])
			}
			e.S.Log(str(w["sub"]), t["n"], tool, a, "queued")
		})
		p.writer.Unlock()
		if err != nil {
			panic(err)
		}
		if !named("admin_tools", tool) || tool == "machine_migrate" {
			op = p.Operations.Wait(ctx, t, str(op["id"]), intAt(a, "wait_seconds", 55))
		}
		r := D{"ok": true, "operation": op}
		e.addSuggestions(tool, a, integer(t["n"]), r)
		return r
	}
	if named("mutations", tool) && !boolean(a["dry_run"]) && tool != "operation_retry" {
		p.writer.Lock()
		defer p.writer.Unlock()
	}
	r, n := e.Dispatch(tool, a, w)
	logged := a
	if tool == "skill_get" {
		// The version read is kept, so usage_report can tell versions apart.
		logged = merge(a, D{"skill_version": obj(r["skill"])["version"]})
	}
	e.S.Log(str(w["sub"]), n, tool, logged, "ok")
	result = merge(D{"ok": true}, r)
	e.addSuggestions(tool, a, integer(n), result)
	return result
}
func (e *Execution) Dispatch(tool string, a, w D) (D, any) {
	if e.Op != nil && e.Op["plugin"] != nil {
		return e.dispatchPlugin(a, w), e.Op["tenant_n"]
	}
	dry := boolean(a["dry_run"])
	e.awaitFreezePlugin(tool)
	if srvCall(tool, a) {
		e.P.requireNamed("srv_names")
	} else if !named("admin_tools", tool) {
		e.P.requireFeature(tool, e.namedSite(tool, a)...)
	}
	switch tool {
	case "catalog_get":
		return D{"service": merge(D{"name": "carrel"}, Build()), "images": Contract["images"], "vm_environment": e.P.Config.VMEnvironment, "sizes": Contract["sizes"], "units": Units, "capabilities": e.capabilities(), "sites": e.catalogSites(e.catalogTenant(w, a)), "control_plane": e.P.controlPlane(), "machine_kinds": D{"vm": "Supports packages, runcmd, health_checks and nested virtualization; use for Docker, Mininet and databases.", "ct": "Lightweight container; packages, runcmd, health_checks and nested virtualization are unsupported. Configure applications over SSH after creation."}}, nil
	case "capacity_get":
		if str(a["site"]) != "" {
			return D{"capacity": e.Capacity(nil, true, e.siteFor(nil, a))}, nil
		}
		return D{"capacity": e.Capacity(nil, true, e.P.home())}, nil
	case "skills_list":
		return e.skillsList(), nil
	case "skill_get":
		return e.skillGet(str(a["name"])), nil
	}
	if named("admin_tools", tool) {
		if !boolean(w["admin"]) {
			fail("forbidden", "admin membership required")
		}
		// After the admin check: a member learns nothing more here.
		e.P.requireFeature(tool, e.namedSite(tool, a)...)
		t := find(e.S.Tenants(), func(t D) bool { return t["slug"] == a["tenant"] })
		if tool == "request_approve" || tool == "request_reject" {
			r := e.S.Get("requests", str(a["id"]))
			if r != nil {
				t = e.S.TenantN(integer(r["tenant_n"]))
			}
		}
		var before D
		var n any
		if t != nil {
			before = e.Quota(t, "")
			n = t["n"]
		}
		r := e.Admin(tool, a, w)
		if before != nil && named("mutations", tool) {
			r = mutationResult(before, r, dry)
		} else if tool == "reconcile_run" && dry {
			r = merge(r, D{"state": "planned", "reserved": false, "resource_changes": false})
		}
		return r, n
	}
	if tool == "operation_get" && boolean(w["admin"]) && a["id"] != nil {
		// Admin jobs such as machine_migrate run in the machine's tenant.
		if op := e.S.Get("operations", str(a["id"])); op != nil && a["tenant"] == nil {
			t := e.S.TenantN(integer(op["tenant_n"]))
			e.P.Operations.Wait(e.Ctx, t, str(a["id"]), intAt(a, "wait_seconds", 55))
			return D{"operations": []D{publicOperation(e.P.Operations.Find(t, str(a["id"])))}}, t["n"]
		}
	}
	if tool == "operation_cancel" && boolean(w["admin"]) && a["tenant"] == nil {
		// The same for cancelling one of them.
		if op := e.S.Get("operations", str(a["id"])); op != nil && named("admin_tools", str(op["tool"])) {
			t := e.S.TenantN(integer(op["tenant_n"]))
			return e.P.Operations.Cancel(t, str(a["id"]), w, dry), t["n"]
		}
	}
	// A read-only endpoint must not write: a fresh identity is registered
	// by its first call on /mcp, not by a read.
	var onboarding []D
	if sel, _ := e.Ctx.Value(selectionKey{}).(selection); !sel.readOnly {
		onboarding = e.Register(w, str(a["tenant"]), tool == "whoami")
	}
	if tool == "whoami" {
		ts := []D{}
		for _, s := range subjects(w) {
			if t := e.S.Tenant(s[0]); t != nil {
				kind := "project"
				if strings.HasPrefix(s[0], "user:") {
					kind = "personal"
				}
				ts = append(ts, D{"slug": t["slug"], "kind": kind, "status": t["status"], "quota": e.Quota(t, "")})
			}
		}
		return D{"service": merge(D{"name": "carrel"}, Build()), "username": w["username"], "admin": w["admin"], "default_tenant": obj(e.S.Tenant("user:" + str(w["sub"])))["slug"], "onboarding": onboarding, "tenants": ts, "capabilities": e.capabilities()}, nil
	}
	t := e.Tenant(w, str(a["tenant"]))
	if (named("mutations", tool) || tool == "deployment_plan") && t["status"] != "active" {
		fail("forbidden", "Tenant is suspended")
	}
	before := e.Quota(t, "")
	r := e.Member(tool, a, w, t)
	if named("mutations", tool) {
		r = mutationResult(before, r, dry)
	}
	return r, t["n"]
}
func (e *Execution) Member(tool string, a, w, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	switch tool {
	case "operation_get":
		var ops []D
		if a["id"] != nil {
			if old := e.S.Get("operations", str(a["id"])); old != nil && adminOnly(old) && !boolean(w["admin"]) {
				fail("not_found", "Operation not found in this tenant")
			}
			e.P.Operations.Wait(e.Ctx, t, str(a["id"]), intAt(a, "wait_seconds", 55))
			ops = []D{e.P.Operations.Find(t, str(a["id"]))}
		} else {
			ops = e.S.RecentOperations(n, 50)
		}
		out := []D{}
		for _, o := range ops {
			if adminOnly(o) && !boolean(w["admin"]) {
				continue
			}
			out = append(out, publicOperation(o))
		}
		return D{"operations": out}
	case "operation_retry":
		// A member must not read or reset an admin's operation (#758).
		if old := e.S.Get("operations", str(a["id"])); old != nil && adminOnly(old) && !boolean(w["admin"]) {
			fail("not_found", "Operation not found in this tenant")
		}
		if dry {
			return D{"operation": publicOperation(e.P.Operations.Find(t, str(a["id"])))}
		}
		r := e.P.Operations.Retry(t, str(a["id"]), w)
		r["operation"] = e.P.Operations.Wait(e.Ctx, t, str(a["id"]), intAt(a, "wait_seconds", 55))
		return r
	case "operation_cancel":
		return e.P.Operations.Cancel(t, str(a["id"]), w, dry)
	case "deployment_plan":
		return e.DeploymentPlan(t, a)
	case "deployment_apply":
		return e.DeploymentApply(t, a, w)
	case "quota_get":
		// Images and ISOs count in bytes against images_gb, outside Quota's
		// admission dimensions, so they are listed here on their own (PLAN 7.8).
		return e.quotaStorage(t, e.quotaSites(t, D{"quota": e.Quota(t, ""), "images_gb": e.imageQuota(t)}))
	case "audit_log":
		return D{"entries": e.S.Rows("SELECT * FROM audit WHERE tenant=? OR (tenant IS NULL AND actor=?) ORDER BY id DESC LIMIT 100", n, w["sub"])}
	case "ssh_key_list":
		return D{"keys": rowsOf[sshKey](e.S, "keys", n)}
	case "ssh_key_add":
		validateKeys([]any{a["key"]})
		id := digest(strings.Fields(str(a["key"]))[1])[:16]
		if e.S.Get("keys", fmt.Sprintf("%d-%s", n, id)) == nil && len(rowsOf[sshKey](e.S, "keys", n)) >= maxSavedKeys {
			fail("quota_exceeded", fmt.Sprintf("A tenant saves at most %d keys", maxSavedKeys), D{"recovery": "revise_request"})
		}
		if !dry {
			e.Put("keys", fmt.Sprintf("%d-%s", n, id), n, D{"id": id, "key": a["key"], "by": w["username"]})
		}
		return D{"id": id, "dry_run": dry, "quota_after": e.Quota(t, "")}
	case "ssh_key_remove":
		if !dry {
			e.S.Remove("keys", fmt.Sprintf("%d-%s", n, str(a["id"])))
		}
		return D{"dry_run": dry, "quota_after": e.Quota(t, "")}
	case "machine_list", "machine_get":
		ms := e.S.Objects("machines", n)
		if tool == "machine_get" {
			if f := e.frozenMachine(t, a["machine"]); f != nil && find(ms, func(m D) bool { return m["vmid"] == f["vmid"] }) == nil {
				return D{"machines": []D{e.PublicFrozen(f)}}
			}
			if g := e.goneMachine(t, a["machine"]); g != nil && find(ms, func(m D) bool { return m["vmid"] == g.VMID }) == nil {
				return D{"machines": []D{publicGone(*g)}}
			}
			ms = []D{e.Machine(t, a["machine"])}
		}
		out := []D{}
		for _, m := range ms {
			pub := e.PublicMachine(m, e.ports(n))
			if tool == "machine_get" {
				status := obj(e.Call(D{"op": "status", "machine": m}))
				observePower(pub, status)
				e.observeSSH(pub, m)
			}
			out = append(out, pub)
		}
		if tool == "machine_list" {
			for _, f := range frozenRows(e.S, n) {
				// Seen as a machine too while a freeze is being finished.
				if find(ms, func(m D) bool { return m["vmid"] == f["vmid"] }) == nil {
					out = append(out, e.PublicFrozen(f))
				}
			}
			for _, g := range e.goneRecords(n) {
				if find(ms, func(m D) bool { return m["vmid"] == g.VMID }) == nil {
					out = append(out, publicGone(g))
				}
			}
		}
		return D{"machines": out}
	case "machine_create":
		// A resumed creation finds the allocation its operation already made.
		if m := find(e.S.Objects("machines", n), func(m D) bool { return m["name"] == a["name"] && e.Op != nil && m["operation_id"] == e.Op["id"] }); m != nil {
			// A branch still to copy is provisioned by PerformBranchCopy.
			if m["branch_copy"] == nil {
				e.Provision(m, false)
			}
			return D{"machine": e.PublicMachine(m, e.ports(n)), "quota_after": e.Quota(t, "")}
		}
		m := e.MachineSpec(t, a, dry)
		var at site
		var others []string
		if branch := obj(m["branch_of"]); len(branch) == 0 {
			at = e.siteFor(t, a)
			refusePortsOnPrivate(at, m)
			e.refuseForeignImage(t, m, at)
		} else {
			// A branch is copied on its parent's node, in its parent's site.
			at = e.P.siteOfNode(str(branch["node"]))
			if a["site"] != nil && str(a["site"]) != at.Name {
				fail("invalid", "A branch is made in its parent's site", D{"recovery": "revise_request", "site": at.Name})
			}
			if !slices.ContainsFunc(e.usableSites(t), func(s site) bool { return s.Name == at.Name }) {
				fail("forbidden", "The parent's site no longer takes new machines from this tenant", D{"recovery": "resolve_prerequisite", "site": at.Name})
			}
			for _, r := range at.refs() {
				if r.Name != str(branch["node"]) {
					others = append(others, r.Name)
				}
			}
		}
		e.recordSite(at)
		after := e.Quota(t, at.Name, machineDelta(m))
		node, admission := e.Place(at, num(m["cpu"]), num(m["memory_mb"]), diskGB(m), others...)
		m = node.record(m)
		if dry {
			planned := plannedMachine(m)
			return D{"site": at.Name, "machine": planned, "quota_after": after, "admission": admission, "requirements": planned["requirements"], "units": Units, "connection": D{"available_after": "create", "public_ssh": m["public_ssh"] != false}}
		}
		var grant portGrant
		branch := len(obj(m["branch_of"])) > 0 && e.Op != nil
		if branch {
			// The disk copy runs in PerformBranchCopy, with the writer
			// released (#1260): the record and its quota are taken now.
			m["branch_copy"] = "pending"
		}
		e.Transaction(func(tx *Execution) {
			m, grant = tx.AllocateMachine(t, m)
			if e.Op != nil {
				if branch {
					e.Op["branch_parent"] = obj(m["branch_of"])["vmid"]
				}
				e.Op["reserved"] = true
				e.Op["resource_changes"] = true
				e.Op["phase"] = "provisioning"
				tx.S.Put("operations", e.Op["id"], n, e.Op)
			}
		})
		e.P.invalidateInventory()
		if branch {
			return D{"machine": e.PublicMachine(m, []portGrant{grant}), "quota_after": e.Quota(t, "")}
		}
		e.Provision(m, false)
		return D{"machine": e.PublicMachine(m, []portGrant{grant}), "quota_after": e.Quota(t, "")}
	case "machine_power", "machine_delete", "machine_resize", "machine_metrics":
		return e.MachineAction(tool, a, t)
	case "machine_freeze":
		return e.FreezeMachine(a, t)
	case "machine_thaw":
		return e.ThawMachine(a, t)
	case "machine_media":
		return e.Media(e.Machine(t, a["machine"]), a, t)
	case "machine_rename":
		return e.RenameMachine(a, t)
	case "machine_access":
		return e.MachineAccess(a, w, t)
	case "database_access":
		return e.DatabaseAccess(a, w, t)
	case "machine_reset_access":
		return e.ResetAccess(a, w, t)
	case "machine_console_url":
		return e.ConsoleURL(a, w, t)
	case "network_create", "network_list", "network_delete", "machine_nic_attach", "machine_nic_detach", "port_open", "port_list", "port_close", "peer_allow", "peer_list", "peer_revoke", "vip_add", "vip_list", "vip_remove":
		return e.NetworkAction(tool, a, t)
	case "domain_add", "domain_list", "domain_remove":
		return e.DomainAction(tool, a, t)
	case "vpn_client_add", "vpn_client_list", "vpn_client_remove":
		return e.VPNAction(tool, a, t)
	case "iso_import", "image_import":
		return e.PlanImport(tool, a, t)
	case "image_list", "image_delete":
		return e.ImageAction(tool, a, t)
	case "request_list":
		return D{"requests": publicRequests(e.S.Objects("requests", n))}
	case "quota_request":
		return e.QuotaRequest(a, w, t)
	case "domain_request":
		return e.DomainRequest(a, w, t)
	case "port_request":
		return e.PortRequest(a, w, t)
	case "site_request":
		return e.SiteRequest(a, w, t)
	case "public_ip_request":
		return e.PublicIPRequest(a, w, t)
	case "public_ip_list", "public_ip_bind", "public_ip_release":
		return e.PublicIPAction(tool, a, t)
	case "app_link", "app_list", "app_get", "app_logs", "app_deploy", "app_rollback", "app_unlink", "app_webhook_rotate":
		return e.AppTool(tool, a, t)
	case "service_deploy", "service_list", "service_get", "service_rollback", "service_schedule", "service_remove", "service_logs":
		return e.ServiceTool(tool, a, t)
	case "service_env":
		return e.serviceEnv(a, w, t)
	case "service_registry":
		return e.serviceRegistry(a, w, t)
	case "service_link":
		return e.serviceLink(a, t)
	case "runner_add", "runner_list", "runner_remove":
		return e.RunnerTool(tool, a, t)
	case "env_list", "env_upload", "env_access", "env_trust", "env_remove":
		return e.EnvTool(tool, a, w, t)
	case "site_pair", "site_pair_cancel":
		return e.SitePair(tool, a, w, t)
	case "webhook_add", "webhook_list", "webhook_remove", "webhook_rotate", "webhook_test":
		return e.WebhookTool(tool, a, t)
	}
	fail("invalid", "Unknown tool")
	return nil
}

func (e *Execution) MachineAction(tool string, a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	if f := e.frozenMachine(t, a["machine"]); f != nil && tool == "machine_delete" {
		live := find(e.S.Objects("machines", n), func(m D) bool { return m["vmid"] == f["vmid"] })
		// A live row with a frozen row left over is a thaw that already restored the machine.
		if live == nil || str(f["thaw_node"]) != "" {
			return e.DeleteFrozen(f, a, t)
		}
	}
	m := e.Machine(t, a["machine"])
	request := D{"op": "action", "machine": m}
	if tool == "machine_metrics" {
		return D{"metrics": e.Call(D{"op": "metrics", "machine": m})}
	}
	var delta, spec, nested D
	shrinking := false
	switch tool {
	case "machine_delete":
		if a["confirm"] != m["name"] {
			fail("invalid", "confirm must equal the machine name")
		}
		request["action"] = "delete"
		request["confirm"] = a["confirm"]
		e.refusePluginHeld(n, m["vmid"], "delete", "deleting the machine would lose it")
		delta = machineDelta(m)
		for k, v := range delta {
			delta[k] = -num(v)
		}
		for kind, dim := range map[string]string{"ports": "public_ports", "domains": "domains"} {
			owned := filter(e.S.Objects(kind, n), func(x D) bool { return integer(x["vmid"]) == integer(m["vmid"]) })
			delta[dim] = -len(owned)
		}
		e.pluginObjectsFreed(n, m, delta)
	case "machine_power":
		return e.PowerMachine(m, a, t)
	case "machine_resize":
		refuseUnnormalizedImport(m)
		spec = merge(pick(m, "cpu", "memory_mb", "disk_gb"), pick(a, "cpu", "memory_mb", "disk_gb"))
		// nested_virt switches the CPU type between host and x86-64-v3 on
		// the existing VM; it takes effect at the next shutdown and start.
		if v, ok := a["nested_virt"]; ok && boolean(v) != boolean(m["nested_virt"]) {
			if m["kind"] != "vm" {
				fail("invalid", "Use a VM for nested virtualization")
			}
			nested = D{"nested_virt": boolean(v)}
		}
		if num(spec["disk_gb"]) < num(m["disk_gb"]) {
			fail("invalid", "Virtual disks cannot shrink")
		}
		shrinking = num(spec["cpu"]) < num(m["cpu"]) || num(spec["memory_mb"]) < num(m["memory_mb"])
		if shrinking && !dry {
			status := obj(e.Call(D{"op": "status", "machine": m}))
			if fallback(status, "status", status["state"]) != "stopped" {
				fail("conflict", "Stop the machine before reducing CPU or RAM", D{"recovery": "resolve_prerequisite"})
			}
		}
		delta = D{"vcpu": num(spec["cpu"]) - num(m["cpu"]), "memory_mb": num(spec["memory_mb"]) - num(m["memory_mb"]), "disk_gb": num(spec["disk_gb"]) - num(m["disk_gb"])}
		if num(delta["disk_gb"]) > 0 {
			e.refusePluginHeld(n, m["vmid"], "resize", "a larger disk")
		}
		e.Quota(t, e.P.siteOf(m).Name, delta)
		for _, v := range delta {
			if num(v) > 0 {
				e.Admission(e.P.siteOf(m), e.P.nodeOf(m), 0, 0, 0, merge(m, spec), false)
				break
			}
		}
		request = merge(request, spec, nested, D{"action": "resize"})
	}
	reconcileFailed := false
	if !dry {
		if tool == "machine_resize" {
			m["resize_from"] = fallback(m, "resize_from", pick(m, "cpu", "memory_mb", "disk_gb"))
			for k, v := range spec {
				m[k] = max(num(m[k]), num(v))
			}
			e.Put("machines", m["vmid"], n, m)
		}
		// A machine kept on a revoked private site has no node to call: carrel
		// drops its record and returns the quota, and the guest stays on the
		// owner's host (#1201).
		_, keptOnRevoked := e.P.revokedSiteOf(m)
		if !(tool == "machine_delete" && keptOnRevoked) {
			e.Call(request)
		}
		e.P.invalidateInventory()
		switch tool {
		case "machine_delete":
			m["state"] = "deleting"
			e.Put("machines", m["vmid"], n, m)
			// A backup a thaw could not remove, or one a failed freeze kept:
			// the machine is going, so is its backup.
			for _, field := range []string{"thaw_backup", "freeze_backup"} {
				if backup := obj(m[field]); len(backup) > 0 {
					if problem := attempt(func() {
						e.freezeAdmin(e.P.nodeOf(m).Name, "frozen-delete", D{"volid": backup["volid"], "note": backup["note"]})
					}); problem != nil {
						slog.Warn(field+"_not_removed", "vmid", m["vmid"], "volid", backup["volid"])
					}
				}
			}
			// The VM is gone: a reconcile that fails (a node or the gateway
			// not answering) must not leave the record behind, since the next
			// reconcile pass catches up on the rest.
			// Anything else is a bug: the record still goes (the VM is gone,
			// SweepDeletedMachines covers leftovers), then the panic is rethrown.
			problem := attempt(func() { e.Reconcile() })
			if problem != nil {
				if _, ok := problem.(Failure); ok {
					slog.Warn("delete_reconcile_failed", "vmid", m["vmid"], "error", describe(problem))
					problem = nil
					reconcileFailed = true
				} else {
					slog.Error("delete_reconcile_failed", "vmid", m["vmid"], "error", describe(problem))
				}
			}
			e.removeMachineRecord(n, m)
			if problem != nil {
				// The VM and record are gone: say so, instead of the generic
				// "allocation retained" failure.
				if e.Op != nil {
					e.Op["resource_changes"] = true
				}
				fail("internal", "The machine was deleted, but the follow-up reconcile hit an internal error; the next reconcile pass will catch up", D{"recovery": "contact_administrator"})
			}
		case "machine_resize":
			previous := obj(m["resize_from"])
			m["resize"] = resizeCompletion(m, previous, spec, nested)
			m = merge(m, spec, nested)
			delete(m, "resize_from")
			e.Put("machines", m["vmid"], n, m)
		}
	}
	q := e.Quota(t, "")
	if dry {
		q = e.Quota(t, e.P.siteOf(m).Name, delta)
	}
	r := D{"dry_run": dry, "quota_after": q}
	if !dry {
		if tool == "machine_delete" {
			r["deleted"] = D{"name": m["name"], "state": "deleted"}
			if s, ok := e.P.revokedSiteOf(m); ok {
				r["deleted"] = D{"name": m["name"], "state": "deleted", "site": s.Name, "site_state": s.State, "guest_kept": true}
				r["warnings"] = []D{{"code": "guest_kept", "message": "The private site is revoked, so carrel removed its record and returned the quota without calling the node. The guest stays on the owner's host, which carrel no longer manages."}}
			}
			if reconcileFailed {
				r["warnings"] = append(dicts(r["warnings"]), D{"code": "reconcile_failed", "message": "the machine is deleted, but the follow-up reconcile failed; the next reconcile pass will catch up"})
			}
		} else if tool == "machine_resize" {
			r["machine"] = e.PublicMachine(m, e.ports(n))
			r["configuration"] = "allocated; see machine.resize for guest verification and required owner actions"
		}
	}
	if dry && shrinking {
		r["requirements"] = []string{"machine_stopped"}
		r["ready_to_apply"] = m["state"] == "stopped"
	}
	return r
}
func parseExpiry(v string) time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, e := time.Parse(layout, v); e == nil {
			return t
		}
	}
	fail("invalid", "Use an ISO date for until")
	return time.Time{}
}

// capabilities is the contract's list with what this site turns on:
// imports need the fetch container (PLAN 7.8).
func (e *Execution) capabilities() D {
	c := clone(obj(Contract["capabilities"]))
	c["custom_image_import"] = e.P.home().Fetch
	// Freezing needs a node that runs the freeze plugin (#190, #720).
	c["machine_freeze"] = e.P.freezeProblem(e.P.home()) == ""
	// Public addresses per machine (issue #91): how many the pool has free.
	c["public_ips"] = D{"offered": len(e.publicPool()) > 0, "free": len(e.freePublicIPs())}
	// Routed IPv6 per machine (issue #142): machine_create ipv6=true. Shown
	// only where the site has it, so other sites answer as before.
	if e.P.home().IPv6Prefix != "" {
		c["ipv6"] = true
	}
	return c
}
