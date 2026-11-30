package carrel

import (
	"fmt"
	"sort"
	"strings"
)

// Moving machines between nodes (PLAN 7.10). Validation and the plan run
// under the writer lock; the copy runs outside it, like certificate
// preparation, because it takes minutes; the record changes node at the end.

func (e *Execution) nodeNamed(name string) (nodeRef, bool) {
	for _, n := range e.P.Nodes() {
		if n.Name == name {
			return n, true
		}
	}
	return nodeRef{}, false
}

// movable reports a machine a move can take: ready, running or stopped, or
// installing from an ISO on shared storage (PLAN 7.8), which Proxmox moves
// with the ISO attached, so the install goes on and a drain can empty a node
// that holds one (PLAN 11.3 M10). An ISO on "local" exists on one node only,
// as one imported while the site had a single node: Proxmox refuses that
// CD-ROM, so the machine stays until the member ejects it.
func movable(m D) bool {
	if isoOnLocal(m) {
		return false
	}
	return contains([]string{"ready", "running", "stopped"}, m["state"]) || m["state"] == "installing" && unmanaged(m)
}

func isoOnLocal(m D) bool {
	return m["iso_volume"] != nil && strings.HasPrefix(str(m["iso_volume"]), "local:")
}

// unmovableReason names why a drain leaves a machine.
func unmovableReason(m D) string {
	if isoOnLocal(m) && (contains([]string{"ready", "running", "stopped"}, m["state"]) || m["state"] == "installing" && unmanaged(m)) {
		return "iso_on_local_storage"
	}
	return "machine_" + str(m["state"])
}

func (e *Execution) PlanMigration(a D) D {
	t := find(e.S.Tenants(), func(t D) bool { return t["slug"] == a["tenant"] })
	if t == nil {
		fail("not_found", "Tenant not found")
	}
	m := e.Machine(t, a["machine"])
	e.P.requireAt("machine_migrate", e.P.siteOf(m))
	from := e.P.nodeOf(m)
	if a["from"] != nil && from.Name != str(a["from"]) && obj(obj(e.Op)["migration"])["to"] == nil {
		// A drain's move for a machine that already left that node.
		return D{"machine": m["name"], "from": a["from"], "to": from.Name, "state": "moved"}
	}
	if plan := obj(obj(e.Op)["migration"]); plan["to"] != nil {
		// A retried job keeps its plan, wherever the machine is by now.
		return D{"machine": m["name"], "from": plan["from"], "to": plan["to"], "state": "migrating"}
	}
	// One move at a time: the copies share the nodes' one link with corosync.
	if e.Op != nil {
		for _, other := range e.S.ActiveOperations() {
			if other["id"] != e.Op["id"] && other["tool"] == "machine_migrate" && other["migration"] != nil {
				panic(Waiting{"waiting_for_migration_slot", now() + e.P.Config.MigrationSlotRetrySeconds})
			}
		}
	}
	var target nodeRef
	if a["node"] == nil {
		target, _ = e.Place(e.P.siteOfNode(from.Name), num(m["cpu"]), num(m["memory_mb"]), num(m["disk_gb"]), from.Name)
	} else {
		var ok bool
		if target, ok = e.nodeNamed(str(a["node"])); !ok {
			fail("invalid", "Unknown node", D{"recovery": "revise_request"})
		}
		if e.drained(target.Name) {
			fail("conflict", "The target node is drained", D{"recovery": "revise_request"})
		}
		// A machine never leaves its site (PLAN 8.4).
		if here := e.P.siteOfNode(from.Name); !here.has(target.Name) {
			fail("conflict", "The target node is on another site; a machine stays on site "+here.Name, D{"recovery": "revise_request", "site": here.Name})
		}
	}
	if from.Name == target.Name {
		fail("conflict", "The machine is already on that node", D{"recovery": "revise_request"})
	}
	if !movable(m) {
		if unmovableReason(m) == "iso_on_local_storage" {
			fail("conflict", "The machine's ISO is on one node's local storage; eject it with machine_media first", D{"recovery": "resolve_prerequisite"})
		}
		fail("conflict", "Only a ready or stopped machine, or one installing from an ISO, can move", D{"recovery": "resolve_prerequisite"})
	}
	e.refusePluginHeld(integer(t["n"]), m["vmid"], "migrate", "a machine that moves")
	if obj(e.Call(D{"op": "inventory"}, target.Target))["tenant_route"] == false {
		fail("conflict", "The target node has no tenant route", D{"recovery": "retry_infrastructure"})
	}
	e.Admission(e.P.home(), target, 0, 0, 0, merge(m, D{"node": target.Name}), false)
	// Every VM with cloud-init, a Talos one too (#94); not an ISO install.
	if m["kind"] == "vm" && (!unmanaged(m) || len(servicePortsOf(m)) > 0) && e.cloudInitFiles(m) == nil {
		e.keepCloudInit(m, obj(e.Call(D{"op": "cloud_init_read", "machine": m}))["cloud_init"])
		if e.cloudInitFiles(m) == nil {
			fail("conflict", "The VM's cloud-init files are unknown; moving it would run cloud-init again", D{"recovery": "retry_infrastructure"})
		}
	}
	plan := D{"vmid": m["vmid"], "from": from.Name, "to": target.Name}
	if boolean(a["dry_run"]) {
		return merge(D{"dry_run": true, "machine": m["name"]}, without(plan, "vmid"))
	}
	if e.Op != nil {
		e.Op["migration"] = plan
		e.P.Operations.Save(e.Op)
	}
	return D{"machine": m["name"], "from": from.Name, "to": target.Name, "state": "migrating"}
}

// PerformMigration copies the machine without the writer lock. Each step
// on a node is idempotent, so a job that restarts runs them again.
func (e *Execution) PerformMigration() {
	// A drain's move for a machine that already left has no plan.
	if e.Op["tool"] != "machine_migrate" || e.Op["migration"] == nil {
		return
	}
	plan := obj(e.Op["migration"])
	m := e.S.Get("machines", str(plan["vmid"]))
	if m == nil {
		fail("not_found", "The machine was deleted while moving")
	}
	from, ok1 := e.nodeNamed(str(plan["from"]))
	to, ok2 := e.nodeNamed(str(plan["to"]))
	if !ok1 || !ok2 {
		fail("conflict", "A node of this move is no longer configured")
	}
	func() {
		e.P.writer.Lock()
		defer e.P.writer.Unlock()
		e.Op["phase"] = "moving_machine"
		e.P.Operations.Save(e.Op)
	}()
	bw := e.P.Config.MigrationBwlimitKiB
	e.Call(D{"op": "migrate_prepare", "machine": m, "cloud_init": e.cloudInitFiles(m)}, to.Target)
	moved := obj(e.Call(D{"op": "migrate", "machine": m, "target": to.Name, "bwlimit": bw}, from.Target))
	// The machine runs on the target now: record it before the disk goes
	// back to local storage, so a failure there leaves the record right.
	func() {
		e.P.writer.Lock()
		defer e.P.writer.Unlock()
		// Proxmox failed after the cutover, for example while it removed the
		// old disk copy: kept for the result, so the copy is not silent (#878).
		if warning := str(moved["warning"]); warning != "" {
			e.Op["migration_warning"] = warning
			e.P.Operations.Save(e.Op)
		}
		if current := e.S.Get("machines", str(plan["vmid"])); current != nil {
			current["node"] = to.Name
			e.Put("machines", current["vmid"], integer(current["tenant_n"]), current)
			e.P.invalidateInventory()
		}
	}()
	e.Call(D{"op": "migrate_finish", "machine": merge(m, D{"node": to.Name}), "bwlimit": bw}, to.Target)
	// The disk may come back under another volume name (issue #175): the
	// old one is dropped, so a failed read leaves the config key in NetBox
	// and reconcile_run collects the volume later.
	var volume any
	attempt(func() {
		volume = obj(e.Call(D{"op": "disk_volume", "machine": merge(m, D{"node": to.Name})}, to.Target))["disk_volume"]
	})
	e.P.writer.Lock()
	defer e.P.writer.Unlock()
	if current := e.S.Get("machines", str(plan["vmid"])); current != nil {
		delete(current, "disk_volume")
		keepDiskVolume(current, volume)
		e.Put("machines", current["vmid"], integer(current["tenant_n"]), current)
	}
}

// FinishMigration records the new node under the writer lock.
func (e *Execution) FinishMigration(t D) D {
	if e.Op["migration"] == nil {
		return D{}
	}
	plan := obj(e.Op["migration"])
	m := e.S.Get("machines", str(plan["vmid"]))
	if m == nil {
		fail("not_found", "The machine was deleted while moving")
	}
	from, _ := e.nodeNamed(str(plan["from"]))
	e.Reconcile()
	// The files on the old node are a copy: best effort, collected again by
	// the next move from there.
	_ = attempt(func() { e.Call(D{"op": "cloud_init_remove", "machine": m}, from.Target) })
	r := D{"machine": e.PublicMachine(m, e.ports(integer(t["n"]))), "from": plan["from"], "to": plan["to"], "state": "moved"}
	if warning := str(e.Op["migration_warning"]); warning != "" {
		r["warnings"] = []D{{"code": "migration_cleanup_failed", "message": warning}}
	}
	return r
}

// DrainNode takes a node out of placement and queues a move for each of its
// machines; the moves run one at a time. Undrain only reopens placement.
func (e *Execution) DrainNode(tool string, a, w D) D {
	node, ok := e.nodeNamed(str(a["node"]))
	if !ok {
		fail("invalid", "Unknown node", D{"recovery": "revise_request"})
	}
	if tool == "node_undrain" {
		if !boolean(a["dry_run"]) {
			e.S.SitePut("node", node.Name, D{"drained": false})
		}
		return D{"node": node.Name, "drained": false, "dry_run": boolean(a["dry_run"])}
	}
	// Machines move only within their site, so another site's nodes do not count.
	open := 0
	for _, n := range e.P.siteOfNode(node.Name).Nodes {
		if n.Name != node.Name && !e.drained(n.Name) {
			open++
		}
	}
	if open == 0 {
		fail("conflict", "Draining this node would leave no node for machines", D{"recovery": "revise_request", "site": e.P.siteOfNode(node.Name).Name})
	}
	dry := boolean(a["dry_run"])
	if !dry {
		// Marked first: a drain that stops halfway is resumed by running it again.
		e.S.SitePut("node", node.Name, D{"drained": true})
	}
	// Moves still queued have no machine bound yet: match them by name too.
	moving := map[string]any{}
	for _, op := range e.S.ActiveOperations() {
		if op["tool"] == "machine_migrate" {
			if id := obj(op["machine_target"])["vmid"]; id != nil {
				moving[str(id)] = op["id"]
			}
			moving[fmt.Sprintf("%d/%s", integer(op["tenant_n"]), str(obj(op["args"])["machine"]))] = op["id"]
		}
	}
	machines := filter(e.S.Objects("machines"), func(m D) bool { return m["node"] == node.Name && m["state"] != "deleting" })
	sort.Slice(machines, func(i, j int) bool { return integer(machines[i]["vmid"]) < integer(machines[j]["vmid"]) })
	moves, staying := []D{}, []D{}
	for _, m := range machines {
		t := e.S.TenantN(integer(m["tenant_n"]))
		move := D{"tenant": t["slug"], "machine": m["name"]}
		reason := ""
		switch {
		case t["status"] != "active":
			reason = "tenant_suspended"
		case !movable(m):
			reason = unmovableReason(m)
		case len(e.pluginHeld(integer(t["n"]), m["vmid"], "migrate")) > 0:
			reason = heldReason(e.pluginHeld(integer(t["n"]), m["vmid"], "migrate"))
		}
		if reason != "" {
			staying = append(staying, merge(move, D{"reason": reason}))
			continue
		}
		id, ok := moving[str(m["vmid"])]
		if !ok {
			id, ok = moving[fmt.Sprintf("%d/%s", integer(m["tenant_n"]), str(m["name"]))]
		}
		if ok {
			// Running the drain again does not move a machine twice.
			moves = append(moves, merge(move, D{"operation": id}))
			continue
		}
		if !dry {
			op := e.P.Operations.Submit("machine_migrate", merge(move, D{"from": node.Name}), w, t)
			move["operation"] = op["id"]
		}
		moves = append(moves, move)
	}
	return D{"node": node.Name, "drained": true, "moves": moves, "staying": staying, "dry_run": dry}
}

func init() {
	registerPhases(Phases{Perform: (*Execution).PerformMigration, Finish: func(e *Execution, t D) D { return e.FinishMigration(t) }}, "machine_migrate")
}
