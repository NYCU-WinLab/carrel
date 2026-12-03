package carrel

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"
)

// Freeze and thaw (issue #190): a stopped machine is backed up to the site's
// backup storage and removed from the cluster.
// Its row moves from "machines" into a frozen record (freeze_records.go), so
// nothing that walks the live machines sees it, while its VMID, name and
// internal address stay taken. Only the frozen quota and the address are
// charged until it is thawed or deleted. The freeze plugin does the work on
// the node (#720, freeze_plugin.go).

// freezeReleasable names the resources a machine may hold that freeze can
// require released first; the site's freeze_release list picks among them.
var freezeReleasable = []string{"public_ips", "special_ports", "special_domains"}

var backupVolume = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*:backup/[A-Za-z0-9_./:+-]+$`)

// backupStore is the storage a backup volume is on, its prefix: a release
// before #720 needs it to thaw the machine after a rollback.
func backupStore(volid any) string {
	store, _, _ := strings.Cut(str(volid), ":")
	return store
}

// forgetMachine removes everything of a machine that hangs off its VMID.
func (tx *Execution) forgetMachine(n int, m D) {
	for _, kind := range []string{"ports", ownEntryKind, "domains", "snapshots", "guest_reports", "cloud_init", pluginObjectRows} {
		for _, o := range tx.S.Objects(kind, n) {
			// A plugin object that holds the delete outlives its machine,
			// as when the sweep drops a VM that vanished: its record stays.
			// A gone record stands for a machine that has already left.
			if kind == pluginObjectRows && (contains(o["holds"], "delete") || boolean(o["gone"])) {
				continue
			}
			if integer(o["vmid"]) == integer(m["vmid"]) {
				tx.S.Remove(kind, fallback(o, "id", o["vmid"]))
			}
		}
	}
	for _, p := range tx.peers() {
		if p.Target == m["ip"] || p.Source == str(m["ip"])+"/32" {
			tx.S.Remove("peers", p.ID)
		}
	}
	// An approval of a private site's target is for this machine only
	// (#1102): a later machine with this VMID must ask again.
	for _, g := range tx.specialPorts(n) {
		if g.VMID != 0 && g.VMID == integer(m["vmid"]) {
			tx.S.Remove("port_grants", g.ID)
			if r := tx.S.Get("requests", g.RequestID); r != nil {
				r["status"], r["released_at"] = "released", time.Now().Unix()
				tx.S.Put("requests", g.RequestID, n, r)
			}
		}
	}
	// A public address stays the tenant's, unbound (issue #91): a
	// later machine with this VMID must not inherit it.
	for _, b := range tx.publicIPs(n) {
		if b.VMID == integer(m["vmid"]) {
			b.VMID, b.Ports, b.BoundAt = 0, nil, 0
			tx.Put("public_ips", b.ID, n, b)
		}
	}
	// The address stays reserved for the tenant; only this holder goes.
	for _, v := range tx.vips(n) {
		holders := []int{}
		for _, id := range v.VMIDs {
			if id != integer(m["vmid"]) {
				holders = append(holders, id)
			}
		}
		if len(holders) != len(v.VMIDs) {
			v.VMIDs = holders
			tx.Put("vips", v.ID, n, v)
		}
	}
}

// frozenMachine finds a frozen machine of the tenant by name or VMID.
func (e *Execution) frozenMachine(t D, ref any) D {
	return find(frozenRows(e.S, integer(t["n"])), func(f D) bool { return str(f["vmid"]) == str(ref) || str(f["name"]) == str(ref) })
}

// frozenDisks is the configured disk size of the tenant's frozen machines.
func frozenDisks(frozen []D) float64 {
	sum := 0.0
	for _, f := range frozen {
		sum += num(f["disk_gb"])
	}
	return sum
}

// freezeReservations is the store kind of freeze capacity reservations. A
// reservation is keyed by the freeze operation id and holds the tenant, the
// VMID and the disk the frozen machine will take, so it survives a restart
// and a retry, and the operation id makes writing it idempotent.
const freezeReservations = "freeze_reservations"

// reserveFrozen holds machine m's disk for freeze operation op of tenant n.
// It does nothing when the operation already holds a reservation.
func (tx *Execution) reserveFrozen(op string, n int, m D) {
	if tx.S.Get(freezeReservations, op) != nil {
		return
	}
	tx.S.Put(freezeReservations, op, n, D{"op": op, "n": n, "vmid": integer(m["vmid"]), "disk_gb": num(m["disk_gb"]), "site": tx.P.siteOf(m).Name})
}

// releaseFrozen drops the reservation of freeze operation op, if any.
func (tx *Execution) releaseFrozen(op string) {
	tx.S.Remove(freezeReservations, op)
}

// reservedDisks is the disk held by reservations other than excludeOp, of
// tenant n when given, else of the whole site. A reservation counts only
// while its operation and its machine both exist: one whose operation was
// pruned or whose machine was deleted has no owner left to release it, so it
// holds nothing (PruneOperations removes the row).
func (e *Execution) reservedDisks(excludeOp string, tenant ...int) float64 {
	return e.reservedDisksAt(excludeOp, "", tenant...)
}

// reservedDisksAt is reservedDisks for one site; the empty site is all of
// them. A reservation from before rows named a site reads as the site of
// its machine.
func (e *Execution) reservedDisksAt(excludeOp, site string, tenant ...int) float64 {
	sum := 0.0
	for _, r := range e.S.Objects(freezeReservations, tenant...) {
		if str(r["op"]) == excludeOp {
			continue
		}
		m := e.S.Get("machines", str(r["vmid"]))
		if e.S.Get("operations", str(r["op"])) == nil || m == nil {
			continue
		}
		if site != "" && or(str(r["site"]), e.P.siteOf(m).Name) != site {
			continue
		}
		sum += num(r["disk_gb"])
	}
	return sum
}

// PublicFrozen is a frozen machine as machine_list shows it.
func (e *Execution) PublicFrozen(f D) D {
	r := pick(f, "name", "kind", "image", "cpu", "memory_mb", "disk_gb", "swap_mb", "ip", "frozen_at")
	r["state"] = "frozen"
	if f["thaw_node"] != nil {
		r["state"] = "thawing"
	}
	r["backup"] = D{"size_bytes": f["backup_bytes"]}
	r["quota"] = D{"frozen_gb": f["disk_gb"], "ips": 1}
	return r
}

// freezeRelease is the site's list of resource kinds a machine must have
// released before it freezes.
func (e *Execution) freezeRelease() []string {
	list := freezeReleasable
	if e.P.Config.FreezeRelease != nil {
		list = nil
		for _, k := range e.P.Config.FreezeRelease {
			if !contains(freezeReleasable, k) {
				fail("invalid", "freeze_release names an unknown resource kind", D{"resource": k})
			}
			list = append(list, k)
		}
	}
	return list
}

// freezeHeld lists what the machine holds of the resources that must go
// first, each named for the member.
func (e *Execution) freezeHeld(n int, m D) []D {
	vmid, held := integer(m["vmid"]), []D{}
	for _, kind := range e.freezeRelease() {
		switch kind {
		case "public_ips":
			for _, b := range e.publicIPs(n) {
				if b.VMID == vmid {
					held = append(held, D{"resource": "public_ip", "name": b.Address, "release_with": "public_ip_release"})
				}
			}
		case "special_ports":
			for _, g := range e.ports(n) {
				if g.VMID == vmid && g.Special {
					held = append(held, D{"resource": "special_port", "name": fmt.Sprintf("%d/%s", g.PublicPort, g.Proto), "release_with": "port_close"})
				}
			}
		case "special_domains":
			for _, d := range rowsOf[domainRecord](e.S, "domains", n) {
				if d.VMID == vmid && d.Grant != "" {
					held = append(held, D{"resource": "special_domain", "name": d.Name, "release_with": "domain_remove"})
				}
			}
		}
	}
	return held
}

// freezeDelta is what a freeze changes in the quota: the machine's compute
// is released, its address and public ports stay, its disk size is charged
// to the frozen quota.
func freezeDelta(m D) D {
	d := machineDelta(m)
	delete(d, "ips")
	delete(d, "public_ports")
	for k, v := range d {
		d[k] = -num(v)
	}
	d["frozen_gb"] = m["disk_gb"]
	return d
}

// thawDelta is the reverse: the normal quota is checked as for a creation.
//
// A thaw that was begun holds its compute (thaw_reserved, counted by Usage),
// so a retry adds nothing but the release of the frozen disk quota.
func thawDelta(f D) D {
	if boolean(f["thaw_reserved"]) {
		return D{"frozen_gb": -num(f["disk_gb"])}
	}
	d := machineDelta(f)
	delete(d, "ips")
	delete(d, "public_ports")
	d["frozen_gb"] = -num(f["disk_gb"])
	return d
}

// A freeze or a thaw runs in three parts, like a migration: the request is
// checked and planned under the writer lock (FreezeMachine, ThawMachine),
// the backup or the restore runs outside it (PerformFreeze, PerformThaw),
// and the records change under it again (FinishFreeze, FinishThaw). Every
// step on a node is idempotent, so a job that restarts runs them again.

// freezeCommitted reports that this operation already wrote its frozen row:
// the backup it names is the machine's only copy and must not be touched.
func (e *Execution) freezeCommitted(vmid any) bool {
	f := frozenRow(e.S, vmid)
	return f != nil && e.Op != nil && f["frozen_by"] == e.Op["id"]
}

func (e *Execution) FreezeMachine(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	if f := e.frozenMachine(t, a["machine"]); f != nil && e.S.Get("machines", str(f["vmid"])) == nil {
		fail("conflict", "The machine is already frozen", D{"recovery": "resolve_prerequisite"})
	}
	m := e.Machine(t, a["machine"])
	e.requireFreeze(e.P.siteOf(m))
	if a["confirm"] != m["name"] {
		fail("invalid", "confirm must equal the machine name")
	}
	// A freeze that stopped after the backup: the machine row is all that is left to remove.
	resumed := frozenRow(e.S, m["vmid"]) != nil && (m["state"] == "deleting" || e.freezeCommitted(m["vmid"]))
	// A retry of a run whose fate is unknown asks the plugin after it first
	// (PerformFreeze): the run may have removed the machine, which must then
	// be recorded whatever the checks say now. The checks run there again
	// only when the plugin has no record of the run.
	pending := pendingFreezeRun(e.Op, "freeze_run")
	checked := !resumed && !pending
	if checked {
		e.freezeChecks(n, m, true)
	}
	// quota_after is the usage after the freeze. Where the checks are
	// skipped it is shown without the delta, which Quota would refuse when
	// the tenant's frozen_gb filled since the first attempt.
	delta := D{}
	if checked {
		delta = freezeDelta(m)
	}
	after := e.Quota(t, e.P.siteOf(m).Name, delta)
	if dry {
		return D{"machine": D{"name": m["name"], "state": "frozen_planned"}, "dry_run": true, "quota_after": after, "requirements": []string{"machine_stopped"}, "ready_to_apply": true}
	}
	if e.Op == nil {
		fail("internal", "A freeze runs as an operation")
	}
	// The plugin run's key names the backup: a retry asks after the run, and
	// the plugin keeps the backup only while the machine has not run since.
	// Reserve the frozen disk before the plan is saved, so the plugin never
	// starts without one. The checks run again in the same transaction as the
	// reservation, counting other operations' reservations (the writer lock
	// is held), so two freezes cannot both pass on the same free space. A
	// retry of this operation keeps its reservation: reserveFrozen is
	// idempotent and nothing here releases it.
	if !resumed {
		e.Transaction(func(tx *Execution) {
			if !pending {
				tx.refuseFrozenTotal(m)
				tx.Quota(t, tx.P.siteOf(m).Name, delta)
			}
			tx.reserveFrozen(str(tx.Op["id"]), n, m)
		})
	}
	e.Op["freeze"] = D{"vmid": m["vmid"], "freeze_id": e.Op["id"], "resumed": resumed}
	e.P.Operations.Save(e.Op)
	return D{"machine": D{"name": m["name"], "state": "freezing"}, "dry_run": false, "quota_after": after}
}

// freezeChecks is what a machine must satisfy to be backed up and removed;
// it runs again when a pending run is retried and the plugin has no record
// of it. onNode also asks the node for the machine's power state; a retry
// leaves that out, as the plugin's run checks the machine is stopped.
func (e *Execution) freezeChecks(n int, m D, onNode bool) {
	// A thaw writes state stopped, which would lift the import gate.
	refuseUnnormalizedImport(m)
	if state := str(m["state"]); contains([]string{"provisioning", "deleting", "migrating", "needs_owner_fix"}, state) || m["resize_from"] != nil {
		fail("conflict", "The machine is "+state+"; freeze it once that has finished", D{"recovery": "resolve_prerequisite"})
	}
	if e.machineBusy(n, m) && e.Op == nil {
		fail("conflict", "An operation on this machine is queued or running; freeze it once that has finished", D{"recovery": "resolve_prerequisite"})
	}
	if onNode {
		if status := obj(e.Call(D{"op": "status", "machine": m})); powerState(status) != "stopped" {
			fail("conflict", "Shut the machine down with machine_power before freezing it", D{"recovery": "resolve_prerequisite", "requirements": []string{"machine_stopped"}})
		}
	}
	e.refusePluginHeld(n, m["vmid"], "freeze", "a frozen machine")
	if held := e.freezeHeld(n, m); len(held) > 0 {
		fail("conflict", "Release "+str(held[0]["name"])+" first: it is a shared resource that a frozen machine cannot keep", D{"recovery": "resolve_prerequisite", "held": held})
	}
	e.refuseFrozenTotal(m)
}

// refuseFrozenTotal enforces the site's cap on frozen disk space across every
// tenant (#192). It counts the reservations of other operations, not this one's.
func (e *Execution) refuseFrozenTotal(m D) {
	if limit := e.P.Config.FrozenTotalGB; limit > 0 && frozenDisks(frozenRows(e.S))+e.reservedDisks(str(e.Op["id"]))+num(m["disk_gb"]) > limit {
		fail("quota_exceeded", "The site's space for frozen machines is used up", D{"dimension": "frozen_total_gb", "recovery": "contact_administrator"})
	}
}

// backupSweepAge is how old a freeze backup that no record names must be
// before the sweep removes it: a freeze or thaw in flight is far younger.
const backupSweepAge = 7 * 24 * time.Hour

// SweepBackups lists the freeze backups on the site's backup storage that no
// frozen machine, thawed machine or running freeze names, and removes those
// older than backupSweepAge (#192). Nothing can thaw such a backup: its
// record is gone. Scheduled backups of the cluster are never touched.
func (e *Execution) SweepBackups() D {
	sites := e.P.Sites()
	if len(sites) == 1 {
		return e.sweepSiteBackups(sites[0])
	}
	// An orphan is held on its own site: each site's sweep keeps only the
	// records recorded on that site (#1037).
	out := D{}
	// A site that fails is reported under its name and does not stop the
	// others (#1075).
	for _, s := range sites {
		var r D
		if problem := attempt(func() { r = e.sweepSiteBackups(s) }); problem != nil {
			r = D{"error": describe(problem)}
		}
		if r != nil {
			out[s.Name] = r
		}
	}
	if len(out) == 0 {
		return nil
	}
	return D{"sites": out}
}

// sweepSiteBackups is the sweep of one site's backup storage.
func (e *Execution) sweepSiteBackups(st site) D {
	prefer := e.siteFreezeNode(st)
	if e.freezeNode(prefer) == "" {
		return nil
	}
	onSite := func(name string) bool { return e.P.recordSite(name) == st.Name }
	// Both the notes and the volumes the records name: a note an operator
	// edited on the backup server must not cost a frozen machine its copy.
	keep, volids := []string{}, []string{}
	keys := []string{}
	for _, o := range rowsOf[pluginObject](e.S, pluginObjectRows) {
		if !isFrozenRecord(o) || !onSite(o.Site) {
			continue
		}
		f := o.Machine
		keep = append(keep, str(f["backup_note"]))
		volids = append(volids, str(f["backup_volid"]))
		// A freeze whose result named no backup: its run keys find it.
		for _, k := range arr(f["freeze_runs"]) {
			keys = append(keys, str(k))
		}
		if b := obj(f["freeze_backup"]); len(b) > 0 {
			keep = append(keep, str(b["note"]))
			volids = append(volids, str(b["volid"]))
		}
	}
	for _, m := range e.S.Objects("machines") {
		if e.P.siteOf(m).Name != st.Name {
			continue
		}
		for _, key := range []string{"thaw_backup", "freeze_backup"} {
			if b := obj(m[key]); len(b) > 0 {
				keep = append(keep, str(b["note"]))
				volids = append(volids, str(b["volid"]))
			}
		}
		// Every freeze run begun on the machine, which outlives its
		// operation: an operation that failed goes after 30 days.
		for _, k := range arr(m["freeze_runs"]) {
			keys = append(keys, str(k))
		}
	}
	// A freeze goes by its runs' keys, which the plugin writes into the note
	// after this site's name; a freeze from before #720 wrote the
	// operation's id there. Every freeze that did not succeed counts, ended
	// or not: one that failed before carrel heard back may have left its
	// backup as the machine's only copy, and its retry asks after it. An
	// operation is kept by every site: its key carries the site in the note.
	for _, r := range e.S.Rows("SELECT data FROM objects WHERE kind='operations' AND json_extract(data,'$.tool')='machine_freeze' AND json_extract(data,'$.state')!='succeeded'") {
		op := decode(str(r["data"]))
		if !contains(terminal, op["state"]) {
			keys = append(keys, str(op["id"]))
		}
		// Every run, not only the current one: a run whose start was
		// refused after an earlier send may still have made a backup.
		for n := 1; n <= integer(obj(op["freeze_run"])["runs"]); n++ {
			keys = append(keys, fmt.Sprintf("%s-%d", op["id"], n))
		}
		if b := obj(obj(op["freeze"])["backup"]); b["volid"] != nil {
			volids = append(volids, str(b["volid"]))
		}
	}
	return e.freezeAdmin(prefer, "backup-sweep", D{"keep": keep, "keep_keys": keys, "keep_volids": volids, "older_than": int(backupSweepAge.Seconds())})
}

// PerformFreeze runs the freeze plugin without the writer lock: it backs the
// machine up, waits for the backup server to verify the backup, and only
// then removes the machine from its node. A failure, or a backup the backup
// server did not verify, leaves the machine as it was.
func (e *Execution) PerformFreeze() {
	if e.Op["tool"] != "machine_freeze" || e.Op["freeze"] == nil {
		return
	}
	plan := obj(e.Op["freeze"])
	if boolean(plan["resumed"]) || e.freezeCommitted(plan["vmid"]) || plan["backup"] != nil {
		return
	}
	m := e.S.Get("machines", str(plan["vmid"]))
	if m == nil {
		fail("not_found", "The machine was deleted while freezing")
	}
	var key string
	// A run already sent may be running, whatever a later start of it hears.
	sent := pendingFreezeRun(e.Op, "freeze_run")
	if sent && !e.freezeRunKnown(e.P.nodeOf(m).Name, "freeze", str(obj(e.Op["freeze_run"])["key"])) {
		// Its start never arrived, so the machine is as it was: check it
		// again, as FreezeMachine skipped the checks, before sending it. A
		// refusal keeps the key, so the next retry asks again.
		func() {
			e.P.writer.Lock()
			defer e.P.writer.Unlock()
			row := e.S.Get("machines", str(plan["vmid"]))
			if row == nil {
				fail("not_found", "The machine was deleted while freezing")
			}
			n := integer(e.Op["tenant_n"])
			e.freezeChecks(n, row, false)
			e.Quota(e.S.TenantN(n), e.P.siteOf(row).Name, freezeDelta(row))
		}()
		sent = false
	}
	func() {
		e.P.writer.Lock()
		defer e.P.writer.Unlock()
		e.Op["phase"] = "freezing_machine"
		key = freezeKey(e.Op, "freeze_run")
		// The machine row names the run before it is sent, so the sweep
		// keeps its backup however long the machine waits for a retry.
		if row := e.S.Get("machines", str(plan["vmid"])); row != nil && !contains(arr(row["freeze_runs"]), key) {
			row["freeze_runs"] = append(arr(row["freeze_runs"]), key)
			e.Put("machines", row["vmid"], integer(e.Op["tenant_n"]), row)
		}
		e.P.Operations.Save(e.Op)
	}()
	// A run known to have failed left the machine as it was, and the next
	// try backs it up under a new key. A removal that failed after the
	// backup leaves the backup as the only whole copy: the machine row names
	// it, so the sweep keeps it.
	ended := func(r D) {
		if r == nil && sent {
			return
		}
		e.P.writer.Lock()
		defer e.P.writer.Unlock()
		// The machine row names a kept backup before the key goes, so a
		// crash between the two writes leaves it named twice, never not at
		// all. Without a row to name it in, the key stays and the sweep keeps
		// the backup by it.
		if kept := obj(obj(decodeResult(r["error_details"]))["backup_kept"]); kept["volid"] != nil {
			row := e.S.Get("machines", str(plan["vmid"]))
			if row == nil {
				slog.Error("freeze_backup_kept_unnamed", "vmid", plan["vmid"], "volid", kept["volid"])
				return
			}
			row["freeze_backup"] = D{"volid": kept["volid"], "note": kept["note"]}
			e.Put("machines", row["vmid"], integer(e.Op["tenant_n"]), row)
		}
		// The run's end is known: it left no backup but one named above.
		if row := e.S.Get("machines", str(plan["vmid"])); row != nil && contains(arr(row["freeze_runs"]), key) {
			left := []any{}
			for _, k := range arr(row["freeze_runs"]) {
				if str(k) != key {
					left = append(left, k)
				}
			}
			row["freeze_runs"] = left
			if len(left) == 0 {
				delete(row, "freeze_runs")
			}
			e.Put("machines", row["vmid"], integer(e.Op["tenant_n"]), row)
		}
		dropFreezeKey(e.Op, "freeze_run")
		e.P.Operations.Save(e.Op)
	}
	facts := merge(pluginMachineFacts(m), D{"power_state": "stopped"})
	r := e.freezeCall(e.P.nodeOf(m).Name, "freeze", key, D{"machine": str(m["vmid"]), "confirm": str(m["name"])}, facts, frozenRecordID(m["vmid"]), ended)
	backup := obj(r["backup"])
	// The plugin removed the machine: the record must be written whatever
	// the result looks like, or the backup would be the only trace of it.
	// The plugin writes "ok" for a backup its storage verified and "none" on
	// a storage that verifies no backup (#992). Anything else is not a result
	// of its own.
	verified := backup["verification"] == "ok" || backup["verification"] == "none"
	if !backupVolume.MatchString(str(backup["volid"])) || num(backup["size"]) <= 0 || !verified || str(backup["note"]) == "" {
		slog.Error("freeze_result_unexpected", "vmid", m["vmid"], "result", r)
		// The result names no backup the record could carry, so the record
		// keeps the run key: the sweep keeps the backup by it, and an admin
		// finds the record by backup_unexpected.
		plan["unexpected"] = true
	}
	e.P.writer.Lock()
	defer e.P.writer.Unlock()
	plan["backup"] = backup
	e.Op["freeze"] = plan
	e.P.Operations.Save(e.Op)
}

// FinishFreeze records the frozen machine once the plugin has removed it,
// under the writer lock, then drops its machine row.
func (e *Execution) FinishFreeze(t D) D {
	if e.Op["tool"] != "machine_freeze" || e.Op["freeze"] == nil {
		return D{}
	}
	plan, n := obj(e.Op["freeze"]), integer(t["n"])
	committed := e.freezeCommitted(plan["vmid"])
	m := e.S.Get("machines", str(plan["vmid"]))
	if m == nil {
		if committed {
			e.Transaction(func(tx *Execution) { tx.releaseFrozen(str(e.Op["id"])) })
			return D{"machine": e.PublicFrozen(frozenRow(e.S, plan["vmid"])), "dry_run": false, "quota_after": e.Quota(t, "")}
		}
		fail("not_found", "The machine was deleted while freezing")
	}
	if !boolean(plan["resumed"]) && !committed {
		backup := obj(plan["backup"])
		// A backup an earlier run kept stays named in the record
		// (freeze_backup): it may hold a disk the new backup lacks. The run
		// keys go, as the record names this run's backup.
		frozen := merge(without(m, "state", "power_state", "ssh_ready", "onboot", "resize", "readiness", "freeze_runs"), D{"state": "frozen", "frozen_at": time.Now().Unix(), "backup_volid": backup["volid"], "backup_storage": backupStore(backup["volid"]), "backup_bytes": backup["size"], "backup_note": backup["note"], "frozen_by": e.Op["id"], "site": e.P.siteOf(m).Name})
		if boolean(plan["unexpected"]) {
			frozen["backup_unexpected"] = true
			frozen["freeze_runs"] = m["freeze_runs"]
		}
		e.Transaction(func(tx *Execution) {
			putFrozen(tx.S, n, frozen)
			tx.releaseFrozen(str(e.Op["id"]))
			m["state"] = "deleting"
			tx.Put("machines", m["vmid"], n, m)
		})
	}
	if boolean(plan["resumed"]) || committed {
		// Nothing above wrote the record, so drop a reservation an earlier
		// attempt of this operation left.
		e.Transaction(func(tx *Execution) { tx.releaseFrozen(str(e.Op["id"])) })
	}
	e.P.invalidateInventory()
	// As for a delete: the VM is gone, so a reconcile that fails (a node or
	// the gateway not answering) must not leave the record in "deleting",
	// where the sweep skips it beside its frozen record (#298).
	problem := attempt(func() { e.Reconcile() })
	if problem != nil {
		level := slog.LevelError
		if _, ok := problem.(Failure); ok {
			level = slog.LevelWarn
		}
		slog.Log(context.Background(), level, "freeze_reconcile_failed", "vmid", m["vmid"], "error", describe(problem))
	}
	e.Transaction(func(tx *Execution) {
		tx.S.Remove("guest_reports", m["vmid"])
		tx.S.Remove("machines", m["vmid"])
	})
	if _, ok := problem.(Failure); problem != nil && !ok {
		if e.Op != nil {
			e.Op["resource_changes"] = true
		}
		fail("internal", "The machine was frozen, but the follow-up reconcile hit an internal error; the next reconcile pass will catch up", D{"recovery": "contact_administrator"})
	}
	return D{"machine": e.PublicFrozen(frozenRow(e.S, m["vmid"])), "dry_run": false, "quota_after": e.Quota(t, "")}
}

// withFrozenDomains returns the desired domains plus those of frozen machines
// the desired state left out. While a machine is being frozen it is "deleting"
// for the nodes, which takes its domains out too; the gateway must keep each
// name as a route that answers 503 from that moment (gatewayConfig), or the
// tenant's catch-all would take its requests until the next reconcile.
func withFrozenDomains(desired, stored, frozen []D) []D {
	owner := map[int]int{}
	for _, f := range frozen {
		owner[integer(f["vmid"])] = integer(f["tenant_n"])
	}
	have := map[string]bool{}
	for _, d := range desired {
		have[str(d["id"])] = true
	}
	for _, d := range stored {
		n, parked := owner[integer(d["vmid"])]
		if parked && d["vip"] == nil && d["state"] != "deleting" && n == integer(d["tenant_n"]) && !have[str(d["id"])] {
			desired = append(desired, d)
		}
	}
	return desired
}

func toDicts[T any](rows []T) []D {
	out := []D{}
	for _, r := range rows {
		out = append(out, decode(string(encoded(r))))
	}
	return out
}

// thawRecord is the machine a frozen one becomes on the node.
func thawRecord(f D, node nodeRef) D {
	m := node.record(without(f, "site", "state", "frozen_at", "frozen_by", "backup_volid", "backup_storage", "backup_bytes", "backup_note", "thaw_node", "thaw_reserved"))
	m["state"], m["power_state"], m["ssh_ready"], m["onboot"] = "stopped", "stopped", false, false
	return m
}

// nodesWithoutThaw are the nodes of site s that do not report the freeze
// plugin's thaw operation, which Place must skip: a thaw saved on one would
// never start. When no node of s reports it (an agent has not yet
// connected), nothing is skipped and the operation waits for a report as
// before.
func (e *Execution) nodesWithoutThaw(s site) []string {
	var without []string
	capable := false
	for _, n := range s.Nodes {
		if _, ok := e.P.pluginOperation(n.Name, frozenPlugin, "thaw"); ok {
			capable = true
		} else {
			without = append(without, n.Name)
		}
	}
	if !capable {
		return nil
	}
	return without
}

func (e *Execution) ThawMachine(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	f := e.frozenMachine(t, a["machine"])
	if f == nil {
		// A thaw that restored the machine but could not remove its backup.
		if m := find(e.S.Objects("machines", n), func(m D) bool {
			return m["thaw_backup"] != nil && (str(m["vmid"]) == str(a["machine"]) || str(m["name"]) == str(a["machine"]))
		}); m != nil && !dry {
			e.Op["thaw"] = D{"vmid": m["vmid"], "cleanup": true}
			e.P.Operations.Save(e.Op)
			return D{"machine": D{"name": m["name"], "state": "thawing"}, "dry_run": false}
		}
		fail("not_found", "No frozen machine of this name in this tenant")
	}
	e.P.requireAt("machine_freeze", e.P.frozenSite(f))
	// A retry of a run whose fate is unknown checks the quota in PerformThaw,
	// and only when the plugin has no record of the run: a run that restored
	// the machine must be recorded whatever the quota says now.
	pending := pendingFreezeRun(e.Op, "thaw_run")
	delta := D{}
	if !pending {
		delta = thawDelta(f)
	}
	after := e.Quota(t, e.P.frozenSite(f).Name, delta)
	var node nodeRef
	var admission D
	if name := str(f["thaw_node"]); name != "" {
		// An interrupted thaw may have restored the machine there: only that node can finish it.
		ref, ok := e.nodeNamed(name)
		if !ok {
			fail("conflict", "The node of this machine's thaw is no longer configured", D{"recovery": "contact_administrator"})
		}
		node = ref
	} else {
		at := e.P.frozenSite(f)
		node, admission = e.Place(at, num(f["cpu"]), num(f["memory_mb"]), num(f["disk_gb"]), e.nodesWithoutThaw(at)...)
	}
	if dry {
		return D{"machine": D{"name": f["name"], "state": "thaw_planned"}, "dry_run": true, "quota_after": after, "admission": admission}
	}
	if e.Op == nil {
		fail("internal", "A thaw runs as an operation")
	}
	// Written before the restore: from here a node may hold the machine, and
	// a retry or a delete must look there.
	f["thaw_node"] = node.Name
	if !pending {
		// A pending run reserves in PerformThaw once its quota is checked.
		f["thaw_reserved"] = true
	}
	putFrozen(e.S, n, f)
	e.Op["thaw"] = D{"vmid": f["vmid"]}
	e.P.Operations.Save(e.Op)
	return D{"machine": D{"name": f["name"], "state": "thawing"}, "dry_run": false, "quota_after": after}
}

// thawNodeAdmits fails unless the node of a thaw, which ThawMachine keeps
// without placing, is still undrained and has room for the machine, as
// Place requires of a first thaw.
func (e *Execution) thawNodeAdmits(f D) {
	name := str(f["thaw_node"])
	node, ok := e.nodeNamed(name)
	if !ok {
		fail("conflict", "The node of this machine's thaw is no longer configured", D{"recovery": "contact_administrator"})
	}
	if e.drained(name) {
		fail("capacity_exhausted", "The node of this machine's thaw no longer accepts new machines", D{"recovery": "retry_infrastructure"})
	}
	e.admitOn(node, num(f["cpu"]), num(f["memory_mb"]), num(f["disk_gb"]), nil, false)
}

// thawFacts are what the freeze plugin is sent of a frozen machine: its
// VMID, kind and name, and the backup's volume and note.
func thawFacts(f D) D {
	return D{"vmid": integer(f["vmid"]), "kind": f["kind"], "name": f["name"], "backup_volid": f["backup_volid"],
		"backup_storage": f["backup_storage"], "backup_note": f["backup_note"]}
}

// PerformThaw restores the machine without the writer lock. The plugin
// removes the backup once the machine is whole; a backup it could not
// remove comes back as thaw_backup.
func (e *Execution) PerformThaw() {
	if e.Op["tool"] != "machine_thaw" || e.Op["thaw"] == nil || boolean(obj(e.Op["thaw"])["cleanup"]) {
		return
	}
	plan := obj(e.Op["thaw"])
	if plan["result"] != nil {
		return
	}
	f := frozenRow(e.S, plan["vmid"])
	if f == nil {
		fail("not_found", "The frozen machine was deleted while thawing")
	}
	// A retry whose start never arrived restored nothing: the node
	// ThawMachine kept without placing must still take the machine, and the
	// tenant's quota the checks ThawMachine skipped. A refusal keeps the key,
	// so the next retry asks again (#949).
	notArrived := false
	if pendingFreezeRun(e.Op, "thaw_run") && !e.freezeRunKnown(str(f["thaw_node"]), "thaw", str(obj(e.Op["thaw_run"])["key"])) {
		func() {
			e.P.writer.Lock()
			defer e.P.writer.Unlock()
			row := frozenRow(e.S, plan["vmid"])
			if row == nil {
				fail("not_found", "The frozen machine was deleted while thawing")
			}
			n := integer(e.Op["tenant_n"])
			e.thawNodeAdmits(row)
			e.Quota(e.S.TenantN(n), e.P.frozenSite(row).Name, thawDelta(row))
			if !boolean(row["thaw_reserved"]) {
				row["thaw_reserved"] = true
				putFrozen(e.S, n, row)
			}
			f = row
		}()
		notArrived = true
	}
	// A start the plugin refuses before it ran restored nothing: the thaw may
	// be placed again, skipping the nodes that refused it (#1015).
	refusedBy := []string{}
	var r D
	for {
		var key string
		sent := pendingFreezeRun(e.Op, "thaw_run") && !notArrived
		notArrived = false
		func() {
			e.P.writer.Lock()
			defer e.P.writer.Unlock()
			e.Op["phase"] = "restoring_machine"
			key = freezeKey(e.Op, "thaw_run")
			e.P.Operations.Save(e.Op)
		}()
		refused := false
		ended := func(r D) {
			if r == nil && sent {
				return
			}
			refused = r == nil
			e.P.writer.Lock()
			defer e.P.writer.Unlock()
			dropFreezeKey(e.Op, "thaw_run")
			e.P.Operations.Save(e.Op)
		}
		node := str(f["thaw_node"])
		err := attempt(func() {
			r = e.freezeCall(node, "thaw", key, D{"machine": str(f["vmid"])}, thawFacts(f), frozenRecordID(f["vmid"]), ended)
		})
		if err == nil {
			break
		}
		if !refused {
			panic(err)
		}
		refusedBy = append(refusedBy, node)
		if !e.placeThawAgain(f, refusedBy) {
			panic(err)
		}
	}
	e.P.writer.Lock()
	defer e.P.writer.Unlock()
	plan["result"] = r
	e.Op["thaw"] = plan
	e.P.Operations.Save(e.Op)
}

// placeThawAgain moves the begun thaw of f to a node that has not refused it
// and reports whether there is one. A refused start restored nothing, so the
// frozen row may name another node; when none is left it stays as it is.
func (e *Execution) placeThawAgain(f D, refusedBy []string) bool {
	e.P.writer.Lock()
	defer e.P.writer.Unlock()
	var node nodeRef
	if attempt(func() {
		at := e.P.frozenSite(f)
		node, _ = e.Place(at, num(f["cpu"]), num(f["memory_mb"]), num(f["disk_gb"]), append(e.nodesWithoutThaw(at), refusedBy...)...)
	}) != nil {
		return false
	}
	f["thaw_node"] = node.Name
	putFrozen(e.S, integer(e.Op["tenant_n"]), f)
	return true
}

// FinishThaw records the restored machine. A backup the plugin could not
// remove stays named on the machine as thaw_backup, and a retry or
// machine_delete removes it.
func (e *Execution) FinishThaw(t D) D {
	if e.Op["tool"] != "machine_thaw" || e.Op["thaw"] == nil {
		return D{}
	}
	plan, n := obj(e.Op["thaw"]), integer(t["n"])
	var m D
	if boolean(plan["cleanup"]) {
		m = e.S.Get("machines", str(plan["vmid"]))
		if m == nil {
			fail("not_found", "The machine was deleted while thawing")
		}
	} else {
		f := frozenRow(e.S, plan["vmid"])
		if f == nil {
			fail("not_found", "The frozen machine was deleted while thawing")
		}
		node, _ := e.nodeNamed(str(f["thaw_node"]))
		m = thawRecord(f, node)
		if b := obj(obj(plan["result"])["thaw_backup"]); b["volid"] != nil {
			m["thaw_backup"] = D{"volid": b["volid"], "note": b["note"]}
		}
		e.Transaction(func(tx *Execution) {
			removeFrozen(tx.S, f["vmid"])
			tx.Put("machines", m["vmid"], n, m)
		})
		e.P.invalidateInventory()
	}
	if backup := obj(m["thaw_backup"]); len(backup) > 0 {
		e.freezeAdmin(e.P.nodeOf(m).Name, "frozen-delete", D{"volid": backup["volid"], "note": backup["note"]})
		delete(m, "thaw_backup")
		e.Put("machines", m["vmid"], n, m)
	}
	e.Reconcile()
	return D{"machine": e.PublicMachine(m, e.ports(n)), "dry_run": false, "quota_after": e.Quota(t, "")}
}

// DeleteFrozen removes a frozen machine and its backup.
func (e *Execution) DeleteFrozen(f D, a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	if a["confirm"] != f["name"] {
		fail("invalid", "confirm must equal the machine name")
	}
	e.refusePluginHeld(n, f["vmid"], "delete", "deleting the machine would lose it")
	if live := e.S.Get("machines", str(f["vmid"])); live != nil && str(f["thaw_node"]) != "" {
		// The thaw already restored the machine and recorded it. It may be the
		// only copy, so a frozen delete never discards it: it drops the stale
		// frozen record and leaves the machine and its thaw_backup alone.
		if !dry {
			e.Transaction(func(tx *Execution) { removeFrozen(tx.S, f["vmid"]) })
		}
		return D{"dry_run": dry, "quota_after": e.Quota(t, ""), "thawed": D{"name": live["name"], "state": str(live["state"])},
			"hint": "The machine is already thawed, so only its stale frozen record was removed. Use machine_delete to remove the machine."}
	}
	delta := D{"ips": -1, "frozen_gb": -num(f["disk_gb"]), "public_ports": -len(filter(toDicts(e.ports(n)), func(p D) bool { return integer(p["vmid"]) == integer(f["vmid"]) }))}
	e.pluginObjectsFreed(n, f, delta)
	if !dry {
		params := D{"volid": f["backup_volid"], "note": f["backup_note"]}
		if name := str(f["thaw_node"]); name != "" {
			// A thaw was begun: the machine may be restored there, wholly or
			// in part. Only that node can remove what it restored.
			if _, ok := e.nodeNamed(name); !ok {
				fail("conflict", "The node of this machine's thaw is no longer configured", D{"recovery": "contact_administrator"})
			}
			params = merge(params, D{"vmid": integer(f["vmid"]), "kind": f["kind"], "name": f["name"]})
			e.heldCall().freezeCall(name, "frozen-delete", "frozen-delete-"+randomID(), params, nil, "", func(D) {})
			e.P.invalidateInventory()
		} else {
			// The backup is on the storage of the site it froze on.
			e.freezeAdmin(e.siteFreezeNode(e.P.frozenSite(f)), "frozen-delete", params)
		}
		e.removeApps(filter(e.S.Objects("apps", n), func(x D) bool { return integer(x["vmid"]) == integer(f["vmid"]) }))
		e.releaseMachineNames(n, f)
		e.Transaction(func(tx *Execution) {
			tx.removeRunners(n, f["vmid"])
			tx.forgetMachine(n, f)
			removeFrozen(tx.S, f["vmid"])
		})
		e.Reconcile()
	}
	q := e.Quota(t, "")
	if dry {
		q = e.Quota(t, e.P.frozenSite(f).Name, delta)
	}
	r := D{"dry_run": dry, "quota_after": q}
	if !dry {
		r["deleted"] = D{"name": f["name"], "state": "deleted"}
	}
	return r
}

func init() {
	registerPhases(Phases{Perform: (*Execution).PerformFreeze, Finish: func(e *Execution, t D) D { return e.FinishFreeze(t) }}, "machine_freeze")
	registerPhases(Phases{Perform: (*Execution).PerformThaw, Finish: func(e *Execution, t D) D { return e.FinishThaw(t) }}, "machine_thaw")
}
