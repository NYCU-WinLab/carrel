package carrel

import (
	"log/slog"
	"strconv"
	"time"
)

// backupInterval is how long after a schedule's last daily run the next is
// queued (#572). A run is an ordinary backup_run operation: it waits its
// turn for the machine like any other, and the schedule never runs inline
// in the maintenance pass.
const backupInterval = 24 * time.Hour

// backupLastKind keeps, per tenant and VMID, when the schedule last queued
// a run: the site table, so a restored control plane does not run every
// schedule at once only because its operations were pruned.
const backupLastKind = "backup_last"

// backupSchedule is the plugin object of a machine's daily backup.
func isBackupSchedule(o pluginObject) bool {
	return o.Plugin == "backup" && o.Kind == "schedule" && o.Name == "daily" && o.State == "ready" && !o.Gone
}

// ScheduleBackups queues backup_run for each ready schedule whose last run
// was queued backupInterval ago or more, on an active tenant. A machine
// that already has a backup_run queued or running is left for the next pass.
func (e *Execution) ScheduleBackups(now time.Time) []string {
	queued := []string{}
	busy := map[string]bool{}
	// Scheduled runs take at most half of a tenant's queue, so a tenant with
	// many schedules still has room for its own calls (#1249.5); the rest
	// wait for a later pass.
	active := map[int]int{}
	room := max(e.P.Config.MaxTenantPendingOperations/2, 1)
	for _, op := range e.S.ActiveOperations() {
		active[integer(op["tenant_n"])]++
		if op["tool"] == "backup_run" {
			// A retry names the machine by VMID, a first run by name.
			busy[str(op["tenant_n"])+"/"+str(obj(op["args"])["machine"])] = true
			if target := obj(op["machine_target"]); target["vmid"] != nil {
				busy[str(op["tenant_n"])+"/"+str(target["vmid"])] = true
			}
		}
	}
	for _, t := range e.S.Tenants() {
		if t["status"] != "active" {
			continue
		}
		n := integer(t["n"])
		for _, o := range rowsOf[pluginObject](e.S, pluginObjectRows, n) {
			if !isBackupSchedule(o) {
				continue
			}
			m := e.S.Get("machines", strconv.Itoa(o.VMID))
			if m == nil || integer(m["tenant_n"]) != n {
				continue
			}
			// A run on a machine that is changing, or on a node that does not
			// report the plugin (as right after a restart), is bound to fail:
			// leave it for a later pass (#1249.4).
			if contains([]string{"provisioning", "initializing", "importing", "deleting"}, m["state"]) || e.machineBusy(n, m) {
				continue
			}
			if _, ok := e.P.pluginInfo(e.P.nodeOf(m).Name, "backup"); !ok {
				continue
			}
			if active[n] >= room {
				break
			}
			name := str(m["name"])
			key := strconv.Itoa(n) + "/" + strconv.Itoa(o.VMID)
			if busy[str(n)+"/"+name] || busy[key] {
				continue
			}
			if last := e.S.SiteGet(backupLastKind, key); last != nil && now.Sub(time.Unix(int64(num(last["queued_at"])), 0)) < backupInterval {
				continue
			}
			who := D{"sub": "backup-schedule", "name": "backup-schedule", "admin": false}
			var op D
			if problem := attemptLogged("backup_schedule", func() {
				op = e.P.Operations.Submit("backup_run", D{"machine": name, "schedule": "daily"}, who, t,
					D{"plugin": D{"plugin": "backup", "operation": "run", "admin_only": false}})
			}); problem != nil {
				slog.Warn("backup_schedule_not_queued", "type", "maintenance", "tenant", n, "machine", name, "error", describe(problem))
				continue
			}
			active[n]++
			e.S.SitePut(backupLastKind, key, D{"queued_at": now.Unix(), "operation": op["id"]})
			e.S.Log("backup-schedule", n, "backup_run", D{"machine": name, "schedule": "daily", "operation": op["id"]}, "queued")
			queued = append(queued, key)
		}
	}
	return queued
}
