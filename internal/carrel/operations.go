package carrel

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
)

var terminal = []string{"succeeded", "failed", "rolled_back", "cleanup_failed"}

func publicOperation(o D) D {
	r := pick(o, "id", "tool", "state", "phase", "created_at", "updated_at", "attempts", "result", "error", "reserved", "resource_changes", "cleanup", "current_resource", "ready_at", "progress", "message")
	// unfenced says who cleared the fence and when (machine_unfence).
	if o["unfenced"] != nil {
		r["unfenced"] = o["unfenced"]
	}
	if o["state"] == "waiting" && o["waiting_for"] != nil {
		r["waiting_for"] = o["waiting_for"]
	}
	// done is the AIP-151 flag: generic client code needs no state list.
	r["done"] = contains(terminal, o["state"])
	if r["done"] == true {
		r["poll_after_seconds"] = nil
	} else {
		r["poll_after_seconds"] = max(5, min(60, int(num(o["ready_at"])-now())))
	}
	r["next_action"] = "operation_get"
	if o["state"] == "succeeded" {
		r["next_action"] = "use_result"
	} else if contains(terminal, o["state"]) {
		r["next_action"], r["next_action_detail"] = recoveryAction(o)
		if len(arr(o["recovery_machines"])) > 0 {
			r["machines"] = o["recovery_machines"]
		}
	}
	return r
}

type jobTask struct{ done chan struct{} }
type Operations struct {
	p     *Platform
	mu    sync.Mutex
	tasks map[string]*jobTask
	queue chan string
}

func NewOperations(p *Platform) *Operations {
	return &Operations{p: p, tasks: map[string]*jobTask{}, queue: make(chan string, 512)}
}
func (o *Operations) Save(op D) {
	op["updated_at"] = now()
	o.p.Store.Put("operations", op["id"], integer(op["tenant_n"]), op)
	o.p.NetBoxKick()
}
func (o *Operations) Find(t D, id string) D {
	op := o.p.Store.Get("operations", id)
	if op == nil || integer(op["tenant_n"]) != integer(t["n"]) {
		fail("not_found", "Operation not found in this tenant")
	}
	return op
}

// adminOnly reports whether op was run by an admin tool, which a member must
// not see.
func adminOnly(op D) bool {
	return named("admin_tools", str(op["tool"])) || boolean(obj(op["plugin"])["admin_only"])
}
func (o *Operations) CheckQueue(t D, tool string) {
	pending := o.p.Store.ActiveOperations()
	mine := filter(pending, func(v D) bool { return integer(v["tenant_n"]) == integer(t["n"]) })
	if tool != "tenant_suspend" && (len(pending) >= o.p.Config.MaxPendingOperations || len(mine) >= o.p.Config.MaxTenantPendingOperations) {
		fail("conflict", "Operation queue is full; wait for an existing operation", D{"retryable": true})
	}
}
func (o *Operations) Submit(tool string, a, w, t D, extra ...D) D {
	args := without(a, "dry_run", "idempotency_key", "wait_seconds", "detail")
	fingerprint := digest(string(encoded([]any{tool, withoutPortalKeys(args)})))
	key := str(a["idempotency_key"])
	if old := o.p.Store.OperationByKey(integer(t["n"]), key); key != "" && old != nil {
		if old["fingerprint"] != fingerprint {
			fail("conflict", "Idempotency key was already used for different arguments")
		}
		return publicOperation(old)
	}
	if tool == "tenant_suspend" {
		if old := find(o.p.Store.ActiveOperations(integer(t["n"])), func(v D) bool { return v["tool"] == tool }); old != nil {
			return publicOperation(old)
		}
	}
	o.CheckQueue(t, tool)
	var k any
	if key != "" {
		k = key
	}
	op := D{"id": randomID(), "tenant_n": t["n"], "tool": tool, "args": args, "who": clone(w), "fingerprint": fingerprint, "idempotency_key": k, "state": "queued", "phase": "awaiting_capacity_check", "reserved": false, "resource_changes": false, "dispatched": false, "created_at": now(), "queued_at": now(), "attempts": 0, "generation": 0}
	op = merge(append([]D{op}, extra...)...)
	o.Save(op)
	o.start(str(op["id"]))
	return publicOperation(op)
}
func (o *Operations) start(id string) {
	o.mu.Lock()
	if o.tasks[id] != nil {
		o.mu.Unlock()
		return
	}
	o.tasks[id] = &jobTask{make(chan struct{})}
	o.mu.Unlock()
	select {
	case o.queue <- id:
	case <-o.p.ctx.Done():
	}
}
func (o *Operations) Recover() {
	ops := o.p.Store.ActiveOperations()
	sort.Slice(ops, func(i, j int) bool {
		return num(fallback(ops[i], "queued_at", ops[i]["created_at"])) < num(fallback(ops[j], "queued_at", ops[j]["created_at"]))
	})
	for _, op := range ops {
		o.start(str(op["id"]))
	}
}
func (o *Operations) Loop() {
	defer o.p.wg.Done()
	for {
		select {
		case <-o.p.ctx.Done():
			return
		case id := <-o.queue:
			attemptLogged("operations_loop", func() { o.apply(id) })
		}
	}
}
func (o *Operations) finish(id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if task := o.tasks[id]; task != nil {
		close(task.done)
		delete(o.tasks, id)
	}
}
func (o *Operations) later(id string, at float64) {
	o.p.wg.Add(1)
	go func() {
		defer o.p.wg.Done()
		if sleep(o.p.ctx, time.Duration(max(0, at-now())*float64(time.Second))) {
			select {
			case o.queue <- id:
			case <-o.p.ctx.Done():
			}
		}
	}()
}
func (o *Operations) Wait(ctx context.Context, t D, id string, seconds int) D {
	o.Find(t, id)
	o.mu.Lock()
	task := o.tasks[id]
	o.mu.Unlock()
	if task != nil && seconds > 0 {
		timer := time.NewTimer(time.Duration(seconds) * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-task.done:
		case <-timer.C:
		}
	}
	return publicOperation(o.Find(t, id))
}
func (o *Operations) Retry(t D, id string, w D) D {
	o.p.writer.Lock()
	defer o.p.writer.Unlock()
	op := o.Find(t, id)
	if op["plugin"] == nil && !coreTools[str(op["tool"])] {
		// A snapshot operation recorded before the plugin took over: running it
		// again would use stale parameters (#705).
		if strings.HasPrefix(str(op["tool"]), "snapshot_") {
			fail("conflict", "This snapshot operation predates the snapshot plugin and cannot be retried; run the tool again", D{"recovery": "retry_new_call", "tool": op["tool"]})
		}
		fail("conflict", "carrel no longer runs this operation's tool itself; submit the action again", D{"recovery": "revise_request", "tool": op["tool"]})
	}
	if op["unfenced"] != nil {
		fail("conflict", "An admin cleared this operation's fence with machine_unfence; submit the action again", D{"recovery": "revise_request"})
	}
	if contains(terminal, op["state"]) && op["state"] != "succeeded" {
		if next, _ := recoveryAction(op); next == "revise_request" {
			return D{"operation": publicOperation(op)}
		}
		o.CheckQueue(t, str(op["tool"]))
		if op["state"] == "cleanup_failed" {
			op["resume_cleanup"] = true
		}
		if op["state"] == "rolled_back" {
			op["generation"] = integer(op["generation"]) + 1
			delete(op, "deployment")
		}
		delete(op, "prepared_result")
		op = merge(op, D{"state": "queued", "phase": "retry_queued", "who": w, "queued_at": now()})
		for _, k := range []string{"error", "result", "ready_at", "readiness_deadlines", "recovery_machines"} {
			delete(op, k)
		}
		o.Save(op)
		o.start(id)
	}
	return D{"operation": publicOperation(op)}
}

// cancelPhases are the waits a job reaches before it changes anything: each
// one is raised ahead of the tool's first write (#584).
var cancelPhases = []string{"waiting_for_priority_operation", "waiting_for_machine_operation", "waiting_for_import_slot", "waiting_for_migration_slot", "waiting_for_plugin"}

// Cancel ends an operation that has not changed anything yet: one never
// started, or one waiting its turn. It runs under the writer, so no worker
// holds the job, and a worker that picks it up later finds it finished.
func (o *Operations) Cancel(t D, id string, w D, dry bool) D {
	op := o.Find(t, id)
	// A member must not stop an admin job, such as a drain's move, that only
	// an admin can retry.
	if (named("admin_tools", str(op["tool"])) || boolean(obj(op["plugin"])["admin_only"])) && !boolean(w["admin"]) {
		fail("forbidden", "Only an admin can cancel an admin operation")
	}
	// Any kind of object can hold a reservation for the job: images too.
	reserved := len(o.p.Store.Rows("SELECT 1 FROM objects WHERE kind != 'operations' AND json_extract(data,'$.operation_id') = ? LIMIT 1", id)) > 0
	// tenant_suspend marks the tenant suspending when it is submitted.
	fresh := op["state"] == "queued" && integer(op["attempts"]) == 0 && op["tool"] != "tenant_suspend"
	// dispatched is false only while no attempt has reached the tool's
	// writes; a job from before the flag has none and stays uncancellable.
	waiting := op["state"] == "waiting" && contains(cancelPhases, op["phase"]) && op["dispatched"] == false && op["resource_changes"] == false && op["prepared_result"] == nil && !reserved
	if !fresh && !waiting && o.runningPlugin(op) {
		// The plugin run has started: ask the plugin to stop. The poll loop
		// then sees cancelled and ends the operation. A refusal, or an
		// answer other than cancelled, is a conflict, and the run goes on.
		if !dry {
			o.cancelPlugin(op)
		}
		return D{"operation": publicOperation(op)}
	}
	if !fresh && !waiting {
		fail("conflict", fmt.Sprintf("Only an operation that has changed nothing can be cancelled; this one is %s (%s)", op["state"], op["phase"]), D{"state": op["state"], "phase": op["phase"]})
	}
	if dry {
		return D{"operation": publicOperation(op)}
	}
	op = merge(op, D{"state": "failed", "phase": "cancelled", "cancelled_by": w["sub"],
		"error": D{"code": "cancelled", "message": "Cancelled before it changed anything", "recovery": "retry"}})
	for _, k := range []string{"ready_at", "waiting_for"} {
		delete(op, k)
	}
	o.Save(op)
	return D{"operation": publicOperation(op)}
}

// runningPlugin reports whether op is a plugin operation whose start was sent
// and whose run has not ended.
func (o *Operations) runningPlugin(op D) bool {
	plug := obj(op["plugin"])
	return op["state"] == "running" && plug != nil && boolean(plug["start_sent"]) && !boolean(plug["ended"]) && !boolean(plug["succeeded"])
}

// cancelPlugin sends cancel with the operation's key to its node. Only an
// answer of cancelled counts: a plugin that cannot stop the run, or a run
// that ended first, is returned as it stands, and the call is a conflict.
func (o *Operations) cancelPlugin(op D) {
	plug := obj(op["plugin"])
	name := str(plug["plugin"])
	target := o.p.nodeTarget(str(plug["node"]))
	ctx, stop := context.WithTimeout(o.p.ctx, 30*time.Second)
	defer stop()
	v, err := o.p.Backend.Call(ctx, D{"op": "plugin", "plugin": plug["plugin"], "operation": plug["operation"], "idempotency_key": plug["key"], "call": "cancel"}, target)
	if err == nil {
		state := str(obj(v)["state"])
		if state == "cancelled" {
			return
		}
		if state == "" {
			state = "unknown"
		}
		fail("conflict", fmt.Sprintf("Plugin %s did not cancel the operation; it is %s", name, state), D{"plugin_state": state, "recovery": "revise_request"})
	}
	code := str(obj(failureResult(err)["error"])["backend_code"])
	pluginRefusal(code, name, str(plug["node"]))
	fail("backend_unavailable", fmt.Sprintf("Plugin %s on node %s did not answer the cancel", name, plug["node"]), D{"recovery": "retry_infrastructure"})
}

// The FIFO writer applies durable changes. Guest readiness runs outside this writer.
// A restarted job resumes from its persisted result, without repeating PVE actions.
func (o *Operations) apply(id string) {
	o.p.writer.Lock()
	op := o.p.Store.Get("operations", id)
	if op == nil || contains(terminal, op["state"]) {
		o.p.writer.Unlock()
		o.finish(id)
		return
	}
	if op["state"] == "waiting" && num(op["ready_at"]) > now() {
		o.p.writer.Unlock()
		o.later(id, num(op["ready_at"]))
		return
	}
	e := o.p.execution(o.p.ctx)
	e.Op = op
	var result D
	complete := false
	err := attemptLogged("operation", func() {
		// Stored as running, the job was cut off by a restart, perhaps inside
		// its tool: what it wrote is unknown, so it can no longer be cancelled.
		if op["state"] == "running" {
			op["dispatched"] = true
		}
		if op["tool"] != "tenant_suspend" && find(e.S.ActiveOperations(), func(v D) bool { return v["tool"] == "tenant_suspend" }) != nil {
			panic(Waiting{"waiting_for_priority_operation", now() + 0.05})
		}
		t := e.S.TenantN(integer(op["tenant_n"]))
		cleanup := op["state"] == "cleaning_up" || boolean(op["resume_cleanup"])
		delete(op, "resume_cleanup")
		op["state"] = "running"
		op["phase"] = "applying"
		op["attempts"] = integer(op["attempts"]) + 1
		o.Save(op)
		if t["status"] != "active" && op["tool"] != "tenant_suspend" && !cleanup {
			fail("forbidden", "Tenant is suspended")
		}
		if cleanup {
			e.CleanupOutcome()
			complete = true
			return
		}
		if e.BindMachine(t) || e.BindObject(t) {
			// A freeze whose machine was deleted after it failed holds a
			// reservation that nothing else would release.
			if op["tool"] == "machine_freeze" {
				e.Transaction(func(tx *Execution) { tx.releaseFrozen(str(op["id"])) })
			}
			e.Reconcile()
			op["result"] = D{"ok": true, "already_deleted": true}
			op["state"] = "succeeded"
			op["phase"] = "complete"
			complete = true
			return
		}
		e.CheckBusy(t)
		if saved, ok := op["prepared_result"]; ok {
			result = obj(saved)
		} else {
			// Past this point the tool may have written, whatever the attempt
			// ends with; only a wait it raises before its writes leaves the
			// job cancellable (#584). Retries keep the flag.
			func() {
				defer func() {
					if r := recover(); r != nil {
						if _, wait := r.(Waiting); !wait {
							op["dispatched"] = true
						}
						panic(r)
					}
				}()
				result, _ = e.Dispatch(str(op["tool"]), obj(op["args"]), obj(op["who"]))
			}()
			op["dispatched"] = true
			op["prepared_result"] = result
		}
		op["phase"] = "waiting_for_guest"
		o.Save(op)
	})
	if err != nil {
		o.handleError(e, err)
		complete = true
	}
	if complete {
		o.saveOutcome(e)
		o.p.writer.Unlock()
		if op["state"] == "waiting" {
			o.later(id, num(op["ready_at"]))
		} else {
			o.finish(id)
		}
		return
	}
	o.p.writer.Unlock()
	o.p.wg.Add(1)
	go func() {
		defer o.p.wg.Done()
		problem := attemptLogged("operation_ready", func() {
			t := e.S.TenantN(integer(op["tenant_n"]))
			machines := filter(e.S.Objects("machines", integer(t["n"])), func(m D) bool { return m["operation_id"] == id })
			// Existing machines with attached NICs and snapshot restores also need readiness.
			ids := []any{}
			if target := obj(op["machine_target"])["vmid"]; target != nil {
				ids = append(ids, target)
			}
			for _, nic := range dicts(obj(op["deployment"])["nics"]) {
				ids = append(ids, nic["vmid"])
			}
			for _, vmid := range ids {
				if m := e.S.Get("machines", str(vmid)); m != nil && find(machines, func(v D) bool { return integer(v["vmid"]) == integer(vmid) }) == nil {
					machines = append(machines, m)
				}
			}
			if pub := obj(result["machine"]); pub["name"] != nil && op["tool"] != "machine_freeze" && op["tool"] != "machine_thaw" {
				m := e.Machine(t, pub["name"])
				machines = filter(machines, func(v D) bool { return integer(v["vmid"]) != integer(m["vmid"]) })
				machines = append(machines, m)
			}
			for _, m := range machines {
				// A reset that did not start the VM has nothing to wait for:
				// a stopped VM cannot report (issue #832).
				if op["tool"] == "machine_reset_access" && obj(op["reset"])["restart"] != true {
					continue
				}
				// A branch still to copy is waited for by PerformBranchCopy.
				if contains([]string{"initializing", "provisioning", "needs_owner_fix"}, m["state"]) && m["branch_copy"] == nil {
					previous := ""
					if op["tool"] == "machine_power" {
						previous = str(obj(op["power_restore"])["boot_id"])
					}
					e.WaitReady(m, previous)
				}
			}
			e.runPhases()
		})
		o.p.writer.Lock()
		defer o.p.writer.Unlock()
		if o.p.ctx.Err() != nil {
			return
		}
		if problem == nil {
			problem = attemptLogged("operation_finish", func() {
				t := e.S.TenantN(integer(op["tenant_n"]))
				result = merge(result, e.runFinish(t))
				if pub := obj(result["machine"]); pub["name"] != nil && op["tool"] != "machine_freeze" && op["tool"] != "machine_thaw" {
					result["machine"] = e.PublicMachine(e.Machine(t, pub["name"]), e.ports(integer(t["n"])))
				}
				op["result"] = merge(D{"ok": true}, result)
				op["state"] = "succeeded"
				op["phase"] = "complete"
				op["resource_changes"] = fallback(result, "resource_changes", true)
				delete(op, "ready_at")
				delete(op, "prepared_result")
			})
		}
		if problem != nil {
			o.handleError(e, problem)
		}
		o.saveOutcome(e)
		if op["state"] == "waiting" {
			o.later(id, num(op["ready_at"]))
		} else {
			o.finish(id)
		}
	}()
}

// operationSite is the site an operation ran on: the one placement chose,
// else its machine's, else "" for the home site (#1198).
func (o *Operations) operationSite(e *Execution) (name string) {
	if s := str(e.Op["site"]); s != "" {
		return s
	}
	bound := obj(e.Op["machine_target"])
	if s := str(e.Op["machine_site"]); s != "" {
		return s
	}
	id := bound["vmid"]
	if id == nil {
		return ""
	}
	_ = attempt(func() {
		// A VMID can be reused after the machine was deleted: a current row
		// counts only when it is the allocation the operation bound (#1302).
		if m := e.S.Get("machines", str(id)); m != nil {
			if bound["identity"] != nil && !equal(machineIdentity(m), bound["identity"]) {
				return
			}
			name = o.p.siteOf(m).Name
		} else if f := frozenRow(e.S, id); f != nil {
			name = o.p.frozenSite(f).Name
		}
	})
	return name
}

func (o *Operations) handleError(e *Execution, err any) {
	if o.p.ctx.Err() != nil {
		return
	}
	op := e.Op
	if w, ok := err.(Waiting); ok {
		op["state"] = "waiting"
		op["phase"] = w.Phase
		op["ready_at"] = w.ReadyAt
		return
	}
	op["state"] = "failed"
	op["phase"] = "failed"
	op["error"] = o.p.failureResultAt(err, o.operationSite(e))["error"]
	if op["plugin"] != nil {
		if problem := attemptLogged("plugin_object_settle", func() { e.settlePluginObject(false) }); problem != nil {
			op["error"] = merge(obj(op["error"]), D{"plugin_object": "not_settled"})
		}
	}
	// A freeze with no plugin run whose fate is unknown gives its reserved
	// disk back, whatever the error: the key is saved before a run is sent,
	// so no key means no backup is running. One whose run may still be going
	// (its key is kept) keeps it, or the race would reopen while the backup
	// runs. A retry reserves again.
	if op["tool"] == "machine_freeze" && !pendingFreezeRun(op, "freeze_run") {
		e.Transaction(func(tx *Execution) { tx.releaseFrozen(str(op["id"])) })
	}
	slog.Log(context.Background(), failureLevel(err), "operation_failed", "operation", op["id"], "tool", op["tool"], "code", obj(op["error"])["code"], "error_type", fmt.Sprintf("%T", err))
	if op["tool"] == "deployment_apply" && textAt(obj(op["args"]), "on_failure", "rollback") == "rollback" {
		op["state"] = "cleaning_up"
		op["phase"] = "removing_new_resources"
		o.Save(op)
		e.CleanupOutcome()
	}
}

// failureLevel says who must hear about a failed operation. INFO is only for
// the refusals named here, which the member can fix. WARN is for admission
// out of room and a guest that did not come up. Everything else is ERROR and
// reaches the alerts (PLAN 9.3): a code nobody listed, an error that is not
// a refusal, and any refusal whose recovery names the operators.
func failureLevel(err any) slog.Level {
	f, refusal := err.(Failure)
	if !refusal {
		return slog.LevelError
	}
	failure := obj(f.Result["error"])
	if contains([]string{"contact_administrator", "retry_infrastructure"}, failure["recovery"]) {
		return slog.LevelError
	}
	switch str(failure["code"]) {
	case "invalid", "not_found", "forbidden", "quota_exceeded", "conflict":
		return slog.LevelInfo
	case "unsupported":
		// A site with no DNS provider or no gateway chose so. Any other missing
		// feature may be a fault, a freeze token that lost a privilege
		// for one, and stays an error.
		if siteChoices[str(failure["feature"])] {
			return slog.LevelInfo
		}
	case "capacity_exhausted", "guest_not_ready":
		return slog.LevelWarn
	}
	return slog.LevelError
}
func (o *Operations) saveOutcome(e *Execution) {
	if o.p.ctx.Err() != nil {
		return
	}
	op := e.Op
	reserved := false
	for _, kind := range []string{"machines", "networks", "snapshots", "ports", "domains", "peers", "vips", "vpn_clients", pluginObjectRows} {
		for _, v := range e.S.Objects(kind, integer(op["tenant_n"])) {
			reserved = reserved || v["operation_id"] == op["id"]
		}
	}
	op["reserved"] = reserved
	if contains(terminal, op["state"]) && op["state"] != "succeeded" {
		machines := []D{}
		for _, m := range e.S.Objects("machines", integer(op["tenant_n"])) {
			bound := obj(op["machine_target"])
			if m["operation_id"] == op["id"] || equal(machineIdentity(m), obj(obj(op["deployment"])["bindings"])[str(m["vmid"])]) || (integer(m["vmid"]) == integer(bound["vmid"]) && equal(machineIdentity(m), bound["identity"])) {
				machines = append(machines, machineSummary(e.PublicMachine(m, e.ports(integer(op["tenant_n"])))))
			}
		}
		op["recovery_machines"] = machines
	}
	sent := e.emitOperationEvents(op)
	o.Save(op)
	if sent {
		o.p.events.notify()
	}
	event := "operation_waiting"
	if contains(terminal, op["state"]) {
		event = "operation_finished"
	}
	e.S.Log(str(obj(op["who"])["sub"]), op["tenant_n"], event, D{"operation": op["id"], "tool": op["tool"]}, str(op["state"]))
}
func (e *Execution) BindMachine(t D) bool {
	op, a := e.Op, obj(e.Op["args"])
	if a["machine"] == nil || op["tool"] == "machine_thaw" {
		return false
	}
	// A frozen machine has no live row to bind: deleting it is its own path.
	if f := e.frozenMachine(t, a["machine"]); f != nil && op["tool"] == "machine_delete" && e.S.Get("machines", str(f["vmid"])) == nil {
		return false
	}
	bound := obj(op["machine_target"])
	var m D
	if len(bound) > 0 {
		m = find(e.S.Objects("machines", integer(t["n"])), func(m D) bool { return integer(m["vmid"]) == integer(bound["vmid"]) })
		if m == nil {
			if op["tool"] == "machine_delete" || op["tool"] == "machine_freeze" {
				return true
			}
			fail("not_found", "The operation's original machine no longer exists")
		}
		if !equal(machineIdentity(m), bound["identity"]) {
			fail("conflict", "VMID now belongs to a different allocation; retry refused", D{"recovery": "revise_request"})
		}
		a["machine"] = str(bound["vmid"])
	} else {
		m = e.Machine(t, a["machine"])
		op["machine_target"] = D{"vmid": m["vmid"], "identity": machineIdentity(m)}
		op["machine_site"] = e.P.siteOf(m).Name
		e.P.Operations.Save(op)
	}
	if op["tool"] == "machine_nic_detach" {
		nic := find(dicts(m["nics"]), func(n D) bool { return integer(n["index"]) == integer(a["nic"]) })
		var identity any
		if nic != nil {
			identity = []any{nic["network"], nic["mac"], nic["operation_id"]}
		}
		if target, ok := op["nic_target"]; ok {
			if nic == nil {
				return true
			}
			if !equal(identity, target) {
				fail("conflict", "NIC index belongs to a different attachment; retry refused", D{"recovery": "revise_request"})
			}
		} else if nic != nil {
			op["nic_target"] = identity
			e.P.Operations.Save(op)
		}
	}
	return false
}
func (e *Execution) BindObject(t D) bool {
	selectors := map[string][3]string{"machine_nic_attach": {"networks", "network", "name"}, "network_delete": {"networks", "network", "name"}, "port_close": {"ports", "id", "id"}, "domain_remove": {"domains", "name", "name"}, "peer_revoke": {"peers", "id", "id"}, "vip_remove": {"vips", "name", "name"}, "vpn_client_remove": {"vpn_clients", "name", "name"}, "port_open": {"vips", "vip", "name"}, "domain_add": {"vips", "vip", "name"}}
	op, a := e.Op, obj(e.Op["args"])
	spec, ok := selectors[str(op["tool"])]
	if !ok {
		return false
	}
	kind, arg, field := spec[0], spec[1], spec[2]
	objects := e.S.Objects(kind, integer(t["n"]))
	bound := obj(op["object_target"])
	if len(bound) > 0 {
		o := find(objects, func(o D) bool { return o["id"] == bound["id"] })
		if o == nil {
			if !contains([]string{"machine_nic_attach", "port_open", "domain_add"}, op["tool"]) {
				return true
			}
			fail("not_found", "The operation's original resource no longer exists")
		}
		if !equal(o["operation_id"], bound["operation_id"]) {
			fail("conflict", "Resource identifier belongs to a different allocation; retry refused", D{"recovery": "revise_request"})
		}
	} else {
		o := find(objects, func(o D) bool {
			return a[arg] == o["id"] || a[arg] == o[field]
		})
		if o != nil {
			op["object_target"] = D{"id": o["id"], "operation_id": o["operation_id"]}
			e.P.Operations.Save(op)
		}
	}
	return false
}

// Keep edits of a machine ordered while its boot is being verified. Other allocations can proceed.
func (e *Execution) CheckBusy(t D) {
	if e.Op["tool"] == "tenant_suspend" {
		return
	}
	targets := map[int]bool{}
	if e.Op["tool"] == "domain_remove" {
		if d, ok := rowOf[domainRecord](e.S, "domains", str(obj(e.Op["object_target"])["id"])); ok {
			targets[d.VMID] = true
		}
	}
	if id := obj(e.Op["machine_target"])["vmid"]; id != nil {
		targets[integer(id)] = true
	}
	// A database branch copies its parent's disk: it waits for the parent's
	// moves, restores and freezes like a job on the parent.
	if parent := e.Op["branch_parent"]; parent != nil {
		targets[integer(parent)] = true
	}
	if parent := obj(obj(e.Op["args"])["database"])["branch_of"]; parent != nil && e.Op["tool"] == "machine_create" {
		if m := find(e.S.Objects("machines", integer(t["n"])), func(m D) bool { return m["name"] == parent || str(m["vmid"]) == str(parent) }); m != nil {
			targets[integer(m["vmid"])] = true
		}
	}
	// A frozen machine has no live row to bind; a thaw may be restoring it.
	if f := e.frozenMachine(t, obj(e.Op["args"])["machine"]); f != nil && obj(e.Op["args"])["machine"] != nil {
		targets[integer(f["vmid"])] = true
	}
	if e.Op["tool"] == "deployment_apply" {
		args := obj(e.Op["args"])
		refs := []any{}
		for _, a := range append(dicts(args["attachments"]), dicts(args["access"])...) {
			refs = append(refs, a["machine"])
		}
		for _, p := range dicts(args["publications"]) {
			refs = append(refs, p["machine"])
		}
		for _, c := range dicts(args["connections"]) {
			refs = append(refs, c["from"], c["to"])
		}
		for _, m := range e.S.Objects("machines", integer(t["n"])) {
			for _, ref := range refs {
				if str(ref) == str(m["name"]) || str(ref) == str(m["vmid"]) {
					targets[integer(m["vmid"])] = true
				}
			}
		}
	}
	// machine_ca_backfill writes a stopped VM's disk with the writer
	// released: a job on that VM waits until the record is saved.
	for _, vmid := range e.P.backfillVMIDs() {
		if targets[vmid] || e.Op["tool"] == "platform_power" {
			panic(Waiting{"waiting_for_machine_operation", now() + 1})
		}
	}
	// A plugin run of unknown fate may still be writing a machine's disk:
	// nothing else runs on it until that operation is retried to its end.
	for vmid := range targets {
		m := e.S.Get("machines", fmt.Sprint(vmid))
		if fence := str(m["plugin_fence"]); m != nil && fence != "" && fence != str(e.Op["id"]) && e.Op["tool"] != "platform_power" {
			fail("conflict", "A plugin operation on this machine may still be running; retry it with operation_retry first",
				D{"recovery": "resolve_prerequisite", "operation": fence})
		}
	}
	for _, other := range e.S.ActiveOperations() {
		if other["id"] == e.Op["id"] || !contains([]string{"waiting_for_guest", "preparing_publication", "publishing", "moving_machine", "freezing_machine", "restoring_machine", "copying_database"}, other["phase"]) {
			continue
		}
		// A platform power job waits for every running machine job, and
		// every job on one of its machines waits for it. The job it waits
		// for is in the operation, for the admin (#195).
		if e.Op["tool"] == "platform_power" {
			e.Op["waiting_for"] = pick(other, "id", "tool", "phase", "current_resource")
			panic(Waiting{"waiting_for_machine_operation", now() + 1})
		}
		ids := arr(obj(other["deployment"])["machines"])
		for _, r := range dicts(obj(other["platform"])["targets"]) {
			ids = append(ids, r["vmid"])
		}
		if id := obj(other["machine_target"])["vmid"]; id != nil {
			ids = append(ids, id)
		}
		for vmid := range obj(obj(other["deployment"])["bindings"]) {
			ids = append(ids, vmid)
		}
		if id := obj(other["thaw"])["vmid"]; id != nil {
			ids = append(ids, id)
		}
		// A branch's parent is busy until its disk is copied.
		if id := other["branch_parent"]; id != nil {
			ids = append(ids, id)
		}
		for _, m := range e.S.Objects("machines", integer(t["n"])) {
			if m["operation_id"] == other["id"] {
				ids = append(ids, m["vmid"])
			}
		}
		for _, id := range ids {
			if targets[integer(id)] {
				panic(Waiting{"waiting_for_machine_operation", now() + 1})
			}
		}
	}
}
