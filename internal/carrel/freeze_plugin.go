package carrel

import (
	"fmt"
	"slices"
	"time"
)

// The freeze plugin does the work on the node (#720): the backup, its
// verification and the removal of the machine, the restore, and the removal
// of backups. carrel checks the request, keeps the records and moves the
// machine row; it calls the plugin through the agent as a plugin tool's
// operation does, but under its own tools machine_freeze and machine_thaw.

// freezeNode is the node that runs a freeze plugin operation: prefer when it
// reports the plugin, else the first undrained node that does, else "".
func (e *Execution) freezeNode(prefer string) string {
	nodes := e.P.nodeConfigs()
	// Only a lab node: a private site's node never runs a freeze, even when
	// a machine there names it (#1122).
	if prefer != "" && !slices.ContainsFunc(nodes, func(n NodeConfig) bool { return n.Name == prefer }) {
		return ""
	}
	if prefer != "" {
		if _, ok := e.P.pluginInfo(prefer, frozenPlugin); ok {
			return prefer
		}
	}
	if prefer != "" {
		// Its backup storage is the site's own.
		nodes = e.P.siteOfNode(prefer).Nodes
	}
	for _, n := range nodes {
		if _, ok := e.P.pluginInfo(n.Name, frozenPlugin); ok && !e.drained(n.Name) {
			return n.Name
		}
	}
	return ""
}

// siteFreezeNode is the first undrained node of site s that reports the
// freeze plugin, else the site's first node, for freezeNode to settle.
func (e *Execution) siteFreezeNode(s site) string {
	for _, n := range s.Nodes {
		if _, ok := e.P.pluginInfo(n.Name, frozenPlugin); ok && !e.drained(n.Name) {
			return n.Name
		}
	}
	return s.first().Name
}

// freezeProblem says why this site cannot freeze machines now, or "": no
// node reports the freeze plugin as supported. The reason is the first
// node's own, from its Probe.
func (p *Platform) freezeProblem(s site) string {
	if s.Kind == siteKindPrivate {
		// Its backups would sit on its owner's host (#1098).
		return "A private site does not offer this"
	}
	reason := "No node reports the freeze plugin"
	for _, n := range s.Nodes {
		for _, pl := range p.Hub.Plugins(n.Name, time.Now()) {
			if pl.Name != frozenPlugin {
				continue
			}
			if pl.Supported {
				return ""
			}
			if pl.Reason != "" && reason == "No node reports the freeze plugin" {
				reason = fmt.Sprintf("The freeze plugin on node %s cannot run: %s", n.Name, pl.Reason)
			}
		}
	}
	return reason
}

// processStart is when this process started: the agents report their
// plugins a moment after it.
var processStart = time.Now()

// awaitFreezePlugin keeps a freeze or a thaw operation waiting while no node
// reports the freeze plugin, rather than fail it for good (unsupported is not
// retried): after carrel starts, until an agent connects, and while the
// operation has a run already sent. It waits pluginWaitForNode at most. A run
// already sent then fails backend_unavailable, which a retry resumes.
func (e *Execution) awaitFreezePlugin(tool string) {
	if e.Op == nil || (tool != "machine_freeze" && tool != "machine_thaw") || e.P.anySiteFreezes() {
		return
	}
	pending := pendingFreezeRun(e.Op, "freeze_run") || pendingFreezeRun(e.Op, "thaw_run")
	if !pending && (time.Since(processStart).Seconds() >= pluginWaitForNode || e.P.anyAgentConnected()) {
		return
	}
	since := num(e.Op["freeze_wait_since"])
	if since == 0 {
		since = now()
		e.Op["freeze_wait_since"] = since
		e.P.Operations.Save(e.Op)
	}
	if now()-since < pluginWaitForNode {
		panic(Waiting{"waiting_for_plugin", now() + pluginRecheck})
	}
	if pending {
		fail("backend_unavailable", "No node reports the freeze plugin", D{"recovery": "retry_infrastructure", "reason": e.P.freezeProblem(e.P.home())})
	}
}

// anyAgentConnected says an agent polls: its report, plugins or none, is in.
func (p *Platform) anyAgentConnected() bool {
	for _, n := range p.Nodes() {
		if p.Hub.Status(n.Name, time.Now())["connected"] == true {
			return true
		}
	}
	return false
}

// anySiteFreezes is whether some site can freeze machines now.
func (p *Platform) anySiteFreezes() bool {
	for _, s := range p.Sites() {
		if p.freezeProblem(s) == "" {
			return true
		}
	}
	return false
}

// requireFreeze fails a freeze or a thaw on a site that cannot run one.
func (e *Execution) requireFreeze(s site) {
	if problem := e.P.freezeProblem(s); problem != "" {
		fail("backend_unavailable", "Freezing machines is not set up on this site", D{"recovery": "contact_administrator", "reason": problem})
	}
}

// freezeKey is the idempotency key of the operation's current plugin run,
// kept under field ("freeze_run" or "thaw_run") beside the plan, which a
// retry plans anew: the operation's id and the run's number. A run known to
// have failed gives way to the next number (dropFreezeKey), so a retry backs
// up again rather than reading the failure; one whose fate is unknown keeps
// its key, so a retry asks after it.
func freezeKey(op D, field string) string {
	run := obj(op[field])
	if k := str(run["key"]); k != "" {
		return k
	}
	run["runs"] = integer(run["runs"]) + 1
	run["key"] = fmt.Sprintf("%s-%d", op["id"], integer(run["runs"]))
	op[field] = run
	return str(run["key"])
}

// pendingFreezeRun says the operation has a run under field whose fate is
// unknown or which succeeded unrecorded: a retry must ask after it, whatever
// the node shows now.
func pendingFreezeRun(op D, field string) bool {
	return op != nil && str(obj(op[field])["key"]) != ""
}

// dropFreezeKey forgets the key of a run known to have ended.
func dropFreezeKey(op D, field string) {
	run := obj(op[field])
	delete(run, "key")
	op[field] = run
}

// freezeCall runs operation of the freeze plugin on node to its end and
// returns its result. A failed run fails the call with the plugin's code; it
// first gives ended the plugin's answer (nil for a refused start), which lets
// the caller drop the run's key, unless that run was sent before. A run the
// plugin cannot be asked about for pluginPatience in a row fails
// backend_unavailable and keeps its key.
func (e *Execution) freezeCall(node, operation, key string, params, machine D, reservation string, ended func(D)) D {
	// After a restart the agents report their plugins a moment after
	// recovery resumes the operations: wait for this node's report as for a
	// plugin that does not answer, rather than fail a run carrel has not
	// heard the end of. Only an operation's own run waits: a call made under
	// the writer (heldCall) must not hold it.
	op, ok := e.P.pluginOperation(node, frozenPlugin, operation)
	for waited := time.Now(); !ok && e.Op != nil && time.Since(waited) < pluginPatience; op, ok = e.P.pluginOperation(node, frozenPlugin, operation) {
		if !sleep(e.Ctx, pluginPoll) {
			panic(e.Ctx.Err())
		}
	}
	pl, _ := e.P.pluginInfo(node, frozenPlugin)
	if !ok {
		fail("backend_unavailable", fmt.Sprintf("Node %s does not report the freeze plugin with operation %s", node, operation),
			D{"recovery": "retry_infrastructure"})
	}
	job := D{"op": "plugin", "plugin": frozenPlugin, "operation": operation, "idempotency_key": key}
	target := e.P.nodeTarget(node)
	var unreachable time.Time
	started := false
	ask := func(call string) D {
		for {
			r := merge(job, D{"call": call})
			if call == "start" {
				r["params"], r["operation_spec"] = params, PluginOperationSpec(pl, op)
				if machine != nil {
					r["machine"] = machine
				}
				if reservation != "" {
					r["reservation"] = reservation
				}
			}
			v, err := e.P.Backend.Call(e.Ctx, r, target)
			resent := call == "start" && started
			if call == "start" {
				started = true
			}
			if e.Ctx.Err() != nil {
				panic(e.Ctx.Err())
			}
			if err == nil {
				// Patience runs from the first of the failures in a row,
				// not from the first of the run.
				unreachable = time.Time{}
				return obj(v)
			}
			code := str(obj(failureResult(err)["error"])["backend_code"])
			switch {
			case resent && slices.Contains([]string{"invalid", "conflict", "plugin_refused"}, code):
				// A start sent again after one whose answer was lost: the
				// first may be running, so the key stays and a retry asks.
				fail("backend_unavailable", fmt.Sprintf("The freeze plugin on node %s refused a start sent again", node), D{"recovery": "retry_infrastructure"})
			case call == "start" && slices.Contains([]string{"invalid", "conflict", "plugin_refused"}, code):
				// Refused before it ran: nothing was done under the key.
				ended(nil)
				pluginRefusal(code, frozenPlugin, node)
			case call == "get" && code == "not_found":
				fail("plugin_failed", "The freeze plugin has no record of the operation", D{"recovery": "retry"})
			}
			if unreachable.IsZero() {
				unreachable = time.Now()
			} else if time.Since(unreachable) > pluginPatience {
				fail("backend_unavailable", fmt.Sprintf("The freeze plugin on node %s did not answer", node), D{"recovery": "retry_infrastructure"})
			}
			if !sleep(e.Ctx, pluginPoll) {
				panic(e.Ctx.Err())
			}
		}
	}
	r := ask("start")
	for !boolean(r["done"]) {
		if e.Op != nil && (r["message"] != e.Op["message"] || r["progress"] != e.Op["progress"]) {
			e.P.writer.Lock()
			e.Op["progress"], e.Op["message"] = r["progress"], r["message"]
			e.P.Operations.Save(e.Op)
			e.P.writer.Unlock()
		}
		if !sleep(e.Ctx, pluginPoll) {
			panic(e.Ctx.Err())
		}
		r = ask("get")
	}
	if r["state"] != "succeeded" {
		ended(r)
		if r["state"] == "cancelled" {
			fail("cancelled", "The freeze plugin cancelled the operation", D{"recovery": "retry"})
		}
		pluginFailure(frozenPlugin, r)
	}
	return obj(decodeResult(r["result"]))
}

// freezeRunKnown asks the plugin on node after the run under key without
// starting it: false when the plugin has no record of it, so its start never
// arrived and nothing was done under it. A plugin that cannot be asked for
// pluginPatience in a row fails backend_unavailable, and the key stays.
func (e *Execution) freezeRunKnown(node, operation, key string) bool {
	job := D{"op": "plugin", "plugin": frozenPlugin, "operation": operation, "idempotency_key": key, "call": "get"}
	target := e.P.nodeTarget(node)
	var unreachable time.Time
	for {
		_, err := e.P.Backend.Call(e.Ctx, job, target)
		if e.Ctx.Err() != nil {
			panic(e.Ctx.Err())
		}
		if err == nil {
			return true
		}
		if str(obj(failureResult(err)["error"])["backend_code"]) == "not_found" {
			return false
		}
		if unreachable.IsZero() {
			unreachable = time.Now()
		} else if time.Since(unreachable) > pluginPatience {
			fail("backend_unavailable", fmt.Sprintf("The freeze plugin on node %s did not answer", node), D{"recovery": "retry_infrastructure"})
		}
		if !sleep(e.Ctx, pluginPoll) {
			panic(e.Ctx.Err())
		}
	}
}

// decodeResult reads a plugin result, a JSON object or its text.
func decodeResult(v any) any {
	if s, ok := v.(string); ok {
		return decode(s)
	}
	return v
}

// heldCall is e for a freeze plugin call made while holding the writer: it
// writes no progress, which would take the writer again, and does not wait
// for a node to report the plugin.
func (e *Execution) heldCall() *Execution {
	held := *e
	held.Op = nil
	return &held
}

// freezeAdmin runs an admin operation of the freeze plugin, which names no
// machine, on the node prefer or another that reports the plugin. Its
// callers hold the writer.
func (e *Execution) freezeAdmin(prefer, operation string, params D) D {
	node := e.freezeNode(prefer)
	if node == "" {
		fail("backend_unavailable", "Freezing machines is not set up on this site", D{"recovery": "contact_administrator", "reason": e.P.freezeProblem(e.P.home())})
	}
	return e.heldCall().freezeCall(node, operation, operation+"-"+randomID(), params, nil, "", func(D) {})
}
