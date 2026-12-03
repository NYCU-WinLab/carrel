package carrel

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/NYCU-WinLab/carrel/plugins/freeze"
)

// The freeze tests were written against the node agent's freeze, thaw,
// backup_remove and backup_sweep actions. Since #720 carrel sends those to
// the freeze plugin; the shim below answers a plugin job by asking the test's
// handler the action it replaced, so each scenario keeps its handler and its
// failures. A handler's error becomes a failed run, as the plugin reports one.

// freezePluginInfo is the freeze plugin's Describe as an agent reports it.
func freezePluginInfo() PluginInfo {
	d := freeze.Describe()
	pl := PluginInfo{Name: d.Name, Version: d.Version, Contract: d.Contract, Supported: true}
	for _, op := range d.Operations {
		pl.Operations = append(pl.Operations, PluginOperation{Name: op.Name, Description: op.Description, Params: json.RawMessage(op.ParamsSchema),
			Member: op.Member, ReadOnly: op.ReadOnly, Destructive: op.Destructive, Idempotent: op.Idempotent, Toolset: op.Toolset, DryRun: op.DryRun,
			ObjectKind: op.ObjectKind, ObjectEffect: op.ObjectEffect, ObjectParam: op.ObjectParam, Stopped: op.Stopped, Rewinds: op.Rewinds, Confirm: op.Confirm})
	}
	for _, q := range d.Quota {
		pl.Quota = append(pl.Quota, PluginQuota{Name: q.Name, DefaultLimit: q.DefaultLimit, Unit: q.Unit, Measured: q.Measured})
	}
	for _, k := range d.Objects {
		kind := PluginObjectKind{Name: k.Name, Disk: k.Disk, Holds: k.Holds, Gone: k.Gone}
		for _, c := range k.Charges {
			kind.Charges = append(kind.Charges, PluginCharge{Dimension: c.Dimension, Amount: c.Amount, Per: c.Per})
		}
		pl.Objects = append(pl.Objects, kind)
	}
	return pl
}

// reportFreeze has every node report the freeze plugin, beside others.
func reportFreeze(p *Platform, others ...PluginInfo) {
	pluginPoll = time.Millisecond
	if msg := CheckPlugins(append([]PluginInfo{freezePluginInfo()}, others...)); msg != "" {
		panic(msg)
	}
	for _, n := range p.Config.Nodes {
		p.Hub.Hello(n.Name, "s", AgentProtocol, "test", append([]PluginInfo{freezePluginInfo()}, others...))
		p.Hub.Heartbeat(n.Name, "s", uint64(time.Now().UnixNano()), nil)
	}
}

// errUnreachable from a handler makes the shim answer as an agent that could
// not reach the plugin: the run's fate is unknown, so carrel asks again.
var errUnreachable = errors.New("plugin unreachable")

// errNoRecord from a handler makes the shim answer as a plugin with no record
// of the run (not_found): its start never arrived.
var errNoRecord = errors.New("no record of the run")

// isFreezeJob tells a job for the freeze plugin.
func isFreezeJob(r D) bool { return r["op"] == "plugin" && r["plugin"] == frozenPlugin }

// freezeLegacy are the node agent actions a freeze plugin job replaced.
func freezeLegacy(r D, target string) []D {
	params, m := obj(r["params"]), obj(r["machine"])
	switch r["operation"] {
	case "freeze":
		return []D{{"op": "freeze", "machine": m, "freeze_id": r["idempotency_key"]}}
	case "thaw":
		return []D{{"op": "thaw", "machine": merge(m, D{"node": target}), "volid": m["backup_volid"], "storage": m["backup_storage"]}}
	case "frozen-delete":
		out := []D{}
		if params["vmid"] != nil {
			out = append(out, D{"op": "thaw", "machine": pick(params, "vmid", "kind", "name"), "volid": params["volid"], "discard": true})
		}
		return append(out, D{"op": "backup_remove", "machine": D{"vmid": params["vmid"]}, "volid": params["volid"], "note": params["note"]})
	case "backup-sweep":
		return []D{merge(D{"op": "backup_sweep"}, params)}
	}
	return nil
}

// shimRunning makes the shim answer each start as a plugin whose run takes a
// while: running, with progress; the get after it runs the legacy actions.
var shimRunning bool

// shimRefuses makes the shim answer a start it returns true for as a plugin
// that refuses it before it ran (an older plugin on that node).
var shimRefuses func(r D, target string) bool

// shimPassUnverified lets the shim pass a succeeded freeze whose backup is not
// verified through to the core, as a plugin could report one, so the core's own
// check of backup.verification is tested.
var shimPassUnverified bool

// freezeShim answers a freeze plugin job with what handle answers its
// legacy actions: done at once, failed on the first error.
func freezeShim(r D, target string, handle func(D) (any, error)) (any, error) {
	key := r["idempotency_key"]
	if r["call"] == "start" && shimRefuses != nil && shimRefuses(r, target) {
		return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "backend_code": "plugin_refused"}}}
	}
	if shimRunning && r["call"] == "start" {
		return D{"idempotency_key": key, "state": "running", "done": false, "progress": 10, "message": "working"}, nil
	}
	var last any
	for _, l := range freezeLegacy(r, target) {
		// The handler can tell a get, which only asks after a run, from a start.
		l["call"] = r["call"]
		v, err := handle(l)
		if errors.Is(err, errUnreachable) {
			return nil, err
		}
		if errors.Is(err, errNoRecord) {
			return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "backend_code": "not_found", "message": err.Error()}}}
		}
		if err != nil {
			return D{"idempotency_key": key, "state": "failed", "done": true, "error": err.Error()}, nil
		}
		last = v
	}
	result := D{}
	switch r["operation"] {
	case "freeze":
		b := obj(last)
		// "none" is the plugin's word on a storage that verifies no backup (#992).
		if !shimPassUnverified && ((b["verification"] != "ok" && b["verification"] != "none") || b["volid"] == nil) {
			return D{"idempotency_key": key, "state": "failed", "done": true, "error": "the backup was not verified; it was removed"}, nil
		}
		result = D{"gone": true, "backup": pick(b, "volid", "size", "note", "verification")}
	case "thaw":
		result = pick(obj(last), "thaw_backup")
	case "backup-sweep":
		result = obj(last)
	}
	return D{"idempotency_key": key, "state": "succeeded", "done": true, "result": result}, nil
}
