package carrel

// Plugin tools (#564, #661): every operation a node's plugin declares is a
// tool named <plugin>_<operation>, listed, gated and run as an async tool
// like any other, with no core change per plugin. The registry is what the
// agents report now (Hub.Plugins), so a tool appears when a node reports
// its plugin and disappears when no node does.
//
// Access: an operation is admin-only unless the plugin marks it member, and
// a member operation must require a top-level "machine": the control plane
// cannot tell what any other parameter points at, but it binds a machine to
// the caller's tenant (BindMachine) and hands the plugin its VMID.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// pluginEnvelope are the arguments every async tool takes from carrel; a
// plugin's schema may not declare them, and the plugin never sees them.
var pluginEnvelope = []string{"tenant", "idempotency_key", "dry_run", "detail", "wait_seconds"}

// pluginWaitForNode is how long a queued plugin operation waits for a node
// to report its plugin, as after a control plane restart, before it fails.
// pluginPoll is how often a running plugin operation is asked how it is;
// pluginPatience is how long a plugin may stay unreachable before the
// operation fails. Tests shorten them.
var (
	pluginWaitForNode = 300.0
	pluginPoll        = 2 * time.Second
	pluginPatience    = 10 * time.Minute
	// pluginRecheck is how often, in seconds, a queued operation looks for
	// a node that reports its plugin.
	pluginRecheck = 10.0
)

// pluginMaxRun is the longest a plugin operation may run. A plugin may
// declare a shorter max_seconds for an operation (#708).
const pluginMaxRun = 2 * time.Hour

// pluginRunLimit is the run time limit of an operation: its declared
// max_seconds when that is positive and below pluginMaxRun, else pluginMaxRun.
func pluginRunLimit(op PluginOperation) time.Duration {
	if op.MaxSeconds > 0 && time.Duration(op.MaxSeconds) < pluginMaxRun/time.Second {
		return time.Duration(op.MaxSeconds) * time.Second
	}
	return pluginMaxRun
}

type pluginTool struct {
	Name, Plugin, Operation, Description string
	// Schema is the plugin's own schema, as the first node in the
	// configuration reports it; a call is checked again against the schema
	// of the node that runs it.
	Schema           json.RawMessage
	Member, ReadOnly bool
	// Hints for clients and the toolset it is also listed under.
	Destructive, Idempotent bool
	Toolset                 string
	// The object the operation acts on, and its declaration as the first
	// node reports it (pluginObjectSpec).
	ObjectKind, ObjectEffect, Spec string
	// Dims are the quota dimensions the operation's object kind charges.
	Dims []string
	// MaxRun is the longest an operation of this tool may run.
	MaxRun time.Duration
	// Nodes report the plugin supported with this operation, in
	// configuration order.
	Nodes []string
}

func pluginToolName(plugin, operation string) string { return plugin + "_" + operation }

var coreTools = func() map[string]bool {
	out := map[string]bool{}
	for _, d := range dicts(Contract["tools"]) {
		out[str(d["name"])] = true
	}
	return out
}()

// pluginSchemaProblem says why an operation cannot be a tool, or "".
func pluginSchemaProblem(op PluginOperation) string {
	var s map[string]any
	if json.Unmarshal(op.Params, &s) != nil || s["type"] != "object" {
		return `its schema must have type "object"`
	}
	props, _ := s["properties"].(map[string]any)
	for _, k := range pluginEnvelope {
		if _, ok := props[k]; ok {
			return fmt.Sprintf("its schema declares %q, which every tool takes from carrel", k)
		}
	}
	if op.Member {
		required, _ := s["required"].([]any)
		if _, ok := props["machine"]; !ok || !contains(required, "machine") {
			return `a member operation must require a top-level "machine"`
		}
	}
	if _, err := pluginSchema(op.Params); err != nil {
		return "its schema does not compile: " + err.Error()
	}
	return ""
}

// pluginRegistry is every plugin tool some node of any site reports
// supported now, by name, and why each other reported operation is not a
// tool. It is the one registry; a tool records the nodes that serve it, and
// so the sites (#1052).
func (p *Platform) pluginRegistry() (map[string]*pluginTool, map[string]string) {
	tools, left := p.pluginRegistryOf(p.nodeConfigs())
	p.rememberPluginTools(tools, p.reportedQuota(time.Now()))
	return tools, left
}

// pluginRegistryOf is the registry as the given nodes report it: the view of
// one site. It does not write the remembered tools.
func (p *Platform) pluginRegistryOf(nodes []NodeConfig) (map[string]*pluginTool, map[string]string) {
	tools, left := map[string]*pluginTool{}, map[string]string{}
	now := time.Now()
	for _, n := range nodes {
		for _, pl := range p.Hub.Plugins(n.Name, now) {
			// carrel runs the freeze plugin under its own machine_freeze and
			// machine_thaw (#720): none of its operations is a tool.
			if !pl.Supported || pl.Name == frozenPlugin {
				continue
			}
			for _, op := range pl.Operations {
				name := pluginToolName(pl.Name, op.Name)
				if t := tools[name]; t != nil {
					// A node that grants other access, or declares the
					// object otherwise, is not one this tool runs on, as
					// during a rolling update of the plugin.
					if op.Member == t.Member && op.ReadOnly == t.ReadOnly && pluginObjectSpec(pl, op) == t.Spec {
						t.Nodes = append(t.Nodes, n.Name)
					}
					continue
				}
				if coreTools[name] {
					left[name] = "a core tool has this name"
				} else if problem := pluginSchemaProblem(op); problem != "" {
					left[name] = problem
				} else if problem := pluginObjectProblem(pl, op); problem != "" {
					left[name] = problem
				} else if problem := pluginPowerProblem(op); problem != "" {
					left[name] = problem
				} else if op.Toolset != "" && obj(Contract["toolsets"])[op.Toolset] == nil {
					left[name] = fmt.Sprintf("toolset %s is not one of the tool contract", op.Toolset)
				} else {
					delete(left, name)
					kind, _ := pl.kind(op.ObjectKind)
					tools[name] = &pluginTool{Dims: pluginKindDims(kind), MaxRun: pluginRunLimit(op), Name: name, Plugin: pl.Name, Operation: op.Name, Description: op.Description,
						Schema: op.Params, Member: op.Member, ReadOnly: op.ReadOnly, Destructive: op.Destructive,
						Idempotent: op.Idempotent, Toolset: op.Toolset, ObjectKind: op.ObjectKind, ObjectEffect: op.ObjectEffect,
						Spec: pluginObjectSpec(pl, op), Nodes: []string{n.Name}}
				}
			}
		}
	}
	return tools, left
}

func (p *Platform) pluginTools() map[string]*pluginTool {
	tools, _ := p.pluginRegistry()
	return tools
}

// pluginOperation is the operation as one node reports it.
func (p *Platform) pluginOperation(node, plugin, operation string) (PluginOperation, bool) {
	for _, pl := range p.Hub.Plugins(node, time.Now()) {
		if pl.Name != plugin || !pl.Supported {
			continue
		}
		for _, op := range pl.Operations {
			if op.Name == operation {
				return op, true
			}
		}
	}
	return PluginOperation{}, false
}

// pluginCatalog is what catalog_get shows of plugins: the tools, and the
// reported operations left out with the reason, as the site's own nodes
// report them.
func (p *Platform) pluginCatalog(s site) D {
	tools, left := p.pluginRegistryOf(s.Nodes)
	list := []D{}
	for _, t := range tools {
		nodes := []string{}
		for _, n := range t.Nodes {
			if s.has(n) {
				nodes = append(nodes, n)
			}
		}
		if len(nodes) == 0 {
			continue
		}
		access := "admin"
		if t.Member {
			access = "member"
		}
		entry := D{"tool": t.Name, "plugin": t.Plugin, "operation": t.Operation, "access": access, "read_only": t.ReadOnly, "nodes": nodes}
		if t.ObjectKind != "" {
			entry["object"] = D{"kind": t.ObjectKind, "effect": t.ObjectEffect}
		}
		list = append(list, entry)
	}
	sort.Slice(list, func(i, j int) bool { return str(list[i]["tool"]) < str(list[j]["tool"]) })
	out := D{"tools": list}
	if len(left) > 0 {
		reasons := D{}
		for k, v := range left {
			reasons[k] = v
		}
		out["left_out"] = reasons
	}
	return out
}

// envelopeProperties are the core definitions of the envelope arguments.
var envelopeProperties = func() D {
	for _, d := range dicts(Contract["tools"]) {
		if d["name"] == "machine_freeze" {
			return pick(obj(obj(d["inputSchema"])["properties"]), pluginEnvelope...)
		}
	}
	panic("machine_freeze is not in the contract")
}()

// pluginInputSchema is the tool's schema: the plugin's with the envelope.
func pluginInputSchema(schema json.RawMessage) D {
	var s D
	must(json.Unmarshal(schema, &s))
	s["properties"] = merge(obj(s["properties"]), clone(envelopeProperties))
	return s
}

// A plugin schema is compiled without a loader: a $ref outside the schema
// would make the control plane read a file or a URL a plugin chose.
type denyLoader struct{}

func (denyLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("a plugin schema may not refer to %s", url)
}

var pluginSchemaCache = struct {
	sync.Mutex
	m map[string]*jsonschema.Schema
}{m: map[string]*jsonschema.Schema{}}

// pluginSchema compiles a plugin's schema with the envelope added, once per
// distinct schema.
func pluginSchema(schema json.RawMessage) (*jsonschema.Schema, error) {
	key := digest(string(schema))
	pluginSchemaCache.Lock()
	defer pluginSchemaCache.Unlock()
	if s := pluginSchemaCache.m[key]; s != nil {
		return s, nil
	}
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(encoded(pluginInputSchema(schema)))))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.UseLoader(denyLoader{})
	url := "https://carrel.invalid/plugin/" + key
	if err := c.AddResource(url, doc); err != nil {
		return nil, err
	}
	s, err := c.Compile(url)
	if err != nil {
		return nil, err
	}
	if len(pluginSchemaCache.m) >= 1024 {
		pluginSchemaCache.m = map[string]*jsonschema.Schema{}
	}
	pluginSchemaCache.m[key] = s
	return s, nil
}

func checkPluginArgs(schema json.RawMessage, a D) {
	s, err := pluginSchema(schema)
	if err != nil {
		fail("unsupported", "The plugin's schema does not compile", D{"recovery": "retry_infrastructure"})
	}
	if err := s.Validate(map[string]any(clone(a))); err != nil {
		fail("invalid", "Invalid tool arguments", D{"details": err.Error()})
	}
}

// submitPlugin queues a call of a plugin tool as an operation.
func (e *Execution) submitPlugin(pt *pluginTool, a, w D) D {
	p := e.P
	if !pt.Member && !boolean(w["admin"]) {
		fail("forbidden", "admin membership required")
	}
	sel, _ := e.Ctx.Value(selectionKey{}).(selection)
	if sel.readOnly && !pt.ReadOnly {
		fail("forbidden", "This tool changes state; call it on /mcp")
	}
	checkPluginArgs(pt.Schema, a)
	if pt.Member && str(a["machine"]) == "" {
		fail("invalid", "machine must name one of your machines")
	}
	// An admin-only operation acts in the named tenant, like a core admin
	// tool; a member operation stays in a tenant the caller belongs to.
	var t D
	if !pt.Member && str(a["tenant"]) != "" {
		t = find(e.S.Tenants(), func(t D) bool { return t["slug"] == a["tenant"] })
		if t == nil {
			fail("not_found", "Tenant not found")
		}
	} else {
		if !sel.readOnly {
			e.Register(w, str(a["tenant"]), false)
		}
		t = e.Tenant(w, str(a["tenant"]))
	}
	if t["status"] != "active" {
		fail("forbidden", "Tenant is suspended")
	}
	// Refused here, a call on another tenant's machine queues nothing.
	if a["machine"] != nil {
		e.Machine(t, a["machine"])
	}
	if pt.ReadOnly || boolean(a["dry_run"]) {
		return e.pluginInline(pt, a, w, t)
	}
	p.writer.Lock()
	var op D
	err := attempt(func() {
		op = p.Operations.Submit(pt.Name, a, w, t, D{"plugin": D{"plugin": pt.Plugin, "operation": pt.Operation, "caller_read_only": sel.readOnly, "admin_only": !pt.Member}})
		e.S.Log(str(w["sub"]), t["n"], pt.Name, a, "queued")
	})
	p.writer.Unlock()
	if err != nil {
		panic(err)
	}
	return D{"ok": true, "operation": p.Operations.Wait(e.Ctx, t, str(op["id"]), intAt(a, "wait_seconds", 55))}
}

// pluginErrorCodes are the codes a plugin may fail an operation with; the
// caller acts on them as on a core tool's.
var pluginErrorCodes = map[string]bool{"invalid": true, "conflict": true, "not_found": true,
	"quota_exceeded": true, "capacity_exhausted": true, "unsupported": true}

var pluginDetailKey = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// pluginFailure fails a plugin operation that ended in state failed. A
// plugin that names one of pluginErrorCodes is passed through with its own
// message and details; any other failure is plugin_failed.
func pluginFailure(name string, r D) {
	message := textAt(r, "error", "")
	if len(message) > MaxPluginText {
		message = strings.ToValidUTF8(message[:MaxPluginText], "")
	}
	code := str(r["error_code"])
	if !pluginErrorCodes[code] {
		fail("plugin_failed", fmt.Sprintf("Plugin %s failed: %s", name, message), D{"recovery": "retry_infrastructure"})
	}
	if message == "" {
		message = fmt.Sprintf("Plugin %s refused the operation", name)
	}
	details := D{}
	for k, v := range obj(r["error_details"]) {
		if k != "code" && k != "message" && pluginDetailKey.MatchString(k) {
			details[k] = v
		}
	}
	fail(code, message, details)
}

// pluginRefusal fails a call the agent or the plugin refused before it ran.
func pluginRefusal(code, name, node string) {
	switch code {
	case "invalid":
		fail("invalid", fmt.Sprintf("Plugin %s refused the arguments", name), D{"recovery": "revise_request"})
	case "conflict":
		fail("conflict", fmt.Sprintf("Plugin %s refused the operation in its current state", name), D{"recovery": "revise_request"})
	case "plugin_refused":
		fail("unsupported", fmt.Sprintf("Plugin %s does not run on node %s now", name, node), D{"recovery": "retry_infrastructure"})
	case "not_found", "plugin_error":
		fail("plugin_failed", fmt.Sprintf("Plugin %s failed", name), D{"recovery": "retry_infrastructure"})
	}
}

// pluginReserved are carrel's keys in an answer, which a plugin's result
// never sets: a result cannot claim a failure, or an error code, of carrel's.
var pluginReserved = []string{"ok", "error", "operation", "dry_run", "reserved", "resource_changes", "state",
	"plugin", "node", "task", "suggestions", "next_action", "object", "quota_after", "machine", "power_state",
	"power_state_restored", "downtime_expected"}

// pluginCarrelKeys are the keys carrel's quota accounting adds to an object
// operation's answer, as to a core action's.
var pluginCarrelKeys = []string{"delta", "quota_before", "limit_delta", "requirements", "ready_to_apply"}

// pluginResult is what a plugin's result adds to carrel's answer: the keys
// of a JSON object but carrel's own, or the value under "result". An object
// operation's kind names more of carrel's keys.
func pluginResult(v any, kind string) D {
	if m, ok := v.(map[string]any); ok {
		out := without(D(m), append(pluginReserved, pluginCarrelKeys...)...)
		if kind != "" {
			out = without(out, pluginResultKeys(kind)...)
		}
		return out
	}
	if v == nil {
		return D{}
	}
	return D{"result": v}
}

// pluginInline answers a read_only operation or a dry run at once on one
// node, as a core read does: no operation, no queue, an audit row.
func (e *Execution) pluginInline(pt *pluginTool, a, w, t D) D {
	node := ""
	var vmid any
	var m D
	if a["machine"] != nil {
		m = e.Machine(t, a["machine"])
		vmid = m["vmid"]
		if n := e.P.nodeOf(m).Name; contains(pt.Nodes, n) {
			node = n
		}
	} else {
		for _, n := range pt.Nodes {
			if !e.drained(n) {
				node = n
				break
			}
		}
	}
	if node == "" {
		fail("unsupported", fmt.Sprintf("No node that could run it reports plugin %s with operation %s", pt.Plugin, pt.Operation),
			D{"recovery": "retry_infrastructure"})
	}
	op, ok := e.P.pluginOperation(node, pt.Plugin, pt.Operation)
	// The node that runs it decides: one that no longer reports it, or now
	// reports it as a change, does not answer it inline.
	if !ok || pt.ReadOnly && !op.ReadOnly && !boolean(a["dry_run"]) {
		fail("unsupported", fmt.Sprintf("Node %s no longer reports plugin %s with operation %s as it was listed", node, pt.Plugin, pt.Operation),
			D{"recovery": "retry_infrastructure"})
	}
	sel, _ := e.Ctx.Value(selectionKey{}).(selection)
	if !op.Member && !boolean(w["admin"]) {
		fail("forbidden", "admin membership required")
	}
	if sel.readOnly && !op.ReadOnly {
		fail("forbidden", "This tool changes state; call it on /mcp")
	}
	if op.Member && vmid == nil {
		fail("invalid", "machine must name one of your machines")
	}
	checkPluginArgs(op.Params, a)
	params := without(a, pluginEnvelope...)
	if vmid != nil {
		params["machine"] = str(vmid)
	}
	dry := boolean(a["dry_run"])
	// An object operation is checked against the record, the quota and the
	// node first, as a core dry run is; nothing is reserved.
	planned := D{}
	job := D{"op": "plugin", "plugin": pt.Plugin, "operation": pt.Operation, "call": "start",
		"idempotency_key": "inline-" + randomID(), "params": params, "dry_run": dry}
	if m != nil {
		job["machine"] = pluginMachineFacts(m)
	}
	if pl, ok := e.P.pluginInfo(node, pt.Plugin); ok {
		job["operation_spec"] = PluginOperationSpec(pl, op)
	}
	if op.Stopped {
		if pluginPowerProblem(op) != "" {
			fail("unsupported", fmt.Sprintf("Node %s no longer reports plugin %s with operation %s as it was listed", node, pt.Plugin, pt.Operation),
				D{"recovery": "retry_infrastructure"})
		}
		planned["downtime_expected"], planned["power_state"] = true, "restored_to_previous"
	}
	// before is the quota a dry run of an object operation is counted from.
	var before D
	if op.ObjectKind != "" {
		pl, _ := e.P.pluginInfo(node, pt.Plugin)
		if pluginObjectProblem(pl, op) != "" || m == nil {
			fail("unsupported", fmt.Sprintf("Node %s no longer reports plugin %s with operation %s as it was listed", node, pt.Plugin, pt.Operation),
				D{"recovery": "retry_infrastructure"})
		}
		k, _ := pl.kind(op.ObjectKind)
		n := integer(t["n"])
		if op.ObjectEffect == "list" {
			views := []D{}
			for _, o := range e.pluginObjects(n, m["vmid"]) {
				if o.Plugin == pl.Name && o.Kind == op.ObjectKind {
					views = append(views, pluginObjectView(o))
				}
			}
			planned[op.ObjectKind+"s"] = views
		} else {
			id, row, charge := e.planPluginObject(pl, op, a, t, m)
			// A read of an object names the record and the declaration, as
			// a start does; a dry run reserves nothing.
			job["reservation"] = id
			object := D{"kind": op.ObjectKind, "name": a[op.ObjectParam], "state": "planned"}
			view := D{"name": a[op.ObjectParam], "machine": m["name"], "state": "planned"}
			if k.Disk {
				view["disk_gb"] = m["disk_gb"]
			}
			if row != nil {
				object["state"], view = row.State, pluginObjectView(*row)
			}
			// On the machine's site, as planPluginObject checks it.
			site := e.P.siteOf(m).Name
			if dry {
				before = e.Quota(t, site)
				planned["quota_after"] = before
			}
			switch {
			case charge != nil:
				object["charge"] = charge
				planned["quota_after"] = e.Quota(t, site, e.pluginDelta(n, charge))
			case dry && op.ObjectEffect == "delete":
				planned["quota_after"] = e.Quota(t, site, e.pluginFreed(n, []pluginObject{*row}))
			}
			planned["object"], planned[op.ObjectKind] = object, view
		}
		if s := e.objectStorage(t, pluginKindDims(k)); s != nil {
			planned[op.ObjectKind+"_storage"] = s
		}
	}
	// dryRun is a dry run's answer: an object operation's counts its quota
	// as a core action's does.
	dryRun := func(out D) D {
		out = merge(out, D{"dry_run": true, "reserved": false, "resource_changes": false})
		if before != nil {
			out = mutationResult(before, out, true)
		}
		return out
	}
	// A plugin that does not say it honours dry_run is never sent one: it
	// would run the operation. carrel plans it without the plugin.
	if dry && !op.DryRun {
		e.S.Log(str(w["sub"]), t["n"], pt.Name, a, "ok")
		return dryRun(merge(planned, D{"ok": true, "state": "planned", "plugin": pt.Plugin, "operation": pt.Operation, "node": node}))
	}
	v, err := e.P.Backend.Call(e.Ctx, job, e.P.nodeTarget(node))
	if err != nil {
		pluginRefusal(str(obj(failureResult(err)["error"])["backend_code"]), pt.Plugin, node)
		fail("backend_unavailable", fmt.Sprintf("Plugin %s on node %s did not answer", pt.Plugin, node), D{"recovery": "retry_infrastructure"})
	}
	r := obj(v)
	if !boolean(r["done"]) {
		fail("plugin_failed", fmt.Sprintf("Plugin %s did not answer %s at once", pt.Plugin, map[bool]string{true: "a dry run", false: "a read"}[dry]),
			D{"recovery": "retry_infrastructure"})
	}
	switch r["state"] {
	case "succeeded":
	case "cancelled":
		fail("cancelled", fmt.Sprintf("Plugin %s cancelled the call", pt.Plugin), D{"recovery": "retry"})
	default:
		pluginFailure(pt.Plugin, r)
	}
	out := merge(pluginResult(r["result"], op.ObjectKind), merge(planned, D{"ok": true}))
	if dry {
		out = dryRun(out)
	}
	e.S.Log(str(w["sub"]), t["n"], pt.Name, a, "ok")
	return out
}

// dispatchPlugin runs under the writer when the worker takes the operation:
// it picks the node, checks the arguments against that node's schema and
// names the plugin operation. It calls no node; PerformPlugin does.
func (e *Execution) dispatchPlugin(a, w D) D {
	plug := obj(e.Op["plugin"])
	// The plugin ran and succeeded: a retry only brings the guest back.
	if boolean(plug["succeeded"]) {
		return D{"plugin": plug["plugin"], "operation": plug["operation"], "node": plug["node"]}
	}
	pt := e.P.pluginTools()[pluginToolName(str(plug["plugin"]), str(plug["operation"]))]
	node := ""
	if pt != nil {
		if !pt.Member && !boolean(w["admin"]) {
			fail("forbidden", "admin membership required")
		}
		if id := obj(e.Op["machine_target"])["vmid"]; id != nil {
			if n := e.P.nodeOf(e.S.Get("machines", str(id))).Name; contains(pt.Nodes, n) {
				node = n
			}
		} else {
			for _, n := range pt.Nodes {
				if !e.drained(n) {
					node = n
					break
				}
			}
		}
	}
	if node == "" {
		if now()-num(e.Op["queued_at"]) < pluginWaitForNode {
			panic(Waiting{"waiting_for_plugin", now() + pluginRecheck})
		}
		fail("unsupported", fmt.Sprintf("No node that could run it reports plugin %s with operation %s", plug["plugin"], plug["operation"]),
			D{"recovery": "retry_infrastructure"})
	}
	op, _ := e.P.pluginOperation(node, str(plug["plugin"]), str(plug["operation"]))
	// The node that runs it decides the access, whatever another node reports.
	if !op.Member && !boolean(w["admin"]) {
		fail("forbidden", "admin membership required")
	}
	if boolean(plug["caller_read_only"]) && !op.ReadOnly {
		fail("forbidden", "This tool changes state; call it on /mcp")
	}
	if op.Member && obj(e.Op["machine_target"])["vmid"] == nil {
		fail("invalid", "machine must name one of your machines")
	}
	checkPluginArgs(op.Params, a)
	// The key names one run of the plugin operation: the same across
	// restarts, re-queues and a retry whose run may still be going. Only a
	// run known to have ended gives way to a new key.
	if plug["key"] != nil && !boolean(plug["ended"]) {
		if plug["node"] != node {
			if now()-num(e.Op["queued_at"]) < pluginWaitForNode {
				panic(Waiting{"waiting_for_plugin", now() + pluginRecheck})
			}
			fail("unsupported", fmt.Sprintf("Node %s, which ran this operation, no longer reports plugin %s", plug["node"], plug["plugin"]),
				D{"recovery": "retry_infrastructure"})
		}
		e.resetPower(false)
		e.prepareRun(node, op, a)
		return D{"plugin": plug["plugin"], "operation": plug["operation"], "node": node}
	}
	runs := integer(plug["runs"]) + 1
	plug["node"], plug["runs"], plug["key"], plug["read_only"], plug["ended"], plug["start_sent"] = node, runs, fmt.Sprintf("%s-%d", e.Op["id"], runs), op.ReadOnly, false, false
	delete(plug, "refused")
	delete(plug, "plugin_code")
	delete(plug, "made_nothing")
	delete(plug, "started_at")
	e.resetPower(true)
	e.prepareRun(node, op, a)
	return D{"plugin": plug["plugin"], "operation": plug["operation"], "node": node}
}

// prepareRun readies a run after the last wait, so a waiting operation
// holds nothing: it reserves the record of an object operation, then
// records the guest's power for one that stops it. The checks and the
// quota come before the stop.
func (e *Execution) prepareRun(node string, op PluginOperation, a D) {
	plug := obj(e.Op["plugin"])
	pl, _ := e.P.pluginInfo(node, str(plug["plugin"]))
	if problem := pluginObjectProblem(pl, op) + pluginPowerProblem(op); problem != "" {
		fail("unsupported", fmt.Sprintf("Plugin %s on node %s: %s", plug["plugin"], node, problem), D{"recovery": "retry_infrastructure"})
	}
	plug["operation_spec"], plug["rewinds"] = PluginOperationSpec(pl, op), op.Rewinds
	plug["max_run"] = pluginRunLimit(op).Seconds()
	var m D
	if id := obj(e.Op["machine_target"])["vmid"]; id != nil {
		if m = e.S.Get("machines", str(id)); m == nil {
			fail("not_found", "The operation's original machine no longer exists")
		}
	}
	if op.ObjectKind != "" {
		e.reservePluginObject(pl, op, a, e.S.TenantN(integer(e.Op["tenant_n"])), m)
	}
	if op.Stopped {
		e.preparePluginStop(op, m)
	}
}

func (p *Platform) nodeTarget(name string) string {
	for _, n := range p.nodeConfigs() {
		if n.Name == name {
			return n.Target
		}
	}
	fail("backend_unavailable", "The plugin's node is not configured", D{"recovery": "retry_infrastructure"})
	return ""
}

// PerformPlugin starts the plugin operation and asks after it until it is
// done, outside the writer. A restart asks again with the same key, which
// returns the same operation.
func (e *Execution) PerformPlugin() {
	plug := obj(e.Op["plugin"])
	if !boolean(plug["succeeded"]) {
		e.runPlugin()
		if plug["object"] != nil {
			// What the tenant's objects hold changed: the result counts it.
			e.P.invalidateInventory()
			e.RefreshStorage()
		}
	}
	// Only once the run has succeeded: a failed one restores in runPlugin.
	e.restorePluginPower()
}

// runPlugin stops the guest if the operation needs it, then runs the plugin
// operation to its end. A run that fails brings the guest back when it is
// known to have ended.
func (e *Execution) runPlugin() {
	defer func() {
		if r := recover(); r != nil {
			// A run that sent no start never began: a retry starts anew.
			if plug := obj(e.Op["plugin"]); !boolean(plug["start_sent"]) && e.Ctx.Err() == nil {
				plug["ended"] = true
			}
			e.restoreAfterFailure()
			panic(r)
		}
	}()
	e.stopForPlugin()
	plug := obj(e.Op["plugin"])
	target := e.P.nodeTarget(str(plug["node"]))
	job := D{"op": "plugin", "plugin": plug["plugin"], "operation": plug["operation"], "idempotency_key": plug["key"]}
	name := str(plug["plugin"])
	var unreachable time.Time
	// first: this is the first start ever sent for the key, so a refusal
	// proves the run never began. It is recorded before the start is sent,
	// so a restart or a lost answer never counts as a first start again.
	first := !boolean(plug["start_sent"])
	if first {
		e.P.writer.Lock()
		plug["start_sent"] = true
		e.P.Operations.Save(e.Op)
		e.P.writer.Unlock()
	}
	ask := func(call string) D {
		for {
			r := merge(job, D{"call": call})
			if call == "start" {
				params := without(obj(e.Op["args"]), pluginEnvelope...)
				// The plugin gets the machine bound to the caller's tenant
				// by its VMID, never the name the caller gave.
				if id := obj(e.Op["machine_target"])["vmid"]; id != nil {
					params["machine"] = str(id)
				}
				r["params"] = params
				r["operation_spec"] = plug["operation_spec"]
				if plug["object"] != nil {
					r["reservation"] = plug["object"]
				}
				if id := obj(e.Op["machine_target"])["vmid"]; id != nil {
					if m := e.S.Get("machines", str(id)); m != nil {
						r["machine"] = pluginMachineFacts(m)
					}
				}
			}
			v, err := e.P.Backend.Call(e.Ctx, r, target)
			if e.Ctx.Err() != nil {
				panic(e.Ctx.Err())
			}
			if err == nil {
				unreachable = time.Time{}
				return obj(v)
			}
			code := str(obj(failureResult(err)["error"])["backend_code"])
			// Only a refused first start proves the run never began; any
			// other failure leaves its fate unknown, so a retry asks after
			// the same key.
			switch {
			case call == "start" && first && (code == "invalid" || code == "conflict" || code == "plugin_refused"):
				plug["ended"], plug["refused"] = true, true
			case call == "start" && (code == "invalid" || code == "conflict"), call == "get" && code == "not_found":
				// The plugin shows no run of the key (#682). A plugin that
				// lost its state shows the same while its PVE worker may
				// still wait for its lock, so nothing proves the run ended:
				// the machine stays fenced, and the operation can be
				// retried. An admin who checked the node clears the fence.
				details := D{"recovery": "retry"}
				if plug["power"] != nil {
					details["machine_left_stopped"] = true
				}
				fail("plugin_failed", fmt.Sprintf("Plugin %s has no record of the operation", name), details)
			}
			first = false
			pluginRefusal(code, name, str(plug["node"]))
			// Unreachable: the plugin, its agent or the node. Ask again.
			if unreachable.IsZero() {
				unreachable = time.Now()
			} else if time.Since(unreachable) > pluginPatience {
				details := D{"recovery": "retry_infrastructure"}
				if boolean(obj(plug["power"])["stopping"]) {
					// The plugin may still be writing the disk.
					details["machine_left_stopped"] = true
				}
				fail("backend_unavailable", fmt.Sprintf("Plugin %s on node %s did not answer", name, plug["node"]), details)
			}
			if !sleep(e.Ctx, pluginPoll) {
				panic(e.Ctx.Err())
			}
		}
	}
	// The run time limit counts from the first start of this attempt, not
	// from queue time, and survives a restart.
	if plug["started_at"] == nil {
		e.P.writer.Lock()
		plug["started_at"] = now()
		e.P.Operations.Save(e.Op)
		e.P.writer.Unlock()
	}
	r := ask("start")
	for {
		if r["progress"] != e.Op["progress"] || r["message"] != e.Op["message"] {
			e.P.writer.Lock()
			e.Op["progress"], e.Op["message"] = r["progress"], r["message"]
			e.P.Operations.Save(e.Op)
			e.P.writer.Unlock()
		}
		if boolean(r["done"]) {
			plug["ended"] = true
			break
		}
		if limit := num(plug["max_run"]); limit > 0 && now()-num(plug["started_at"]) > limit {
			// The run is not known to have ended, so the failure leaves
			// any fence as it is. A retry gets a fresh window.
			e.P.writer.Lock()
			delete(plug, "started_at")
			e.P.writer.Unlock()
			// Ask the plugin to stop the run, once and best effort: the
			// operation fails whether or not the plugin answers.
			cctx, stop := context.WithTimeout(e.Ctx, 30*time.Second)
			if _, err := e.P.Backend.Call(cctx, merge(job, D{"call": "cancel"}), target); err != nil {
				slog.Warn("plugin cancel after run limit failed", "plugin", name, "operation", plug["operation"], "error", err)
			}
			stop()
			fail("plugin_failed", fmt.Sprintf("Plugin %s ran longer than its limit of %s", name, time.Duration(limit*float64(time.Second))), D{"recovery": "retry"})
		}
		if !sleep(e.Ctx, pluginPoll) {
			panic(e.Ctx.Err())
		}
		r = ask("get")
	}
	switch r["state"] {
	case "succeeded":
		// Kept at once, with the record settled: whatever happens to the
		// guest's power, the run is not repeated.
		e.P.writer.Lock()
		e.Op["plugin_outcome"] = pick(r, "result", "task")
		plug["succeeded"] = true
		refusal := e.settlePluginObject(true)
		e.P.Operations.Save(e.Op)
		e.P.writer.Unlock()
		if refusal != "" {
			fail("site_mismatch", refusal, D{"recovery": "contact_administrator"})
		}
	case "cancelled":
		fail("cancelled", fmt.Sprintf("Plugin %s cancelled the operation", name), D{"recovery": "retry"})
	default:
		// Kept for the record: a delete the plugin answers not_found has
		// nothing left to delete.
		plug["plugin_code"] = r["error_code"]
		// Only the JSON boolean true counts: the plugin says the run made
		// nothing, so there is no object to keep.
		if obj(r["error_details"])["made_nothing"] == true {
			plug["made_nothing"] = true
		}
		pluginFailure(name, r)
	}
}

// FinishPlugin reports the plugin operation's result.
func (e *Execution) FinishPlugin() D {
	plug := obj(e.Op["plugin"])
	out := obj(e.Op["plugin_outcome"])
	if refusal := e.settlePluginObject(true); refusal != "" {
		fail("site_mismatch", refusal, D{"recovery": "contact_administrator"})
	}
	// The plugin's result keys at the top, as a core tool's; carrel's own win.
	r := merge(pluginResult(out["result"], str(plug["object_kind"])), D{"plugin": plug["plugin"], "operation": plug["operation"], "node": plug["node"],
		"task": out["task"], "resource_changes": !boolean(plug["read_only"])})
	e.pluginPowerResult(r)
	if plug["object"] != nil {
		kind := str(plug["object_kind"])
		state := "deleted"
		if row, ok := rowOf[pluginObject](e.S, pluginObjectRows, str(plug["object"])); ok {
			state, r[kind] = row.State, pluginObjectView(row)
		} else if v := obj(plug["object_view"]); len(v) > 0 {
			r[kind] = merge(v, D{"state": "deleted"})
		}
		r["object"] = D{"kind": kind, "name": plug["object_name"], "state": state}
		t := e.S.TenantN(integer(e.Op["tenant_n"]))
		dims := []string{}
		for _, d := range arr(plug["object_dims"]) {
			dims = append(dims, str(d))
		}
		if s := e.objectStorage(t, dims); s != nil {
			r[kind+"_storage"] = s
		}
		if before := obj(plug["quota_before"]); len(before) > 0 {
			r = mutationResult(before, merge(r, D{"quota_after": e.Quota(t, "")}), false)
		}
	}
	return r
}

var pluginPhases = Phases{Perform: (*Execution).PerformPlugin, Finish: func(e *Execution, _ D) D { return e.FinishPlugin() }}

// pluginListing is the tools/list entries of the plugin tools shows allows,
// sorted by name.
func pluginListing(tools map[string]*pluginTool, shows func(*pluginTool) bool) []*mcp.Tool {
	out := []*mcp.Tool{}
	for _, pt := range tools {
		if !shows(pt) {
			continue
		}
		description := pt.Description
		if description == "" {
			description = fmt.Sprintf("Operation %s of plugin %s.", pt.Operation, pt.Plugin)
		}
		if pt.ReadOnly {
			description += " Answers at once."
		} else {
			description += " Runs as an operation: poll operation_get until done; dry_run answers at once."
		}
		// A plugin acts on carrel's own machines, as a core tool does.
		destructive, openWorld := pt.Destructive, false
		out = append(out, &mcp.Tool{Name: pt.Name, Description: description, InputSchema: pluginInputSchema(pt.Schema),
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: pt.ReadOnly, DestructiveHint: &destructive, IdempotentHint: pt.Idempotent, OpenWorldHint: &openWorld}})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
