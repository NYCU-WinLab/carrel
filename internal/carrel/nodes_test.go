package carrel

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// nodeFixture runs three nodes. Each runs one unmanaged guest that commits
// memory: 100 GiB on carrel01, 20 on carrel02 and 60 on carrel03.
func nodeFixture(t *testing.T) (*Platform, *fakeBackend, *sync.Map) {
	t.Helper()
	p, b := fixture(t)
	p.Config.Nodes = []NodeConfig{{Name: "carrel01", Target: "node-01"}, {Name: "carrel02", Target: "node-02"}, {Name: "carrel03", Target: "node-03"}}
	used := map[string]float64{"node-01": 100, "node-02": 20, "node-03": 60}
	targets := &sync.Map{}
	b.call = func(r D, target string) (any, error) {
		if m, ok := r["machine"].(map[string]any); ok {
			targets.Store(str(r["op"])+":"+str(m["name"]), target)
		}
		switch r["op"] {
		case "inventory":
			inventory := baseInventory()
			name := map[string]string{"node-01": "carrel01", "node-02": "carrel02", "node-03": "carrel03"}[target]
			obj(inventory["status"])["memory"] = D{"total": 192 * GiB, "used": used[target] * GiB}
			inventory["node"] = name
			inventory["resources"] = []D{{"type": "qemu", "vmid": 900, "node": name, "status": "running", "maxcpu": 1, "maxmem": used[target] * GiB, "maxdisk": 10 * GiB}}
			return inventory, nil
		case "storage_usage":
			out := []D{}
			for _, m := range dicts(r["machines"]) {
				out = append(out, D{"tenant_n": m["tenant_n"], "available": true, "retained_snapshot_bytes": 1, "unique_total_bytes": 10, "node": target})
			}
			return out, nil
		}
		return D{"status": "running"}, nil
	}
	return p, b, targets
}

func TestValidateNodes(t *testing.T) {
	for _, tc := range []struct {
		nodes []NodeConfig
		ok    bool
	}{
		{nil, false},
		{[]NodeConfig{}, false},
		{[]NodeConfig{{Name: "carrel01", Target: "carrel-node"}, {Name: "carrel02", Target: "node-02"}}, true},
		{[]NodeConfig{{Name: "carrel01", Target: "a"}, {Name: "carrel01", Target: "b"}}, false},
		{[]NodeConfig{{Name: "carrel01", Target: "a"}, {Name: "carrel02", Target: "a"}}, false},
		{[]NodeConfig{{Name: "../x", Target: "a"}}, false},
		{[]NodeConfig{{Name: "carrel01", Target: ""}}, false},
	} {
		c := Config{Nodes: tc.nodes, PublicAddress: "140.113.60.184", Origin: "https://carrel.winlab.tw", Domain: defaultDomain, Database: "x.db"}
		if err := c.Validate(); (err == nil) != tc.ok {
			t.Fatalf("%v: %v", tc.nodes, err)
		}
	}
	// A list that is not a list, or an unknown key, is refused at load.
	for _, text := range []string{`{"nodes": "carrel01"}`, `{"origin": "https://c.test", "domain": "test", "issuer": "https://sso.test/realms/x", "oidc": {"admin_groups": ["a"], "member_groups": ["m"]}, "database": "x.db", "public_address": "140.113.60.184", "nodes": [{"name": "a", "target": "b"}], "cloudflare_tokne": "x"}`} {
		if _, err := LoadConfig([]byte(text)); err == nil {
			t.Fatalf("accepted %s", text)
		}
	}
	if c, err := LoadConfig([]byte(`{"origin": "https://carrel.winlab.tw", "domain": "winlab.tw", "issuer": "https://sso.test/realms/x", "oidc": {"admin_groups": ["a"], "member_groups": ["m"]}, "database": "x.db", "public_address": "140.113.60.184", "nodes": [{"name": "a", "target": "b"}]}`)); err != nil || c.ZoneDir != defaultZoneDir || c.GuestReadyTimeout != defaultGuestReady {
		t.Fatalf("defaults: %+v %v", c, err)
	}
}

func TestPlacementPicksTheNodeWithTheMostMemoryThatAdmits(t *testing.T) {
	p, b, _ := nodeFixture(t)
	e := p.execution(context.Background())
	if node, _ := e.Place(p.home(), 1, 1024, 10); node.Name != "carrel02" {
		t.Fatalf("placed on %s", node.Name)
	}
	// carrel02 cannot hold 128 vCPU (32 CPUs x 4); neither can the others.
	if err := attempt(func() { e.Place(p.home(), 129, 1024, 10) }); err == nil || obj(failureResult(err)["error"])["code"] != "capacity_exhausted" {
		t.Fatalf("expected capacity_exhausted: %v", err)
	}
	// Memory admission is (192 - 8) * 0.9 = 165.6 GiB per node. A stopped
	// 150 GiB machine still holds its memory on carrel02, so carrel03 wins.
	p.Store.Put("machines", 10199, 1, D{"vmid": 10199, "tenant_n": 1, "name": "big", "node": "carrel02", "cpu": 1, "memory_mb": 150 * 1024, "disk_gb": 10})
	if node, _ := e.Place(p.home(), 1, 1024, 10); node.Name != "carrel03" {
		t.Fatalf("placed on %s", node.Name)
	}
	// 110 GiB fits on no node: 100 + 110 and 60 + 110 exceed 165.6, carrel02 is full.
	if err := attempt(func() { e.Place(p.home(), 1, 110*1024, 10) }); err == nil {
		t.Fatal("placed a machine no node admits")
	}
	_ = b
}

func TestMachinesRunAndAreAskedOnTheirNode(t *testing.T) {
	p, _, targets := nodeFixture(t)
	p.wg.Add(1)
	go p.Operations.Loop()
	who := person("alice", false)
	r := p.Execute(context.Background(), "machine_create", D{"name": "web", "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "wait_seconds": 0}, who)
	assertOK(t, r)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if v, ok := targets.Load("create:web"); ok {
			if v != "node-02" {
				t.Fatalf("created on %v", v)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("create not applied")
		}
		time.Sleep(10 * time.Millisecond)
	}
	p.writer.Lock()
	m := p.Store.Objects("machines", 1)[0]
	p.writer.Unlock()
	if m["node"] != "carrel02" {
		t.Fatalf("stored node %v", m["node"])
	}
	e := p.execution(context.Background())
	e.Call(D{"op": "status", "machine": m})
	if v, _ := targets.Load("status:web"); v != "node-02" {
		t.Fatalf("status asked %v", v)
	}
	if _, ok := e.PublicMachine(m, nil)["node"]; ok {
		t.Fatal("members see the physical node")
	}
}

func TestCapacityCombinesNodesAndReportsTheLargestSingleNode(t *testing.T) {
	p, _, _ := nodeFixture(t)
	c := p.execution(context.Background()).Capacity(nil, true)
	if num(obj(obj(c["physical"])["cpu"])["logical_cpus"]) != 96 || c["node_count"] != 3 {
		t.Fatal(encoded(c))
	}
	vcpu := obj(obj(c["allocatable"])["vcpu"])
	// Each node runs one 1-vCPU guest: 128 - 1 left on the best node.
	if num(vcpu["limit"]) != 384 || num(vcpu["largest_node_remaining"]) != 127 {
		t.Fatal(encoded(vcpu))
	}
	if total := num(obj(obj(c["physical"])["memory"])["used"]); total != 180 {
		t.Fatalf("memory used %v", total)
	}
}

func TestStorageUsageAsksEachNodeAboutItsMachines(t *testing.T) {
	p, b, _ := nodeFixture(t)
	for i, node := range []string{"carrel01", "carrel02", "carrel01"} {
		p.Store.Put("machines", 10100+i, 1, D{"vmid": 10100 + i, "tenant_n": 1, "name": "m", "node": node})
	}
	p.execution(context.Background()).RefreshStorage()
	sample := p.Store.Get("storage_usage", "1")
	// carrel01 holds two machines, carrel02 one: three samples.
	if num(sample["unique_total_bytes"]) != 30 || num(sample["retained_snapshot_bytes"]) != 3 {
		t.Fatal(encoded(sample))
	}
	if b.count("storage_usage") != 3 {
		t.Fatalf("asked %d nodes", b.count("storage_usage"))
	}
}

func TestNodeListShowsEveryNode(t *testing.T) {
	p, _, _ := nodeFixture(t)
	nodes := dicts(p.execution(context.Background()).Admin("node_list", D{}, person("admin", true))["nodes"])
	if len(nodes) != 3 || nodes[2]["name"] != "carrel03" || obj(nodes[2]["inventory"])["node"] != "carrel03" {
		t.Fatal(encoded(nodes))
	}
}

func TestUnknownNodeRecordsAndUnreachableNodesDoNotStopObservations(t *testing.T) {
	p, b, _ := nodeFixture(t)
	p.Store.Put("machines", 10150, 1, D{"vmid": 10150, "tenant_n": 1, "name": "gone", "node": "carrel09", "cpu": 1, "memory_mb": 1024, "disk_gb": 10})
	e := p.execution(context.Background())
	if node, _ := e.Place(p.home(), 1, 1024, 10); node.Name != "carrel02" {
		t.Fatalf("placed on %s", node.Name)
	}
	if err := attempt(func() { p.nodeOf(D{"node": "carrel09"}) }); err == nil {
		t.Fatal("requests for a machine on an unconfigured node must still fail")
	}
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if target == "node-03" {
			// SSHBackend reports an unreachable adapter as backend_unavailable.
			return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "message": "unreachable"}}}
		}
		return inner(r, target)
	}
	c := e.Capacity(nil, true)
	if c["unavailable_nodes"] != 1 || c["node_count"] != 2 {
		t.Fatal(encoded(c))
	}
	if err := attempt(func() { e.Capacity(nil, false) }); err == nil {
		t.Fatal("a fresh read skipped an unreachable node")
	}
	if node, _ := e.Place(p.home(), 1, 1024, 10); node.Name != "carrel02" {
		t.Fatalf("placed on %s", node.Name)
	}
}
func TestReconcileRunsOnEveryNodeFirstNodeFirst(t *testing.T) {
	p, b, _ := nodeFixture(t)
	var mu sync.Mutex
	order := []string{}
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "reconcile" {
			mu.Lock()
			order = append(order, target)
			// Only the first node applies SDN for new VNets (issue #48).
			if (target == "node-01") != (r["first"] != false) {
				t.Errorf("%s first=%v", target, r["first"])
			}
			mu.Unlock()
			return D{"changed": []any{}}, nil
		}
		return inner(r, target)
	}
	r := p.execution(context.Background()).Reconcile()
	// The first node goes first; the others reconcile at once after it.
	if len(order) != 3 || order[0] != "node-01" || !sameStrings(order[1:], []string{"node-02", "node-03"}) {
		t.Fatalf("order %v", order)
	}
	if len(obj(r["nodes"])) != 3 || r["node"] == nil {
		t.Fatal(encoded(r))
	}
}

// sameStrings compares two lists as sets of distinct strings.
func sameStrings(a, b []string) bool {
	seen := map[string]bool{}
	for _, v := range a {
		seen[v] = true
	}
	for _, v := range b {
		if !seen[v] {
			return false
		}
	}
	return len(a) == len(b)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestReconcileContinuesPastAnUnreachableNode(t *testing.T) {
	p, b, _ := nodeFixture(t)
	calls := []string{}
	var mu sync.Mutex
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "reconcile" {
			mu.Lock()
			calls = append(calls, target)
			mu.Unlock()
			if target == "node-02" {
				return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable"}}}
			}
			return D{}, nil
		}
		return inner(r, target)
	}
	r := p.execution(context.Background()).Reconcile()
	if len(calls) != 3 || calls[0] != "node-01" || !sameStrings(calls[1:], []string{"node-02", "node-03"}) {
		t.Fatalf("calls %v", calls)
	}
	if !equal(r["unreachable_nodes"], []any{"carrel02"}) {
		t.Fatal(encoded(r))
	}
	// The first pass hands the gateway sync to a background sender. Let it
	// finish before swapping the backend it reads.
	settleGateway(t, p)
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "reconcile" && target == "node-01" {
			return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable"}}}
		}
		return inner(r, target)
	}
	if err := attempt(func() { p.execution(context.Background()).Reconcile() }); err == nil {
		t.Fatal("the gateway node may not be skipped")
	}
}

// A site may have no public address (#1252), and an origin defaults to
// carrel.<domain>; a public address that is set must be IPv4.
func TestValidateNodesChecksTheSiteAddressAndOrigin(t *testing.T) {
	nodes := []NodeConfig{{Name: "carrel01", Target: "carrel-node"}}
	if err := (Config{Nodes: nodes, PublicAddress: "140.113.60.184", Origin: "https://carrel.winlab.tw", Domain: defaultDomain, Database: "x.db"}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Config{Nodes: nodes, Origin: "https://carrel.winlab.tw", Domain: defaultDomain, Database: "x.db", SSHJump: true}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Config{Nodes: nodes, Origin: "https://carrel.winlab.tw", Domain: defaultDomain, Database: "x.db"}).Validate(); err == nil || !strings.Contains(err.Error(), "ssh_jump") {
		t.Fatalf("no public address and no jump host: %v", err)
	}
	if c := (Config{Nodes: nodes, Domain: defaultDomain, Database: "x.db", SSHJump: true}).WithDefaults(); c.Origin != "https://carrel."+defaultDomain || c.Validate() != nil {
		t.Fatalf("no origin: %q %v", c.Origin, c.Validate())
	}
	for _, c := range []Config{{Nodes: nodes, PublicAddress: "fe80::1", Origin: "https://carrel.winlab.tw", Database: "x.db"}, {Nodes: nodes, PublicAddress: "x", Origin: "https://carrel.winlab.tw", Database: "x.db"}, {Nodes: nodes, PublicAddress: "140.113.60.184", Database: "x.db"}, {Nodes: nodes, PublicAddress: "140.113.60.184", Origin: "https://carrel.winlab.tw"}} {
		if err := c.Validate(); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}

func TestCertificatesGoOnlyToTheGateway(t *testing.T) {
	p, b, _ := nodeFixture(t)
	sent := map[string]D{}
	var mu sync.Mutex
	inner := b.call
	gateway := 0
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "sync" && target == "carrel-gateway" {
			mu.Lock()
			gateway++
			mu.Unlock()
			return D{}, nil
		}
		if r["op"] == "reconcile" {
			mu.Lock()
			sent[target] = obj(r["state"])
			mu.Unlock()
			return D{}, nil
		}
		return inner(r, target)
	}
	p.execution(context.Background()).Reconcile()
	// The gateway sync runs on the sender's goroutine (#804).
	settleGateway(t, p)
	mu.Lock()
	defer mu.Unlock()
	// Private keys go to the gateway only, never through a node.
	for node, state := range sent {
		if _, ok := state["certificates"]; ok || state["origin_certificate"] != nil {
			t.Fatalf("%s received certificates", node)
		}
	}
	if len(sent) != 3 || gateway != 1 {
		t.Fatal(len(sent), gateway)
	}
}

func TestUnplacedMachinesAreNamed(t *testing.T) {
	p, _ := fixture(t)
	seedMachine(p, "placed", 10100)
	p.Store.Put("machines", 10101, 1, D{"vmid": 10101, "tenant_n": 1, "name": "nameless"})
	p.Store.Put("machines", 10102, 1, D{"vmid": 10102, "tenant_n": 1, "name": "gone", "node": "carrel09"})
	if got := UnplacedMachines(p.Store, p.Config); !equalStrings(got, []string{"nameless", "gone"}) {
		t.Fatal(got)
	}
}

func TestPlacementReadsEveryNodeAtOnceAndSkipsADownNode(t *testing.T) {
	p, b, _ := nodeFixture(t)
	inner := b.call
	var mu sync.Mutex
	inFlight, most := 0, 0
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "inventory" {
			mu.Lock()
			inFlight++
			most = max(most, inFlight)
			mu.Unlock()
			time.Sleep(50 * time.Millisecond)
			mu.Lock()
			inFlight--
			mu.Unlock()
			if target == "node-02" {
				return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable"}}}
			}
		}
		return inner(r, target)
	}
	node, admission := p.execution(context.Background()).Place(p.home(), 1, 1024, 10)
	if most < 2 || node.Name == "carrel02" || !boolean(admission["accepted"]) {
		t.Fatalf("most in flight %d, placed on %s", most, node.Name)
	}
}

func TestAdapterTimeoutsFollowTheOperation(t *testing.T) {
	if adapterTimeout("inventory") != time.Minute || adapterTimeout("reconcile") != 5*time.Minute || adapterTimeout("create") != 15*time.Minute {
		t.Fatal("adapter timeouts")
	}
}

// A branch's data disk copy gets the same ceiling as its boot disk copy (#1376).
func TestADiskCopyForABranchGetsTheLongCallTimeout(t *testing.T) {
	for _, op := range []string{"branch_copy", "branch_data_copy"} {
		if got := callTimeout(D{"op": op}, "node-01"); got != 3*time.Hour {
			t.Fatalf("%s: %v", op, got)
		}
	}
}

func TestPlacementSkipsANodeThatCannotRouteTenantTraffic(t *testing.T) {
	p, b, _ := nodeFixture(t)
	inner := b.call
	route := map[string]bool{"node-01": true, "node-02": false, "node-03": true}
	b.call = func(r D, target string) (any, error) {
		v, err := inner(r, target)
		if r["op"] == "inventory" && err == nil {
			v = merge(obj(v), D{"tenant_route": route[target]})
		}
		return v, err
	}
	// node-02 has the most memory left, but its guests could not get out.
	if node, _ := p.execution(context.Background()).Place(p.home(), 1, 1024, 10); node.Name == "carrel02" {
		t.Fatal("placed a machine on a node without a tenant route")
	}
	route["node-01"], route["node-03"] = false, false
	if attempt(func() { p.execution(context.Background()).Place(p.home(), 1, 1024, 10) }) == nil {
		t.Fatal("placed a machine although no node routes tenant traffic")
	}
}

// Issue #45: what a member sees when nodes fail, and a node under the
// wrong name.
func TestNodeRefusalsAndNamesAreChecked(t *testing.T) {
	outage := Failure{D{"ok": false, "error": D{"code": "backend_unavailable"}}}
	full := Failure{D{"ok": false, "error": D{"code": "capacity_exhausted"}}}
	code := func(f any) any { return obj(f.(Failure).Result["error"])["code"] }
	if code(moreTelling(moreTelling(nil, full), outage)) != "capacity_exhausted" || code(moreTelling(moreTelling(nil, outage), full)) != "capacity_exhausted" {
		t.Fatal("an outage hid a capacity refusal")
	}
	if checkInventoryNode(D{"node": "carrel02"}, nodeRef{Name: "carrel01", Target: "carrel-node"}) == nil {
		t.Fatal("a node under another name was accepted")
	}
	if checkInventoryNode(D{"node": "carrel01"}, nodeRef{Name: "carrel01", Target: "carrel-node"}) != nil {
		t.Fatal(nil)
	}
}

// A node whose programs came from another release than the control plane is
// listed as stale, so a half finished upgrade or rollback shows (#555).
func TestNodeListNamesNodesOnAnotherRelease(t *testing.T) {
	p, b, _ := nodeFixture(t)
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		out, err := inner(r, target)
		if r["op"] == "inventory" && target != "node-03" {
			// node-02 runs this release's version but programs that do not
			// match its record, as after a copy cut off part way.
			out = merge(obj(out), D{"programs": D{"version": Version, "node_agent_sha256": "x", "intact": target != "node-02"}})
		}
		return out, err
	}
	result := p.execution(context.Background()).Admin("node_list", D{}, person("admin", true))
	if stale := arr(result["stale_nodes"]); len(stale) != 2 || stale[0] != "carrel02" || stale[1] != "carrel03" {
		t.Fatal(encoded(result["stale_nodes"]))
	}
	if obj(result["control_plane"])["version"] != Version || dicts(result["nodes"])[0]["programs_current"] != true {
		t.Fatal(encoded(result))
	}
}

// A reconcile sends a revision each node stores; node_list names a node that
// reports another one, as after its reconcile failed (#603).
func TestNodeListNamesNodesBehindOnTheirDesiredState(t *testing.T) {
	p, b, _ := nodeFixture(t)
	admin := person("admin", true)
	if r := p.execution(context.Background()).Admin("node_list", D{}, admin); len(arr(r["lagging_nodes"])) != 0 || dicts(r["nodes"])[0]["desired_current"] != nil {
		t.Fatal("unknown before a reconcile: ", encoded(r["lagging_nodes"]))
	}
	stored := map[string]any{}
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "reconcile" && target != "node-02" {
			stored[target] = r["revision"]
		}
		out, err := inner(r, target)
		if r["op"] == "inventory" {
			out = merge(obj(out), D{"desired": D{"revision": stored[target]}})
		}
		return out, err
	}
	p.execution(context.Background()).Reconcile()
	if len(str(stored["node-01"])) != 64 {
		t.Fatalf("revision %v", stored)
	}
	r := p.execution(context.Background()).Admin("node_list", D{}, admin)
	nodes := dicts(r["nodes"])
	if nodes[0]["desired_current"] != true || nodes[1]["desired_current"] != false || nodes[2]["desired_current"] != true {
		t.Fatal(encoded(nodes))
	}
	if lag := arr(r["lagging_nodes"]); len(lag) != 1 || lag[0] != "carrel02" {
		t.Fatal(encoded(r["lagging_nodes"]))
	}
	// node-01 took one state; the next fails there and it keeps the old one.
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "reconcile" && target == "node-01" {
			return nil, errors.New("node-01 is down")
		}
		if r["op"] == "reconcile" {
			stored[target] = r["revision"]
		}
		out, err := inner(r, target)
		if r["op"] == "inventory" {
			out = merge(obj(out), D{"desired": D{"revision": stored[target]}})
		}
		return out, err
	}
	p.Store.Put("machines", 10151, 1, D{"vmid": 10151, "tenant_n": 1, "name": "newer", "node": "carrel02", "cpu": 1, "memory_mb": 1024, "disk_gb": 10})
	_ = attempt(func() { p.execution(context.Background()).Reconcile() })
	r = p.execution(context.Background()).Admin("node_list", D{}, admin)
	if dicts(r["nodes"])[0]["desired_current"] != false {
		t.Fatal("a node whose reconcile failed shows as current: ", encoded(r["lagging_nodes"]))
	}
}

func TestNodeListNamesNodesWithAServiceDown(t *testing.T) {
	p, b, _ := nodeFixture(t)
	admin := person("admin", true)
	if r := p.execution(context.Background()).Admin("node_list", D{}, admin); len(arr(r["degraded_nodes"])) != 0 || dicts(r["nodes"])[0]["services_ok"] != nil {
		t.Fatal("unknown without a report: ", encoded(r["degraded_nodes"]))
	}
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		out, err := inner(r, target)
		if r["op"] == "inventory" {
			state := "active"
			if target == "node-02" {
				state = "failed"
			}
			out = merge(obj(out), D{"services": D{"pve-cluster": "active", "pvestatd": state}})
		}
		return out, err
	}
	r := p.execution(context.Background()).Admin("node_list", D{}, admin)
	nodes := dicts(r["nodes"])
	if nodes[0]["services_ok"] != true || nodes[1]["services_ok"] != false {
		t.Fatal(encoded(nodes))
	}
	if d := arr(r["degraded_nodes"]); len(d) != 1 || d[0] != "carrel02" {
		t.Fatal(encoded(r["degraded_nodes"]))
	}
}

// A gateway config that cannot be built (here a tenant pair that does not
// cover its names) fails the reconcile, but only after the other nodes got
// their state: one bad pair must not stop firewall changes for every tenant
// (#804).
func TestABadGatewayPairStillReconcilesTheOtherNodes(t *testing.T) {
	p, b, _ := nodeFixture(t)
	p.Config.CertificateDir = t.TempDir()
	m := seedMachine(p, "web", 10100)
	crt, key := testPair(t, "*.bob.winlab.tw")
	p.execution(context.Background()).storeCertificate("alice", crt, key)
	p.Store.Put("certificates", "1", 1, D{"id": "1", "tenant_n": 1, "slug": "alice"})
	p.Store.Put("domains", "web0000000000001", 1, D{"id": "web0000000000001", "tenant_n": 1, "vmid": m["vmid"], "sub": "web", "slug": "alice", "name": "web.alice.winlab.tw", "target_port": 8080, "state": "ready"})
	var mu sync.Mutex
	reconciled := map[string]int{}
	gateway := 0
	inner := b.call
	b.mu.Lock()
	b.call = func(r D, target string) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		switch r["op"] {
		case "reconcile":
			reconciled[target]++
			return D{}, nil
		case "sync":
			gateway++
			return D{}, nil
		}
		return inner(r, target)
	}
	b.mu.Unlock()
	if err := attempt(func() { p.execution(context.Background()).Reconcile() }); err == nil {
		t.Fatal("a gateway config with a bad pair passed")
	}
	settleGateway(t, p)
	mu.Lock()
	defer mu.Unlock()
	for _, target := range []string{"node-01", "node-02", "node-03"} {
		if reconciled[target] != 1 {
			t.Fatalf("%s reconciled %d times: %v", target, reconciled[target], reconciled)
		}
	}
	if gateway != 0 {
		t.Fatal("a config that failed to build reached the gateway")
	}
}

// Placement only looks at the nodes of the site it is given, even when
// another site has more memory free.
func TestPlacementStaysInItsSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	e := p.execution(context.Background())
	sites := p.Sites()
	// carrel02 has the most memory free, but it belongs to the first site.
	if node, _ := e.Place(p.home(), 1, 1024, 10); node.Name != "carrel02" {
		t.Fatalf("first site placed on %s", node.Name)
	}
	if node, _ := e.Place(sites[1], 1, 1024, 10); node.Name != "carrel03" {
		t.Fatalf("second site placed on %s", node.Name)
	}
	// A request the second site's only node cannot hold does not spill over.
	if err := attempt(func() { e.Place(sites[1], 129, 1024, 10) }); err == nil {
		t.Fatal("placed outside the site")
	}
	// Capacity counts only the sites it is given.
	if c := e.Capacity(nil, false, sites[1]); c["node_count"] != nil || !strings.HasPrefix(str(c["scope"]), "carrel03;") {
		t.Fatalf("second site capacity %v", c["scope"])
	}
	if n := num(e.Capacity(nil, false)["node_count"]); n != 3 {
		t.Fatalf("node_count %v", n)
	}
}

// A site with no nodes is refused by the config, and its capacity is empty
// rather than every node's (#1077).
func TestEmptySiteHasNoNodes(t *testing.T) {
	c := Config{Sites: []SiteConfig{{Name: "b09"}}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "site b09: nodes must list at least one node") {
		t.Fatalf("empty site: %v", err)
	}
	p, _, _ := nodeFixture(t)
	e := p.execution(context.Background())
	if caps, unavailable := e.nodeCapacities(site{Name: "empty"}, nil, false); len(caps) != 0 || unavailable != 0 {
		t.Fatalf("empty site capacities = %v, %d", caps, unavailable)
	}
}

// carrel -check-config reads the file before the upgrade renames the keys
// of functions (#1268): it reads them under their new names, and a key
// already under the new name wins. Serving still refuses the old name.
func TestCheckConfigReadsUpgradedKeys(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	text := `{"origin": "https://carrel.winlab.tw", "domain": "winlab.tw", "issuer": "https://sso.test/realms/x", "oidc": {"admin_groups": ["a"], "member_groups": ["m"]}, "database": "x.db", "public_address": "140.113.60.184", "nodes": [{"name": "a", "target": "b"}], "function_env_key": "` + key + `"}`
	if _, err := LoadConfig([]byte(text)); err == nil || !strings.Contains(err.Error(), "function_env_key") {
		t.Fatalf("serving took the old key: %v", err)
	}
	CheckingConfig = true
	defer func() { CheckingConfig = false }()
	c, err := LoadConfig([]byte(text))
	if err != nil || c.ServiceEnvKey != key {
		t.Fatalf("check-config: %v %q", err, c.ServiceEnvKey)
	}
	if string(renameUpgradedKeys([]byte(`{"function_env_key": "old", "service_env_key": "new"}`))) != `{"service_env_key":"new"}` {
		t.Fatal("the new name did not win")
	}
	if string(renameUpgradedKeys([]byte(`[1]`))) != `[1]` {
		t.Fatal("non-object content changed")
	}
}

// A release that a node missed holds the private sites again, and a second
// pass withdraws the peers the other nodes took (#1246). The hold row stays
// until a clean pass, so a restart in between comes back held.
func TestARestoreReleaseANodeMissedHoldsAgain(t *testing.T) {
	fastGatewayRetries(t)
	p, b, _ := nodeFixture(t)
	id, err := p.Store.PairedSiteAdd(siteKindPrivate, 1, "alice", privatePrefix(1), []NodeConfig{{Name: "pve1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Store.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	p.recordSiteKey("s1-pve1", keyA)
	p.Store.SitePut(restoreHoldKind, restoreHoldID, D{"at": "then"})
	p.loadRestoreHold()
	var mu sync.Mutex
	peers := []int{}
	down, siteError := "node-02", false
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "reconcile" {
			mu.Lock()
			defer mu.Unlock()
			if target == "node-01" {
				peers = append(peers, len(arr(obj(r["state"])["site_peers"])))
				if siteError {
					return D{"sites": D{"error": "nft failed"}}, nil
				}
			}
			if target == down {
				return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable"}}}
			}
			return D{}, nil
		}
		return inner(r, target)
	}
	run := func() D {
		settleGateway(t, p)
		return p.execution(context.Background()).Admin("reconcile_run", D{"restore_done": true}, nil)
	}
	held := func(r D, want []int) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if r["private_sites_held"] != true || r["private_sites_released"] != nil || !p.privateSitesHeld.Load() || !p.restoreHeld() ||
			p.Store.SiteGet(restoreHoldKind, restoreHoldID)["at"] != "then" || !equal(peers, want) {
			t.Fatalf("peers %v: %s", peers, encoded(r))
		}
		peers = peers[:0]
	}
	// node-02 is down: the first pass carries the site's peer, the second
	// takes it away again.
	held(run(), []int{1, 0})
	// The exit node cannot apply the sites: the same.
	mu.Lock()
	down, siteError = "", true
	mu.Unlock()
	r := run()
	held(r, []int{1, 0})
	if !equal(r["release_missed_nodes"], []string{"carrel01"}) || r["private_sites_withdraw_error"] == nil {
		t.Fatal(encoded(r))
	}
	// A restart while the release was unconfirmed comes back held.
	p.privateSitesHeld.Store(false)
	p.loadRestoreHold()
	if !p.privateSitesHeld.Load() {
		t.Fatal("a restart lost the hold")
	}
	mu.Lock()
	siteError = false
	mu.Unlock()
	r = run()
	if r["private_sites_released"] != true || p.restoreHeld() {
		t.Fatal(encoded(r))
	}
	settleGateway(t, p)
}

// On a lab of 1 node the exit node's reply is result.node: its site error
// keeps the hold too (#1246).
func TestASingleNodeSiteErrorKeepsTheHold(t *testing.T) {
	fastGatewayRetries(t)
	p, b := fixture(t)
	p.Store.SitePut(restoreHoldKind, restoreHoldID, D{"at": "then"})
	p.loadRestoreHold()
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "reconcile" {
			return D{"sites": D{"error": "nft failed"}}, nil
		}
		return inner(r, target)
	}
	r := p.execution(context.Background()).Admin("reconcile_run", D{"restore_done": true}, nil)
	settleGateway(t, p)
	if r["private_sites_held"] != true || !p.restoreHeld() || len(arr(r["release_missed_nodes"])) != 1 || r["private_sites_withdraw_error"] == nil {
		t.Fatal(encoded(r))
	}
}
