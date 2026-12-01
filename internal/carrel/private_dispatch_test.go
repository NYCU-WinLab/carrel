package carrel

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// A member creates a machine on their private site through the API, then
// uses every machine tool on it. Each call reaches only the private node,
// or fails with a member-facing error; nothing reaches the lab node, and
// the lab state never carries the machine (#1098).
func TestAMachineOnAPrivateSiteThroughTheAPI(t *testing.T) {
	p, b := fixture(t)
	ctx := context.Background()
	alice := int(num(find(p.Store.Tenants(), func(t D) bool { return t["slug"] == "alice" })["n"]))
	id, err := p.Store.PairedSiteAdd(siteKindPrivate, alice, "alice", privatePrefix(1), []NodeConfig{{Name: "pve1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Store.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	st := p.privateSites(siteActive)[0]
	p.Hub.Claim(ctx, st.first().Name, "s", 1, nil, 0)
	var mu sync.Mutex
	sent := map[string][]D{}
	b.call = func(r D, target string) (any, error) {
		mu.Lock()
		sent[target] = append(sent[target], clone(r))
		mu.Unlock()
		switch r["op"] {
		case "inventory":
			if target == st.first().Target {
				return merge(baseInventory(), D{"node": "pve1"}), nil
			}
			return baseInventory(), nil
		case "storage_usage":
			return []D{}, nil
		}
		return D{"status": "running"}, nil
	}
	p.sshProbe = func(context.Context, D) bool { return true }
	runQueue(p)
	app := NewApp(p, nil)
	who := person("alice", false)
	assertOK(t, app.Call(ctx, "ssh_key_add", D{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoldenGoldenGoldenGoldenGoldenGoldenGold golden"}, who))
	r := app.Call(ctx, "machine_create", D{"name": "home", "site": st.Name}, who)
	assertOK(t, r)
	// The fake guest never reports its initialization, so the create ends
	// in guest_not_ready; what matters is where it went.
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cur := p.Store.Get("operations", str(obj(r["operation"])["id"])); cur["state"] != "queued" && cur["state"] != "running" {
			break
		}
	}
	mu.Lock()
	created := find(sent[st.first().Target], func(r D) bool { return r["op"] == "create" })
	mu.Unlock()
	if created == nil || !strings.HasPrefix(str(obj(created["machine"])["ip"]), "10.1.") {
		t.Fatal("the create did not reach the private node with a pool address", created)
	}
	// The tools run on a ready machine on the private site.
	m := seedMachine(p, "home", 10190)
	m = merge(m, D{"tenant_n": alice, "node": st.first().Name, "ip": "10.1.1.90", "host": 90})
	p.Store.Put("machines", 10190, alice, m)
	p.Store.Remove("machines", integer(obj(created["machine"])["vmid"]))
	vmid := integer(m["vmid"])
	for _, call := range []struct {
		tool string
		args D
	}{
		{"machine_get", D{"machine": "home"}},
		{"machine_power", D{"machine": "home", "action": "shutdown"}},
		{"machine_resize", D{"machine": "home", "memory_mb": 4096, "dry_run": true}},
		{"machine_rename", D{"machine": "home", "name": "home2", "confirm": "home"}},
		{"snapshot_create", D{"machine": "home2", "name": "s1"}},
		{"machine_freeze", D{"machine": "home2", "confirm": "home2", "dry_run": true}},
		{"port_open", D{"machine": "home2", "port": 80, "proto": "tcp"}},
		{"vip_add", D{"name": "v", "machines": []any{"home2"}}},
		{"machine_delete", D{"machine": "home2", "confirm": "home2"}},
	} {
		out := app.Call(ctx, call.tool, call.args, who)
		if op := obj(out["operation"]); op["id"] != nil {
			for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
				if cur := p.Store.Get("operations", str(op["id"])); cur["state"] != "queued" && cur["state"] != "running" {
					out = merge(out, D{"error": cur["error"]})
					break
				}
			}
		}
		t.Log(call.tool, str(obj(out["error"])["code"]), str(obj(out["error"])["message"]))
		refused := map[string]string{"snapshot_create": "", "machine_freeze": "", "port_open": "private site", "vip_add": "private site"}
		if want, ok := refused[call.tool]; ok && (out["error"] == nil || !strings.Contains(str(obj(out["error"])["message"]), want)) {
			t.Fatal(call.tool, "was not refused", string(encoded(out)))
		}
		if call.tool == "machine_rename" && out["error"] != nil {
			t.Fatal("rename", string(encoded(out)))
		}
		if code := str(obj(out["error"])["code"]); code == "internal" || code == "backend_unavailable" && strings.Contains(string(encoded(out)), "not configured") {
			t.Fatal(call.tool, "failed badly", string(encoded(out)))
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for target, list := range sent {
		for _, r := range list {
			if target != st.first().Target && integer(obj(r["machine"])["vmid"]) == vmid {
				t.Fatal("the private machine reached", target, r["op"])
			}
			if target != st.first().Target && strings.Contains(string(encoded(r)), str(m["ip"])) {
				t.Fatal("a lab request carries the private machine's address", target, r["op"])
			}
		}
	}
	if p.freezeProblem(st) == "" {
		t.Fatal("a private site may freeze")
	}
	if len(sent[st.first().Target]) == 0 {
		t.Fatal("nothing reached the private node")
	}
}

func TestAStoredNodeAnswersUnderItsOwnName(t *testing.T) {
	for _, c := range []struct {
		name, reported string
		want           bool
	}{{"s1-pve1", "pve1", true}, {"s12-node-a", "node-a", true}, {"s1-pve1", "pve2", false}, {"sx-pve1", "pve1", false},
		{"s-pve1", "pve1", false}, {"carrel01", "pve1", false}, {"s1-pve1", "", false}} {
		if got := storedNodeOf(c.name, c.reported); got != c.want {
			t.Error(c.name, c.reported, got)
		}
	}
	if checkInventoryNode(D{"node": "pve2"}, nodeRef{Name: "s1-pve1"}) == nil {
		t.Fatal("another node's name passed")
	}
}

// machine_get probes a private machine through its own node: the public
// view it reports on has no node (staging run, #568).
func TestMachineGetProbesAPrivateMachineAtItsNode(t *testing.T) {
	p, b := fixture(t)
	ctx := context.Background()
	alice := int(num(find(p.Store.Tenants(), func(t D) bool { return t["slug"] == "alice" })["n"]))
	id, err := p.Store.PairedSiteAdd(siteKindPrivate, alice, "alice", privatePrefix(1), []NodeConfig{{Name: "pve1"}})
	must(err)
	must(p.Store.PairedSiteState(id, siteActive))
	st := p.privateSites(siteActive)[0]
	m := merge(seedMachine(p, "home", 10190), D{"tenant_n": alice, "node": st.first().Name, "ip": "10.1.1.90", "host": 90})
	p.Store.Put("machines", 10190, alice, m)
	p.Hub.Claim(ctx, st.first().Name, "s", 1, nil, 0)
	p.sshProbe = nil // the real probe, not the fixture's
	var probed []string
	b.call = func(r D, target string) (any, error) {
		switch r["op"] {
		case "probe_ssh":
			probed = append(probed, target)
			return D{"open": true}, nil
		}
		return D{"status": "running"}, nil
	}
	out := NewApp(p, nil).Call(ctx, "machine_get", D{"machine": "home"}, person("alice", false))
	got := dicts(out["machines"])
	if len(probed) != 1 || probed[0] != st.first().Target || len(got) != 1 || got[0]["ssh_ready"] != true {
		t.Fatal("probed at", probed, string(encoded(out)))
	}
}
