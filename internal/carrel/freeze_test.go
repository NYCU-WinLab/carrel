package carrel

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// freezeSite is a site with a backup storage and one stopped machine whose
// adapter calls are listed in order.
// seenMu guards the calls freezeSite records: a reconcile calls nodes in parallel.
var seenMu sync.Mutex

func freezeSite(t *testing.T) (*Platform, *fakeBackend, *[]string) {
	t.Helper()
	p, b := fixture(t)
	reportFreeze(p)
	// Deliver the gateway config inside the job, so a test that swaps b.call
	// later does not race the background sender (#1141).
	p.gateway.inline = true
	seen := &[]string{}
	b.call = func(r D, target string) (any, error) {
		op := str(r["op"])
		if op == "action" {
			op += ":" + str(r["action"])
		}
		// The gateway sync runs on the sender's goroutine (#800), so tests
		// that read seen cannot see it without a race.
		if op != "sync" {
			seenMu.Lock()
			*seen = append(*seen, op)
			seenMu.Unlock()
		}
		switch r["op"] {
		case "status":
			return D{"status": "stopped"}, nil
		case "freeze":
			return D{"volid": "pbs:backup/vm/10100/2026-10-26T00:00:00Z", "size": 1 << 30, "verification": "ok", "note": "carrel-freeze test"}, nil
		case "inventory":
			return baseInventory(), nil
		case "storage_usage":
			return []D{}, nil
		}
		return D{"state": "done"}, nil
	}
	seedMachine(p, "box", 10100)
	runQueue(p)
	return p, b, seen
}

func member(p *Platform, tool string, a D) D {
	return p.Execute(context.Background(), tool, a, person("alice", false))
}

// failure is the error of a refused operation.
func failure(r D) D {
	if op := obj(r["operation"]); op["error"] != nil {
		return obj(op["error"])
	}
	return obj(r["error"])
}

func frozenOps(seen []string, op string) int {
	n := 0
	for _, s := range seen {
		if s == op {
			n++
		}
	}
	return n
}

func TestFreezeRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(p *Platform, b *fakeBackend)
		code  string
		text  string
	}{
		{"running", func(p *Platform, b *fakeBackend) {
			inner := b.call
			b.call = func(r D, target string) (any, error) {
				if r["op"] == "status" {
					return D{"status": "running"}, nil
				}
				return inner(r, target)
			}
		}, "conflict", "Shut the machine down"},
		{"snapshot", func(p *Platform, b *fakeBackend) {
			putSnapshotRecord(p, 1, 10100, "s", 20, "", nil)
		}, "conflict", "snapshots"},
		{"public ip", func(p *Platform, b *fakeBackend) {
			p.Store.Put("public_ips", "ip1", 1, D{"id": "ip1", "address": "140.113.1.1", "tenant_n": 1, "vmid": 10100})
		}, "conflict", "140.113.1.1"},
		{"special port", func(p *Platform, b *fakeBackend) {
			p.Store.Put("ports", "sp", 1, D{"id": "sp", "vmid": 10100, "special": true, "public_port": 25565, "proto": "tcp", "port": 25565, "ip": "10.200.1.10", "tenant_n": 1})
		}, "conflict", "25565/tcp"},
		{"special domain", func(p *Platform, b *fakeBackend) {
			p.Store.Put("domains", "d1", 1, D{"id": "d1", "vmid": 10100, "grant": "g1", "name": "app.winlab.tw", "tenant_n": 1})
		}, "conflict", "app.winlab.tw"},
		{"frozen quota", func(p *Platform, b *fakeBackend) {
			p.Store.Exec(`UPDATE tenants SET quota='{"frozen_gb":10}' WHERE n=1`)
		}, "quota_exceeded", "quota"},
		// A thaw would write state stopped and lift the import gate (#917).
		{"imported unverified", func(p *Platform, b *fakeBackend) {
			m := p.Store.Get("machines", "10100")
			m["state"] = "imported_unverified"
			p.Store.Put("machines", 10100, 1, m)
		}, "conflict", "not normalized"},
		{"no backup storage", func(p *Platform, b *fakeBackend) {
			p.Hub.Hello("carrel01", "s", AgentProtocol, "test", []PluginInfo{{Name: "freeze", Reason: "no backup storage"}})
		}, "unsupported", "no backup storage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, b, seen := freezeSite(t)
			tc.setup(p, b)
			r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
			f := failure(r)
			if f["code"] != tc.code || !strings.Contains(strings.ToLower(str(f["message"])+string(encoded(f))), strings.ToLower(tc.text)) {
				t.Fatalf("want %s containing %q: %s", tc.code, tc.text, encoded(r))
			}
			if frozenOps(*seen, "freeze") != 0 || frozenOps(*seen, "action:delete") != 0 {
				t.Fatalf("a refused freeze reached the node: %v", *seen)
			}
			if p.Store.Get("machines", "10100") == nil || frozenRow(p.Store, 10100) != nil {
				t.Fatal("a refused freeze changed the machine")
			}
		})
	}
}

func TestFailedOrUnverifiedBackupKeepsTheMachine(t *testing.T) {
	for name, reply := range map[string]func() (any, error){
		"failed":     func() (any, error) { return nil, errors.New("vzdump failed") },
		"unverified": func() (any, error) { return D{"volid": "", "size": 0}, nil },
		// A backup with no verification result is no better than a failed one.
		"unconfirmed": func() (any, error) {
			return D{"volid": "pbs:backup/vm/10100/2026-10-26T00:00:00Z", "size": 1 << 30, "note": "carrel-freeze x"}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, b, seen := freezeSite(t)
			inner := b.call
			b.call = func(r D, target string) (any, error) {
				if r["op"] == "freeze" {
					*seen = append(*seen, "freeze")
					return reply()
				}
				return inner(r, target)
			}
			r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
			if failure(r)["code"] == nil {
				t.Fatalf("freeze succeeded: %s", encoded(r))
			}
			if frozenOps(*seen, "action:delete") != 0 || p.Store.Get("machines", "10100") == nil || frozenRow(p.Store, 10100) != nil {
				t.Fatalf("the machine did not stay: %v", *seen)
			}
		})
	}
}

func TestFreezeAndThawRoundTrip(t *testing.T) {
	p, _, seen := freezeSite(t)
	before := obj(member(p, "quota_get", D{})["quota"])
	used := obj(before["used"])
	if num(used["vcpu"]) != 2 || num(used["machines"]) != 1 || num(used["disk_gb"]) != 20 || num(used["ips"]) != 1 || num(used["frozen_gb"]) != 0 {
		t.Fatal(encoded(used))
	}
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	// The plugin backs the machine up, verifies the backup and removes the
	// machine in one run; carrel deletes nothing itself.
	order := strings.Join(*seen, ",")
	if frozenOps(*seen, "freeze") != 1 || frozenOps(*seen, "action:delete") != 0 {
		t.Fatal(order)
	}
	used = obj(obj(member(p, "quota_get", D{})["quota"])["used"])
	for k, want := range map[string]float64{"vcpu": 0, "memory_mb": 0, "disk_gb": 0, "machines": 0, "ips": 1, "frozen_gb": 20} {
		if num(used[k]) != want {
			t.Fatalf("%s is %v after freeze: %s", k, used[k], encoded(used))
		}
	}
	listed := dicts(member(p, "machine_list", D{})["machines"])
	if len(listed) != 1 || listed[0]["name"] != "box" || listed[0]["state"] != "frozen" {
		t.Fatal(encoded(listed))
	}
	if f := failure(member(p, "machine_power", D{"machine": "box", "action": "start"})); f["code"] != "conflict" {
		t.Fatalf("a frozen machine was powered: %s", encoded(f))
	}
	if f := failure(member(p, "machine_create", D{"name": "box", "ssh_keys": []any{"ssh-ed25519 AAAA test"}})); f["code"] != "conflict" {
		t.Fatalf("the name of a frozen machine was reused: %s", encoded(f))
	}
	assertOK(t, member(p, "machine_thaw", D{"machine": "box"}))
	m := p.Store.Get("machines", "10100")
	if m == nil || m["name"] != "box" || m["ip"] != "10.200.1.10" || m["state"] != "stopped" || frozenRow(p.Store, 10100) != nil {
		t.Fatal(encoded(m))
	}
	// The plugin removes the backup once the machine is whole.
	if frozenOps(*seen, "thaw") != 1 || frozenOps(*seen, "backup_remove") != 0 {
		t.Fatal(order)
	}
	after := obj(obj(member(p, "quota_get", D{})["quota"])["used"])
	for k, want := range map[string]float64{"vcpu": 2, "machines": 1, "disk_gb": 20, "ips": 1, "frozen_gb": 0} {
		if num(after[k]) != want {
			t.Fatalf("%s is %v after thaw: %s", k, after[k], encoded(after))
		}
	}
}

func TestThawChecksTheNormalQuota(t *testing.T) {
	p, _, seen := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	// Compute taken meanwhile leaves no room for the machine.
	p.Store.Exec(`UPDATE tenants SET quota='{"vcpu":1}' WHERE n=1`)
	r := member(p, "machine_thaw", D{"machine": "box"})
	f := failure(r)
	if f["code"] != "quota_exceeded" || f["dimension"] != "vcpu" || f["quota_after"] == nil {
		t.Fatal(encoded(r))
	}
	if frozenOps(*seen, "thaw") != 0 || frozenRow(p.Store, 10100) == nil || p.Store.Get("machines", "10100") != nil {
		t.Fatal("a refused thaw changed the machine")
	}
}

func TestDeletingAFrozenMachineRemovesItsBackup(t *testing.T) {
	p, _, seen := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	if f := failure(member(p, "machine_delete", D{"machine": "box", "confirm": "wrong"})); f["code"] != "invalid" {
		t.Fatal(encoded(f))
	}
	deleted := member(p, "machine_delete", D{"machine": "box", "confirm": "box"})
	assertOK(t, deleted)
	if _, has := obj(obj(deleted["operation"])["result"])["warnings"]; has {
		t.Fatalf("a clean delete carries warnings: %s", encoded(deleted))
	}
	if frozenOps(*seen, "backup_remove") != 1 || frozenRow(p.Store, 10100) != nil {
		t.Fatalf("%v", *seen)
	}
	used := obj(obj(member(p, "quota_get", D{})["quota"])["used"])
	if num(used["frozen_gb"]) != 0 || num(used["ips"]) != 0 {
		t.Fatal(encoded(used))
	}
}

func TestFrozenQuotaDefaultsToTheDiskQuota(t *testing.T) {
	if DefaultQuota["frozen_gb"] != DefaultQuota["disk_gb"] {
		t.Fatalf("frozen_gb %v, disk_gb %v", DefaultQuota["frozen_gb"], DefaultQuota["disk_gb"])
	}
}

func TestFreezeReleaseListComesFromTheConfig(t *testing.T) {
	p, _, _ := freezeSite(t)
	p.Store.Put("public_ips", "ip1", 1, D{"id": "ip1", "address": "140.113.1.1", "tenant_n": 1, "vmid": 10100})
	p.Config.FreezeRelease = []string{"nothing"}
	if f := failure(member(p, "machine_freeze", D{"machine": "box", "confirm": "box", "dry_run": true})); f["code"] != "invalid" {
		t.Fatalf("an unknown resource kind was accepted: %s", encoded(f))
	}
	// A public IP is not on this site's list, so the machine freezes.
	p.Config.FreezeRelease = []string{"special_ports"}
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
}

// intercept answers an adapter request itself or leaves it to the site's fake.
func intercept(b *fakeBackend, answer func(r D) (any, error, bool)) {
	// The gateway sender may still be calling the fake (#800).
	b.mu.Lock()
	defer b.mu.Unlock()
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if v, err, ok := answer(r); ok {
			return v, err
		}
		return inner(r, target)
	}
}

// A freeze whose plugin could not be asked how it went is retried under the
// same key: the plugin answers the run it already made, and keeps its backup
// only while the machine is unchanged.
func TestRetriedFreezeKeepsItsBackupIdentity(t *testing.T) {
	p, b, seen := freezeSite(t)
	saved := pluginPatience
	pluginPatience = 20 * time.Millisecond
	t.Cleanup(func() { pluginPatience = saved })
	ids, blocked := []any{}, true
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] != "freeze" {
			return nil, nil, false
		}
		ids = append(ids, r["freeze_id"])
		*seen = append(*seen, "freeze")
		if blocked {
			return nil, errUnreachable, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	blocked = false
	if failure(r)["code"] != "backend_unavailable" || p.Store.Get("machines", "10100") == nil || frozenRow(p.Store, 10100) != nil {
		t.Fatalf("the first attempt did not leave the machine: %s", encoded(r))
	}
	assertOK(t, member(p, "operation_retry", D{"id": opOf(r)}))
	if len(ids) < 3 || ids[0] != ids[len(ids)-1] || ids[0] != opOf(r)+"-1" || frozenRow(p.Store, 10100) == nil {
		t.Fatalf("ids %v: a retry must ask after the same run", ids)
	}
}

// A retry of a run whose reply was lost asks the plugin first: a run that
// finished removed the machine, so it is recorded frozen even though the
// site's cap filled meanwhile, rather than refused with the VM gone.
func TestRetriedFreezeRecordsARunThatFinished(t *testing.T) {
	p, b, _ := freezeSite(t)
	saved := pluginPatience
	pluginPatience = 20 * time.Millisecond
	t.Cleanup(func() { pluginPatience = saved })
	blocked := true
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "freeze" && blocked {
			return nil, errUnreachable, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	if failure(r)["code"] != "backend_unavailable" {
		t.Fatalf("the first attempt did not wait: %s", encoded(r))
	}
	blocked = false
	p.Config.FrozenTotalGB = 0.001
	assertOK(t, member(p, "operation_retry", D{"id": opOf(r)}))
	if frozenRow(p.Store, 10100) == nil || p.Store.Get("machines", "10100") != nil {
		t.Fatal("the retry did not record the machine its run froze")
	}
}

// The same with the tenant's frozen_gb quota filled meanwhile: FreezeMachine
// skips Quota for a pending run, and quota_after must not refuse it either.
func TestRetriedFreezeRecordsARunThatFinishedOverTheTenantQuota(t *testing.T) {
	p, b, _ := freezeSite(t)
	saved := pluginPatience
	pluginPatience = 20 * time.Millisecond
	t.Cleanup(func() { pluginPatience = saved })
	blocked := true
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "freeze" && blocked {
			return nil, errUnreachable, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	if failure(r)["code"] != "backend_unavailable" {
		t.Fatalf("the first attempt did not wait: %s", encoded(r))
	}
	blocked = false
	p.Store.Exec(`UPDATE tenants SET quota='{"frozen_gb":1}' WHERE n=1`)
	assertOK(t, member(p, "operation_retry", D{"id": opOf(r)}))
	if frozenRow(p.Store, 10100) == nil || p.Store.Get("machines", "10100") != nil {
		t.Fatal("the retry did not record the machine its run froze")
	}
}

// A retry whose run the plugin has no record of (its start never arrived)
// checks the site's records again before it sends one: a cap that filled
// since the first attempt refuses it, and the next retry asks again.
func TestRetriedFreezeChecksTheRecordsWhenTheRunNeverArrived(t *testing.T) {
	p, b, seen := freezeSite(t)
	saved := pluginPatience
	pluginPatience = 20 * time.Millisecond
	t.Cleanup(func() { pluginPatience = saved })
	blocked, starts := true, 0
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] != "freeze" {
			return nil, nil, false
		}
		if r["call"] == "get" {
			return nil, errNoRecord, true
		}
		starts++
		if blocked {
			return nil, errUnreachable, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	blocked = false
	if failure(r)["code"] != "backend_unavailable" {
		t.Fatalf("the first attempt did not wait: %s", encoded(r))
	}
	before := starts
	p.Config.FrozenTotalGB = 0.001
	f := failure(member(p, "operation_retry", D{"id": opOf(r)}))
	if f["code"] != "quota_exceeded" || starts != before || frozenRow(p.Store, 10100) != nil || frozenOps(*seen, "action:delete") != 0 {
		t.Fatalf("the retry skipped the checks (starts %d, was %d): %v", starts, before, f)
	}
	if !pendingFreezeRun(p.Store.Get("operations", opOf(r)), "freeze_run") {
		t.Fatal("a refused retry dropped the run's key")
	}
	p.Config.FrozenTotalGB = 0
	assertOK(t, member(p, "operation_retry", D{"id": opOf(r)}))
	if starts != before+1 || frozenRow(p.Store, 10100) == nil {
		t.Fatalf("the last retry did not freeze the machine (starts %d, was %d)", starts, before)
	}
}

// A thaw retry whose run the plugin has no record of checks that the node
// it kept still takes new machines: a node drained meanwhile refuses it.
func TestRetriedThawChecksItsNodeWhenTheRunNeverArrived(t *testing.T) {
	p, b, _ := freezeSite(t)
	saved := pluginPatience
	pluginPatience = 20 * time.Millisecond
	t.Cleanup(func() { pluginPatience = saved })
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	blocked, starts := true, 0
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] != "thaw" || r["discard"] != nil {
			return nil, nil, false
		}
		if r["call"] == "get" {
			return nil, errNoRecord, true
		}
		starts++
		if blocked {
			return nil, errUnreachable, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_thaw", D{"machine": "box"})
	blocked = false
	if failure(r)["code"] != "backend_unavailable" || frozenRow(p.Store, 10100)["thaw_node"] != "carrel01" {
		t.Fatalf("the first attempt did not wait: %s", encoded(r))
	}
	before := starts
	p.Store.SitePut("node", "carrel01", D{"drained": true})
	f := failure(member(p, "operation_retry", D{"id": opOf(r)}))
	if f["code"] != "capacity_exhausted" || starts != before || frozenRow(p.Store, 10100) == nil || p.Store.Get("machines", "10100") != nil {
		t.Fatalf("the retry restored onto a drained node (starts %d, was %d): %v", starts, before, f)
	}
	p.Store.SitePut("node", "carrel01", D{"drained": false})
	assertOK(t, member(p, "operation_retry", D{"id": opOf(r)}))
	if p.Store.Get("machines", "10100") == nil || frozenRow(p.Store, 10100) != nil {
		t.Fatal("the last retry did not thaw the machine")
	}
}

// thawRetryOverQuota freezes box, lets its first thaw start go unanswered,
// and fills the tenant's vcpu quota. The frozen row loses thaw_reserved, as a
// row written before reservations, so the thaw delta still adds compute.
func thawRetryOverQuota(t *testing.T, get func() error) (p *Platform, op string, starts *int) {
	p, b, _ := freezeSite(t)
	saved := pluginPatience
	pluginPatience = 20 * time.Millisecond
	t.Cleanup(func() { pluginPatience = saved })
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	blocked, n := true, 0
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] != "thaw" || r["discard"] != nil {
			return nil, nil, false
		}
		if r["call"] == "get" {
			if err := get(); err != nil {
				return nil, err, true
			}
			return nil, nil, false
		}
		n++
		if blocked {
			return nil, errUnreachable, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_thaw", D{"machine": "box"})
	blocked = false
	if failure(r)["code"] != "backend_unavailable" {
		t.Fatalf("the first attempt did not wait: %s", encoded(r))
	}
	f := frozenRow(p.Store, 10100)
	delete(f, "thaw_reserved")
	putFrozen(p.Store, 1, f)
	p.Store.Exec(`UPDATE tenants SET quota='{"vcpu":0}' WHERE n=1`)
	return p, opOf(r), &n
}

// A thaw retry whose run restored the machine, with its reply lost, records
// the thaw even though the tenant's quota filled meanwhile.
func TestRetriedThawRecordsARunThatFinishedOverTheTenantQuota(t *testing.T) {
	p, op, _ := thawRetryOverQuota(t, func() error { return nil })
	assertOK(t, member(p, "operation_retry", D{"id": op}))
	if p.Store.Get("machines", "10100") == nil || frozenRow(p.Store, 10100) != nil {
		t.Fatal("the retry did not record the machine its run thawed")
	}
}

// A thaw retry whose run never arrived checks the tenant's quota before it
// sends a start, and keeps the key when refused.
func TestRetriedThawChecksTheQuotaWhenTheRunNeverArrived(t *testing.T) {
	p, op, starts := thawRetryOverQuota(t, func() error { return errNoRecord })
	before := *starts
	f := failure(member(p, "operation_retry", D{"id": op}))
	if f["code"] != "quota_exceeded" || *starts != before || frozenRow(p.Store, 10100) == nil {
		t.Fatalf("the retry skipped the quota (starts %d, was %d): %v", *starts, before, f)
	}
	if !pendingFreezeRun(p.Store.Get("operations", op), "thaw_run") || boolean(frozenRow(p.Store, 10100)["thaw_reserved"]) {
		t.Fatal("a refused retry dropped the run's key or reserved the compute")
	}
	p.Store.Exec("UPDATE tenants SET quota=? WHERE n=1", string(encoded(DefaultQuota)))
	assertOK(t, member(p, "operation_retry", D{"id": op}))
	if *starts != before+1 || p.Store.Get("machines", "10100") == nil || frozenRow(p.Store, 10100) != nil {
		t.Fatalf("the last retry did not thaw the machine (starts %d, was %d)", *starts, before)
	}
}

// A run the plugin reports failed left the machine as it was: the retry backs
// it up anew, under the next key.
func TestAFailedFreezeRunLeavesTheMachine(t *testing.T) {
	p, b, seen := freezeSite(t)
	ids, failed := []any{}, false
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] != "freeze" {
			return nil, nil, false
		}
		ids = append(ids, r["freeze_id"])
		if !failed {
			failed = true
			return nil, errors.New("the machine ran during the backup; the backup was removed"), true
		}
		return nil, nil, false
	})
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	if failure(r)["code"] != "plugin_failed" || p.Store.Get("machines", "10100") == nil || frozenRow(p.Store, 10100) != nil {
		t.Fatalf("a failed run did not leave the machine: %s", encoded(r))
	}
	if frozenOps(*seen, "action:delete") != 0 {
		t.Fatalf("the machine went: %v", *seen)
	}
	assertOK(t, member(p, "operation_retry", D{"id": opOf(r)}))
	if len(ids) != 2 || ids[0] != opOf(r)+"-1" || ids[1] != opOf(r)+"-2" || frozenRow(p.Store, 10100) == nil {
		t.Fatalf("ids %v: the retry must start a new run", ids)
	}
}

// A removal that failed after the backup leaves the backup as the machine's
// only whole copy: the machine row names it, so the sweep keeps it.
func TestABackupKeptAfterAFailedRemovalIsNamed(t *testing.T) {
	p, b, _ := freezeSite(t)
	var sweep D
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "backup_sweep" {
			sweep = r
			return D{"orphans": []string{}, "removed": []string{}}, nil, true
		}
		return nil, nil, false
	})
	// The plugin's answer to a run whose removal failed.
	p.Backend = keptBackend{b, D{"backup_kept": D{"volid": "pbs:backup/vm/10100/kept", "note": "carrel-freeze kept"}}}
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	m := p.Store.Get("machines", "10100")
	if failure(r)["code"] != "plugin_failed" || m == nil || obj(m["freeze_backup"])["volid"] != "pbs:backup/vm/10100/kept" {
		t.Fatalf("the kept backup is not named: %s %s", encoded(r), encoded(m))
	}
	run := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, run)
	awaitState(t, p, opOf(run), "succeeded")
	if !contains(arr(sweep["keep_volids"]), "pbs:backup/vm/10100/kept") {
		t.Fatalf("the sweep may remove it: %s", encoded(sweep))
	}
}

// keptBackend answers a freeze as the plugin does when the removal failed
// after the backup.
type keptBackend struct {
	*fakeBackend
	details D
}

func (k keptBackend) Call(ctx context.Context, r D, target string) (any, error) {
	if isFreezeJob(r) && r["operation"] == "freeze" {
		return D{"idempotency_key": r["idempotency_key"], "state": "failed", "done": true,
			"error": "the machine was not removed; the backup is kept", "error_details": string(encoded(k.details))}, nil
	}
	return k.fakeBackend.Call(ctx, r, target)
}

func TestFreezeAndThawLeaveTheWriterLockFree(t *testing.T) {
	p, b, _ := freezeSite(t)
	free := map[string]bool{}
	intercept(b, func(r D) (any, error, bool) {
		if op := str(r["op"]); op == "freeze" || op == "thaw" {
			locked := !p.writer.TryLock()
			if !locked {
				p.writer.Unlock()
			}
			free[op] = !locked
		}
		return nil, nil, false
	})
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	assertOK(t, member(p, "machine_thaw", D{"machine": "box"}))
	if !free["freeze"] || !free["thaw"] {
		t.Fatalf("the writer lock was held during a backup or a restore: %v", free)
	}
}

func TestInterruptedThawIsFinishedOnTheSameNode(t *testing.T) {
	p, b, seen := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	nodes, failed := []any{}, false
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "thaw" && r["discard"] == nil {
			nodes = append(nodes, obj(r["machine"])["node"])
			if !failed {
				failed = true
				return nil, errors.New("connection lost during the restore"), true
			}
		}
		return nil, nil, false
	})
	r := member(p, "machine_thaw", D{"machine": "box"})
	f := frozenRow(p.Store, 10100)
	if failure(r)["code"] == nil || f == nil || f["thaw_node"] == nil || p.Store.Get("machines", "10100") != nil {
		t.Fatalf("an interrupted thaw must keep the frozen row and say where it restores: %s", encoded(r))
	}
	if frozenOps(*seen, "backup_remove") != 0 {
		t.Fatal("the backup went before the machine was recorded")
	}
	assertOK(t, member(p, "operation_retry", D{"id": opOf(r)}))
	if len(nodes) != 2 || nodes[0] != nodes[1] || p.Store.Get("machines", "10100") == nil || frozenRow(p.Store, 10100) != nil {
		t.Fatalf("nodes %v", nodes)
	}
}

// A thaw that was begun holds its compute: another create cannot take it,
// and the retry does not fail its own quota check.
func TestBegunThawReservesItsQuotaAcrossRetries(t *testing.T) {
	p, b, _ := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	// Room for exactly the one machine.
	p.Store.Exec(`UPDATE tenants SET quota='{"vcpu":2,"memory_mb":32768,"disk_gb":200,"machines":8,"ips":8,"frozen_gb":200}' WHERE n=1`)
	failed := false
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "thaw" && r["discard"] == nil && !failed {
			failed = true
			return nil, errors.New("connection lost during the restore"), true
		}
		return nil, nil, false
	})
	r := member(p, "machine_thaw", D{"machine": "box"})
	f := frozenRow(p.Store, 10100)
	if failure(r)["code"] == nil || f == nil || f["thaw_reserved"] != true {
		t.Fatalf("a begun thaw must keep a reservation on the frozen row: %s", encoded(r))
	}
	used := obj(obj(member(p, "quota_get", D{})["quota"])["used"])
	if num(used["vcpu"]) != 2 || num(used["machines"]) != 1 {
		t.Fatalf("the reserved compute is not counted: %s", encoded(used))
	}
	other := member(p, "machine_create", D{"name": "other", "cpu": 1, "dry_run": true})
	if failure(other)["code"] != "quota_exceeded" && obj(other["error"])["code"] != "quota_exceeded" {
		t.Fatalf("another create took the reserved compute: %s", encoded(other))
	}
	assertOK(t, member(p, "operation_retry", D{"id": opOf(r)}))
	if p.Store.Get("machines", "10100") == nil || frozenRow(p.Store, 10100) != nil {
		t.Fatal("the retry did not finish the thaw")
	}
	used = obj(obj(member(p, "quota_get", D{})["quota"])["used"])
	if num(used["vcpu"]) != 2 || num(used["machines"]) != 1 {
		t.Fatalf("the reservation was not released into the live row: %s", encoded(used))
	}
}

// A backup the plugin could not remove after a thaw stays named on the
// recorded machine, and is removed by a retry.
func TestBackupOfAThawedMachineGoesOnlyAfterItIsRecorded(t *testing.T) {
	p, b, seen := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	failed, recorded := false, []bool{}
	intercept(b, func(r D) (any, error, bool) {
		switch r["op"] {
		case "thaw":
			*seen = append(*seen, "thaw")
			return D{"thaw_backup": D{"volid": "pbs:backup/vm/10100/2026-10-26T00:00:00Z", "note": "carrel-freeze test"}}, nil, true
		case "backup_remove":
			recorded = append(recorded, p.Store.Get("machines", "10100") != nil && frozenRow(p.Store, 10100) == nil)
			if !failed {
				failed = true
				return nil, errors.New("pbs unreachable"), true
			}
		}
		return nil, nil, false
	})
	r := member(p, "machine_thaw", D{"machine": "box"})
	if failure(r)["code"] == nil || p.Store.Get("machines", "10100") == nil {
		t.Fatalf("the restored machine must stay when only the cleanup failed: %s", encoded(r))
	}
	if listed := dicts(member(p, "machine_list", D{})["machines"]); len(listed) != 1 || listed[0]["state"] != "stopped" || listed[0]["thaw_backup"] != nil {
		t.Fatal(encoded(listed))
	}
	kept := obj(p.Store.Get("machines", "10100")["thaw_backup"])
	if kept["volid"] != "pbs:backup/vm/10100/2026-10-26T00:00:00Z" || kept["note"] != "carrel-freeze test" || frozenRow(p.Store, 10100) != nil {
		t.Fatalf("a failed removal must leave thaw_backup on the live row and no frozen row: %v", kept)
	}
	assertOK(t, member(p, "operation_retry", D{"id": opOf(r)}))
	if frozenOps(*seen, "thaw") != 1 || len(recorded) != 2 || !recorded[0] || !recorded[1] || p.Store.Get("machines", "10100")["thaw_backup"] != nil {
		t.Fatalf("recorded %v, %v", recorded, *seen)
	}
}

func TestDeletingAfterAPartialThawDiscardsWhatItRestored(t *testing.T) {
	p, b, seen := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	order := []string{}
	intercept(b, func(r D) (any, error, bool) {
		switch {
		case r["op"] == "thaw" && r["discard"] == nil:
			return nil, errors.New("killed during the restore"), true
		case r["op"] == "thaw":
			order = append(order, "discard")
		case r["op"] == "backup_remove":
			order = append(order, "backup_remove")
		}
		return nil, nil, false
	})
	if failure(member(p, "machine_thaw", D{"machine": "box"}))["code"] == nil {
		t.Fatal("the thaw did not fail")
	}
	assertOK(t, member(p, "machine_delete", D{"machine": "box", "confirm": "box"}))
	if strings.Join(order, ",") != "discard,backup_remove" || frozenRow(p.Store, 10100) != nil {
		t.Fatalf("%v %v", order, *seen)
	}
}

func opOf(r D) string { return str(obj(r["operation"])["id"]) }

func TestPowerDuringAFreezeIsHeldUntilTheMachineIsGone(t *testing.T) {
	p, b, seen := freezeSite(t)
	var started string
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "freeze" {
			// A member starts the machine while the backup is being made.
			started = opOf(member(p, "machine_power", D{"machine": "box", "action": "start", "wait_seconds": 0}))
			time.Sleep(300 * time.Millisecond)
		}
		return nil, nil, false
	})
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	if frozenOps(*seen, "action:start") != 0 {
		t.Fatalf("the machine started while it was being frozen: %v", *seen)
	}
	awaitState(t, p, started, "failed")
	if frozenOps(*seen, "action:start") != 0 || frozenRow(p.Store, 10100) == nil {
		t.Fatalf("%v", *seen)
	}
}

// A freeze whose plugin answer was lost after the plugin removed the machine
// must finish on recovery or retry, under the same run, without touching the
// backup.
func TestAFreezeStoppedAfterItsRowIsWrittenKeepsTheBackup(t *testing.T) {
	for _, how := range []string{"recover", "retry"} {
		t.Run(how, func(t *testing.T) {
			p, b, seen := freezeSite(t)
			saved := pluginPatience
			pluginPatience = 20 * time.Millisecond
			t.Cleanup(func() { pluginPatience = saved })
			blocked := true
			intercept(b, func(r D) (any, error, bool) {
				if r["op"] == "freeze" && blocked {
					return nil, errUnreachable, true
				}
				return nil, nil, false
			})
			r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
			blocked = false
			id := opOf(r)
			if failure(r)["code"] == nil || frozenRow(p.Store, 10100) != nil || p.Store.Get("machines", "10100") == nil {
				t.Fatalf("setup: %s", encoded(r))
			}
			if how == "recover" {
				op := p.Store.Get("operations", id)
				op["state"], op["phase"] = "running", "waiting_for_guest"
				op["prepared_result"] = D{"machine": D{"name": "box", "state": "freezing"}}
				p.Operations.Save(op)
				p.Operations.Recover()
				awaitState(t, p, id, "succeeded")
			} else {
				assertOK(t, member(p, "operation_retry", D{"id": id}))
			}
			if frozenOps(*seen, "backup_remove") != 0 || frozenRow(p.Store, 10100) == nil || p.Store.Get("machines", "10100") != nil {
				t.Fatalf("the backup or the row was lost: %v", *seen)
			}
		})
	}
}

func TestDeletingAThawedMachineWhoseBackupRemainedRemovesTheBackup(t *testing.T) {
	p, b, seen := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	failed := false
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "backup_remove" && !failed {
			failed = true
			return nil, errors.New("pbs unreachable"), true
		}
		return nil, nil, false
	})
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "thaw" {
			return D{"thaw_backup": D{"volid": "pbs:backup/vm/10100/2026-10-26T00:00:00Z", "note": "carrel-freeze test"}}, nil, true
		}
		return nil, nil, false
	})
	if failure(member(p, "machine_thaw", D{"machine": "box"}))["code"] == nil {
		t.Fatal("the cleanup did not fail")
	}
	before := frozenOps(*seen, "backup_remove")
	assertOK(t, member(p, "machine_delete", D{"machine": "box", "confirm": "box"}))
	if frozenOps(*seen, "backup_remove") != before+1 || p.Store.Get("machines", "10100") != nil {
		t.Fatalf("the backup stayed: %v", *seen)
	}
}

// A reconcile that fails after the VM is gone must not leave the record in
// "deleting", where it keeps counting against admission and quota (#298).
func TestDeleteRemovesTheRecordWhenReconcileFails(t *testing.T) {
	p, b, _ := freezeSite(t)
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "reconcile" {
			// The shape SSHBackend.Call returns for a node that does not answer.
			return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "message": "node unreachable", "recovery": "retry_infrastructure"}}}, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_delete", D{"machine": "box", "confirm": "box"})
	assertOK(t, r)
	if op := obj(r["operation"]); op["state"] != "succeeded" || op["error"] != nil {
		t.Fatalf("a tolerated reconcile failure failed the delete: %s", encoded(r))
	}
	if p.Store.Get("machines", "10100") != nil {
		t.Fatal("the record stayed after the reconcile failed")
	}
}

// forgetMachine runs before the post-delete reconcile, so a failing reconcile
// must not leave ports, domains, peers, a VIP holder or a public IP binding
// behind (#309).
func TestDeleteForgetsWhatHangsOffTheMachineWhenReconcileFails(t *testing.T) {
	p, b, _ := freezeSite(t)
	st := p.Store
	st.Put("ports", "g1", 1, D{"id": "g1", "tenant_n": 1, "vmid": 10100, "ip": "10.200.1.10", "port": 80, "public_port": 20080, "proto": "tcp"})
	st.Put("ports", "g2", 1, D{"id": "g2", "tenant_n": 1, "vmid": 10200, "ip": "10.200.1.11", "port": 80, "public_port": 20081, "proto": "tcp"})
	st.Put("domains", "d1", 1, D{"id": "d1", "tenant_n": 1, "vmid": 10100, "sub": "web", "slug": "alice", "name": "web.alice.winlab.tw", "target_port": 8080, "state": "ready", "ready_at": 1})
	st.Put("domains", "d2", 1, D{"id": "d2", "tenant_n": 1, "vmid": 10200, "sub": "other", "slug": "alice", "name": "other.alice.winlab.tw", "target_port": 8080, "state": "ready", "ready_at": 1})
	st.Put("peers", "p1", 1, D{"id": "p1", "tenant_n": 1, "source": "10.200.1.20/32", "target": "10.200.1.10", "port": 22, "proto": "tcp"})
	st.Put("peers", "p2", 1, D{"id": "p2", "tenant_n": 1, "source": "10.200.1.10/32", "target": "10.200.1.20", "port": 22, "proto": "tcp"})
	st.Put("peers", "p3", 1, D{"id": "p3", "tenant_n": 1, "source": "10.200.1.30/32", "target": "10.200.1.20", "port": 22, "proto": "tcp"})
	st.Put("vips", "v1", 1, D{"id": "v1", "tenant_n": 1, "name": "api", "address": "10.200.9.1", "vmids": []int{10100, 10200}})
	st.Put("public_ips", "ip1", 1, D{"id": "ip1", "address": "140.113.1.1", "tenant_n": 1, "vmid": 10100, "ports": []string{"80/tcp"}, "bound_at": 5})
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "reconcile" {
			return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "message": "node unreachable", "recovery": "retry_infrastructure"}}}, true
		}
		return nil, nil, false
	})
	assertOK(t, member(p, "machine_delete", D{"machine": "box", "confirm": "box"}))
	if p.Store.Get("machines", "10100") != nil {
		t.Fatal("the record stayed after the reconcile failed")
	}
	for _, g := range [][2]string{{"ports", "g1"}, {"domains", "d1"}, {"peers", "p1"}, {"peers", "p2"}} {
		if st.Get(g[0], g[1]) != nil {
			t.Fatalf("%s %s of the deleted machine stayed", g[0], g[1])
		}
	}
	for _, g := range [][2]string{{"ports", "g2"}, {"domains", "d2"}, {"peers", "p3"}} {
		if st.Get(g[0], g[1]) == nil {
			t.Fatalf("%s %s of another machine was removed", g[0], g[1])
		}
	}
	vip := st.Get("vips", "v1")
	if vip == nil {
		t.Fatal("the VIP address was released")
	}
	if holders := arr(obj(vip)["vmids"]); len(holders) != 1 || integer(holders[0]) != 10200 {
		t.Fatalf("the deleted machine still holds the VIP: %v", holders)
	}
	ip := obj(st.Get("public_ips", "ip1"))
	if ip == nil || integer(ip["vmid"]) != 0 || ip["ports"] != nil || num(ip["bound_at"]) != 0 {
		t.Fatalf("the public IP stayed bound or was released: %v", ip)
	}
}

// The first node reconciles, then the gateway step fails: the delete still
// succeeds and the record is gone, since the next reconcile pass catches up.
func TestDeleteRemovesTheRecordWhenOnlyTheGatewayFails(t *testing.T) {
	p, b, _ := freezeSite(t)
	fastGatewayRetries(t)
	var mu sync.Mutex
	reconciled, gatewayTried := 0, 0
	intercept(b, func(r D) (any, error, bool) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r["op"] == "reconcile":
			reconciled++
		case r["op"] == "sync":
			gatewayTried++
			return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "message": "gateway unreachable", "recovery": "retry_infrastructure"}}}, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_delete", D{"machine": "box", "confirm": "box"})
	assertOK(t, r)
	if op := obj(r["operation"]); op["state"] != "succeeded" || op["error"] != nil {
		t.Fatalf("a tolerated gateway failure failed the delete: %s", encoded(r))
	}
	settleGateway(t, p)
	mu.Lock()
	defer mu.Unlock()
	if reconciled == 0 || gatewayTried == 0 {
		t.Fatalf("setup: the node reconciled %d times and the gateway was tried %d times", reconciled, gatewayTried)
	}
	if p.Store.Get("machines", "10100") != nil {
		t.Fatal("the record stayed after the gateway step failed")
	}
}

// A reconcile that panics with something other than a Failure is a bug: the
// record is still removed, and the panic is not hidden behind a success.
func TestDeleteSurfacesANonFailureReconcilePanic(t *testing.T) {
	p, b, _ := freezeSite(t)
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "reconcile" {
			panic("reconcile bug")
		}
		return nil, nil, false
	})
	r := member(p, "machine_delete", D{"machine": "box", "confirm": "box"})
	if failure(r)["code"] != "internal" || !strings.Contains(str(failure(r)["message"]), "machine was deleted") {
		t.Fatalf("the bug was hidden or described as a retained allocation: %v", r)
	}
	if op := obj(r["operation"]); op["state"] != "failed" || op["resource_changes"] != true {
		t.Fatalf("the operation does not record the delete: %s", encoded(r))
	}
	if p.Store.Get("machines", "10100") != nil {
		t.Fatal("the record stayed after the reconcile panicked")
	}
}

// A delete of a machine whose thaw is restoring it waits for the thaw
// (CheckBusy), so the restore is never cut off under it (#192, item 1).
func TestDeleteWaitsForAThawInProgress(t *testing.T) {
	p, b, seen := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	var deleted D
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "thaw" && r["discard"] == nil {
			deleted = member(p, "machine_delete", D{"machine": "box", "confirm": "box", "wait_seconds": 0})
			time.Sleep(300 * time.Millisecond)
		}
		return nil, nil, false
	})
	assertOK(t, member(p, "machine_thaw", D{"machine": "box"}))
	assertOK(t, deleted)
	if frozenOps(*seen, "thaw") != 1 {
		t.Fatalf("a discard ran under the thaw: %v", *seen)
	}
	awaitState(t, p, opOf(deleted), "succeeded")
	if p.Store.Get("machines", "10100") != nil || frozenRow(p.Store, 10100) != nil {
		t.Fatal("the machine survived its delete")
	}
}

// A resize during a freeze waits for the freeze and then finds no live
// machine, so the frozen row keeps the size the backup holds (#192, item 2).
func TestResizeDuringAFreezeIsHeld(t *testing.T) {
	p, b, seen := freezeSite(t)
	var resized D
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "freeze" {
			resized = member(p, "machine_resize", D{"machine": "box", "disk_gb": 40, "wait_seconds": 0})
			time.Sleep(300 * time.Millisecond)
		}
		return nil, nil, false
	})
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	if frozenOps(*seen, "action:resize") != 0 {
		t.Fatalf("the machine was resized while frozen: %v", *seen)
	}
	awaitState(t, p, opOf(resized), "failed")
	if f := frozenRow(p.Store, 10100); f == nil || num(f["disk_gb"]) == 40 {
		t.Fatalf("frozen row: %s", encoded(f))
	}
}

func TestFreezeRespectsTheSiteWideCap(t *testing.T) {
	p, _, _ := freezeSite(t)
	p.Config.FrozenTotalGB = 5
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	if failure(r)["code"] != "quota_exceeded" {
		t.Fatalf("freeze over the cap: %s", encoded(r))
	}
	p.Config.FrozenTotalGB = 100
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
}

// reconcile_run sweeps freeze backups that no record names, and names the
// ones that must stay (#192).
func TestReconcileRunSweepsOrphanedBackups(t *testing.T) {
	p, b, _ := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	var sweep D
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "backup_sweep" {
			sweep = r
			return D{"orphans": []string{"pbs:backup/vm/10200/old"}, "removed": []string{"pbs:backup/vm/10200/old"}}, nil, true
		}
		return nil, nil, false
	})
	r := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, r)
	result := obj(awaitState(t, p, opOf(r), "succeeded")["result"])
	if sweep == nil || !contains(arr(sweep["keep"]), "carrel-freeze test") || !contains(arr(sweep["keep_volids"]), "pbs:backup/vm/10100/2026-10-26T00:00:00Z") || len(arr(obj(result["backups_swept"])["removed"])) != 1 {
		t.Fatalf("sweep %s result %s", encoded(sweep), encoded(result))
	}
}

// A backup server that does not answer the sweep does not fail the
// reconcile that ran before it (#192 review).
func TestReconcileRunSurvivesASweepFailure(t *testing.T) {
	p, b, _ := freezeSite(t)
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "backup_sweep" {
			return nil, errors.New("pbs unreachable"), true
		}
		return nil, nil, false
	})
	r := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, r)
	result := obj(awaitState(t, p, opOf(r), "succeeded")["result"])
	if result["result"] == nil || obj(result["backups_swept"])["error"] == nil {
		t.Fatalf("result %s", encoded(result))
	}
}

// A frozen machine keeps its domains. Until the thaw each name answers 503 at
// the gateway as a route of its own: it must not fall to the tenant's
// catch-all, and a route with no machine failed every tenant's configuration.
func TestFrozenMachinesDomainsAnswer503UntilTheThaw(t *testing.T) {
	state, _ := gatewayState(t)
	state["machines"] = append(state["machines"].([]any), D{"vmid": 10301, "tenant_n": 3, "name": "other", "ip": "10.200.3.11"})
	state["domains"] = []any{
		D{"id": "7", "tenant_n": 3, "vmid": 10300, "sub": "book", "name": "book.zyx1121.winlab.tw", "target_port": 3000, "state": "ready"},
		D{"id": "8", "tenant_n": 3, "vmid": 10301, "sub": "*", "name": "*.zyx1121.winlab.tw", "target_port": 8080, "state": "ready"},
	}
	render := func() string {
		caddy, _, _ := gatewayConfig(state, "", nil, dicts(state["certificates"]))
		return caddy
	}
	book := func(caddy string) string {
		i := strings.Index(caddy, "host book.zyx1121.winlab.tw")
		if i < 0 {
			t.Fatalf("no route for the name:\n%s", caddy)
		}
		return caddy[i:][:strings.Index(caddy[i:], " }")]
	}
	if b := book(render()); !strings.Contains(b, "reverse_proxy 10.200.3.10:3000") {
		t.Fatal(b)
	}
	// Frozen: the machine row is gone, the frozen row and the domain stay.
	present := state["machines"]
	state["machines"] = []any{D{"vmid": 10301, "tenant_n": 3, "name": "other", "ip": "10.200.3.11"}}
	state["frozen"] = []any{D{"vmid": 10300, "tenant_n": 3, "name": "book"}}
	caddy := render()
	if b := book(caddy); !strings.Contains(b, "respond 503") || strings.Contains(b, "reverse_proxy") {
		t.Fatalf("a frozen machine's name is not parked: %s", b)
	}
	if !strings.Contains(caddy, "reverse_proxy 10.200.3.11:8080") {
		t.Fatal("the catch-all of a present machine is gone")
	}
	refused := func(change func()) (yes bool) {
		defer func() { yes = recover() != nil }()
		change()
		render()
		return
	}
	// A machine frozen by another tenant parks nobody else's name.
	if !refused(func() { state["frozen"] = []any{D{"vmid": 10300, "tenant_n": 4, "name": "book"}} }) {
		t.Fatal("a name was parked on another tenant's frozen machine")
	}
	// A machine that is neither present nor frozen is still an error.
	if !refused(func() { state["frozen"] = []any{} }) {
		t.Fatal("a route with no machine passed")
	}
	// Thawed: the route is back.
	state["machines"], state["frozen"] = present, []any{}
	if b := book(render()); !strings.Contains(b, "reverse_proxy 10.200.3.10:3000") {
		t.Fatalf("the route did not come back with the machine: %s", b)
	}
}

// While the machine is being frozen it is "deleting", and the desired state
// leaves its domains out; the gateway still gets them, so the name answers 503
// in the very configuration the freeze sends.
func TestFreezeKeepsTheDomainForTheGateway(t *testing.T) {
	p, _, _ := freezeSite(t)
	slug := str(p.Store.Tenants()[0]["slug"])
	p.Store.Put("domains", "d1", 1, D{"id": "d1", "tenant_n": 1, "vmid": 10100, "sub": "web", "name": "web." + slug + ".winlab.tw", "state": "ready", "target_port": 80})
	p.Store.Put("domains", "d2", 1, D{"id": "d2", "tenant_n": 1, "vmid": 10100, "sub": "old", "name": "old." + slug + ".winlab.tw", "state": "deleting", "target_port": 80})
	// As FinishFreeze leaves the records just before it reconciles.
	m := p.Store.Get("machines", "10100")
	putFrozen(p.Store, 1, merge(m, D{"state": "frozen"}))
	m["state"] = "deleting"
	p.Store.Put("machines", 10100, 1, m)
	if len(dicts(p.Store.Desired()["domains"])) != 0 {
		t.Fatal("the desired state keeps the domains of a machine that is going")
	}
	kept := withFrozenDomains(dicts(p.Store.Desired()["domains"]), p.Store.Objects("domains"), frozenRows(p.Store))
	if len(kept) != 1 || kept[0]["id"] != "d1" {
		t.Fatalf("the gateway gets %s", encoded(kept))
	}
	// A domain of another tenant on the same VMID, or one already listed, is not added.
	other := withFrozenDomains(kept, []D{{"id": "d1", "tenant_n": 1, "vmid": 10100}, {"id": "d9", "tenant_n": 2, "vmid": 10100, "state": "ready"}}, frozenRows(p.Store))
	if len(other) != 1 {
		t.Fatalf("added %s", encoded(other))
	}
	view := D{"tenants": p.Store.Tenants(), "machines": []any{}, "domains": kept, "frozen": frozenRows(p.Store)}
	crt, key := testPair(t, "*."+slug+".winlab.tw")
	caddy, _, _ := gatewayConfig(view, "", nil, []D{{"slug": slug, "fullchain": string(crt), "privkey": string(key)}})
	if !strings.Contains(caddy, "host web."+slug+".winlab.tw") || !strings.Contains(caddy, "respond 503") {
		t.Fatalf("the name is not parked during the freeze:\n%s", caddy)
	}
}

// reconcile_run removes a record stuck in "deleting" whose VM is gone, and
// keeps one whose VM is still on the node (#294).
func TestReconcileRunRemovesDeletingRecordOfGoneVM(t *testing.T) {
	p, b, _ := freezeSite(t)
	for _, m := range []D{seedMachine(p, "gone", 10201), seedMachine(p, "alive", 10202)} {
		m["state"] = "deleting"
		p.Store.Put("machines", m["vmid"], 1, m)
	}
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "inventory" {
			inventory := baseInventory()
			inventory["resources"] = []D{{"type": "qemu", "vmid": 10202, "node": "carrel01", "status": "stopped"}}
			return inventory, nil, true
		}
		if r["op"] == "vmids_present" {
			return []any{}, nil, true
		}
		return nil, nil, false
	})
	r := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, r)
	result := obj(awaitState(t, p, opOf(r), "succeeded")["result"])
	if len(arr(result["deleted_records_removed"])) != 1 || p.Store.Get("machines", "10201") != nil || p.Store.Get("machines", "10202") == nil {
		t.Fatalf("result %s", encoded(result))
	}
}

// A deleting record whose VM is listed on another node stays: the inventory is
// cluster-wide, and absent from its own node is not absent (#299).
func TestReconcileRunKeepsDeletingRecordOfVMOnAnotherNode(t *testing.T) {
	p, b, _ := freezeSite(t)
	m := seedMachine(p, "moved", 10203)
	m["state"] = "deleting"
	p.Store.Put("machines", m["vmid"], 1, m)
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "inventory" {
			inventory := baseInventory()
			inventory["resources"] = []D{{"type": "qemu", "vmid": 10203, "node": "carrel02", "status": "stopped"}}
			return inventory, nil, true
		}
		return nil, nil, false
	})
	r := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, r)
	result := obj(awaitState(t, p, opOf(r), "succeeded")["result"])
	if len(arr(result["deleted_records_removed"])) != 0 || p.Store.Get("machines", "10203") == nil {
		t.Fatalf("result %s", encoded(result))
	}
}

// A guest hidden from /cluster/resources by a per-VM ACL is still confirmed
// present by the node's config files, so its record stays (#305).
func TestReconcileRunKeepsDeletingRecordOfGuestHiddenByACL(t *testing.T) {
	p, b, _ := freezeSite(t)
	for _, m := range []D{seedMachine(p, "hidden", 10204), seedMachine(p, "gone", 10205)} {
		m["state"] = "deleting"
		p.Store.Put("machines", m["vmid"], 1, m)
	}
	intercept(b, func(r D) (any, error, bool) {
		switch r["op"] {
		case "inventory":
			return baseInventory(), nil, true
		case "vmids_present":
			return []any{10204}, nil, true
		}
		return nil, nil, false
	})
	r := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, r)
	result := obj(awaitState(t, p, opOf(r), "succeeded")["result"])
	if len(arr(result["deleted_records_removed"])) != 1 || p.Store.Get("machines", "10204") == nil || p.Store.Get("machines", "10205") != nil {
		t.Fatalf("result %s", encoded(result))
	}
}

// A failed or malformed confirmation keeps the deleting record: only a list of
// requested VMIDs can confirm anything (#308).
func TestReconcileRunKeepsDeletingRecordWhenConfirmationFails(t *testing.T) {
	replies := map[string]func() (any, error){
		"error":       func() (any, error) { return nil, errors.New("pmxcfs unreadable") },
		"missing":     func() (any, error) { return nil, nil },
		"not a list":  func() (any, error) { return D{"present": []any{}}, nil },
		"unrequested": func() (any, error) { return []any{99999}, nil },
		"non-integer": func() (any, error) { return []any{"10205"}, nil },
	}
	for name, reply := range replies {
		t.Run(name, func(t *testing.T) {
			p, b, _ := freezeSite(t)
			m := seedMachine(p, "gone", 10205)
			m["state"] = "deleting"
			p.Store.Put("machines", m["vmid"], 1, m)
			intercept(b, func(r D) (any, error, bool) {
				switch r["op"] {
				case "inventory":
					return baseInventory(), nil, true
				case "vmids_present":
					v, err := reply()
					return v, err, true
				}
				return nil, nil, false
			})
			r := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
			assertOK(t, r)
			result := obj(awaitState(t, p, opOf(r), "succeeded")["result"])
			if len(arr(result["deleted_records_removed"])) != 0 || p.Store.Get("machines", "10205") == nil {
				t.Fatalf("result %s", encoded(result))
			}
		})
	}
}

// Another tenant's unreadable certificate is an infrastructure failure of
// the post-delete reconcile: the delete still succeeds, and nothing of that
// tenant reaches the caller (#316, #320).
func TestDeleteToleratesAnotherTenantsUnreadableCertificate(t *testing.T) {
	for _, file := range []string{"fullchain.pem", "privkey.pem"} {
		t.Run(file, func(t *testing.T) {
			p, _, _ := freezeSite(t)
			p.Config.CertificateDir = t.TempDir()
			carol := integer(p.Store.Register("user:carol", "carolzzz")["n"])
			tenant := strconv.Itoa(carol)
			crt, key := testPair(t, "*.carolzzz.winlab.tw")
			p.execution(context.Background()).storeCertificate("carolzzz", crt, key)
			p.Store.Put("certificates", tenant, carol, D{"id": tenant, "tenant_n": carol, "slug": "carolzzz"})
			other := seedMachine(p, "carolbox", 10900)
			other["tenant_n"] = carol
			p.Store.Put("machines", other["vmid"], carol, other)
			p.Store.Put("domains", "900", carol, D{"id": "900", "vmid": 10900, "tenant_n": carol, "sub": "app", "name": "app.carolzzz.winlab.tw", "target_port": 3000, "state": "ready"})
			fullchain, privkey, ok := p.execution(context.Background()).livePair("carolzzz")
			if !ok {
				t.Fatal("setup: no live pair")
			}
			must(os.Remove(map[string]string{"fullchain.pem": fullchain, "privkey.pem": privkey}[file]))

			r := member(p, "machine_delete", D{"machine": "box", "confirm": "box"})
			assertOK(t, r)
			if op := obj(r["operation"]); op["state"] != "succeeded" || op["error"] != nil {
				t.Fatalf("the other tenant's certificate failed the delete: %s", encoded(r))
			}
			if p.Store.Get("machines", "10100") != nil {
				t.Fatal("the record stayed after the reconcile failed")
			}
			warnings := arr(obj(obj(r["operation"])["result"])["warnings"])
			if len(warnings) != 1 || obj(warnings[0])["code"] != "reconcile_failed" {
				t.Fatalf("no reconcile_failed warning: %s", encoded(r))
			}
			if p.Store.Get("machines", "10900") == nil || p.Store.Get("domains", "900") == nil {
				t.Fatal("the other tenant's records were touched")
			}
			for _, leak := range []string{"carolzzz", "app.carolzzz", "privkey.pem", "fullchain.pem", p.Config.CertificateDir} {
				if strings.Contains(string(encoded(r)), leak) {
					t.Fatalf("the result names %q of another tenant: %s", leak, encoded(r))
				}
			}
		})
	}
}

// A reconcile that fails after a delete leaves nothing behind: the next normal
// reconcile sends the nodes and the gateway nothing for the old VMID or its
// address (#312).
func TestReconcileAfterAFailedDeleteReconcileLeavesNothingForTheOldMachine(t *testing.T) {
	p, b, _ := freezeSite(t)
	failing := true
	intercept(b, func(r D) (any, error, bool) {
		if failing && r["op"] == "reconcile" {
			return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "message": "node unreachable", "recovery": "retry_infrastructure"}}}, true
		}
		return nil, nil, false
	})
	p.Store.Put("domains", "100", 1, D{"id": "100", "vmid": 10100, "tenant_n": 1, "sub": "boxapp", "name": "boxapp.alice.winlab.tw", "target": "10.200.1.10", "target_port": 3000, "state": "ready"})
	p.Store.Put("ports", "bp", 1, D{"id": "bp", "vmid": 10100, "public_port": 8080, "proto": "tcp", "port": 8080, "ip": "10.200.1.10", "tenant_n": 1})
	assertOK(t, member(p, "machine_delete", D{"machine": "box", "confirm": "box"}))
	if p.Store.Get("machines", "10100") != nil {
		t.Fatal("setup: the record stayed after the reconcile failed")
	}

	failing = false
	b.mu.Lock()
	b.calls = nil
	b.mu.Unlock()
	p.execution(context.Background()).Reconcile()
	settleGateway(t, p)

	b.mu.Lock()
	defer b.mu.Unlock()
	sent := 0
	for _, r := range b.calls {
		if r["op"] != "reconcile" && r["op"] != "sync" {
			continue
		}
		sent++
		text := string(encoded(r))
		for _, old := range []string{"10100", "10.200.1.10", "boxapp.alice.winlab.tw"} {
			if strings.Contains(text, old) {
				t.Fatalf("%s still names %q of the deleted machine: %s", r["op"], old, text)
			}
		}
	}
	if sent < 2 {
		t.Fatalf("expected a node and a gateway request, saw %d", sent)
	}
}

// A freeze whose VM is gone but whose follow-up reconcile fails must not
// leave the machine record in "deleting": the sweep skips a record beside a
// frozen row, so it would hold its reservation until a retry (#298).
func TestFreezeRemovesTheRecordWhenReconcileFails(t *testing.T) {
	p, b, _ := freezeSite(t)
	deleted := false
	intercept(b, func(r D) (any, error, bool) {
		// The plugin removes the machine in its run.
		if r["op"] == "freeze" {
			deleted = true
		}
		if r["op"] == "reconcile" && deleted {
			return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "message": "node unreachable", "recovery": "retry_infrastructure"}}}, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	assertOK(t, r)
	if op := obj(r["operation"]); op["state"] != "succeeded" {
		t.Fatalf("a tolerated reconcile failure failed the freeze: %s", encoded(r))
	}
	if !deleted || p.Store.Get("machines", "10100") != nil || frozenRow(p.Store, 10100) == nil {
		t.Fatal("the machine record stayed, or the frozen row is missing")
	}
}

// The freeze plugin's Describe passes the check an agent and the hub run on
// every plugin report: a name the check refuses would leave the plugin
// unsupported on every node.
func TestTheFreezePluginPassesTheAgentCheck(t *testing.T) {
	if msg := CheckPlugins([]PluginInfo{freezePluginInfo()}); msg != "" {
		t.Fatal(msg)
	}
}

// A frozen machine's delete holds the writer while the plugin removes the
// backup: a run that reports progress must not take the writer again.
func TestDeletingAFrozenMachineWhoseRemovalTakesAWhile(t *testing.T) {
	p, _, _ := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	shimRunning = true
	t.Cleanup(func() { shimRunning = false })
	r := member(p, "machine_delete", D{"machine": "box", "confirm": "box", "wait_seconds": 0})
	awaitStateWithin(t, p, opOf(r), "succeeded", 10*time.Second)
	if frozenRow(p.Store, 10100) != nil {
		t.Fatal("the frozen machine stayed")
	}
}

// A refreeze after a run that kept its backup keeps naming that backup: it
// may hold a disk the new one lacks. A machine's run keys outlive their
// operations.
func TestARefreezeKeepsTheBackupAnEarlierRunKept(t *testing.T) {
	p, b, _ := freezeSite(t)
	m := p.Store.Get("machines", "10100")
	m["freeze_backup"] = D{"volid": "pbs:backup/vm/10100/kept", "note": "carrel-freeze test kept"}
	m["freeze_runs"] = []any{"pruned-1"}
	p.Store.Put("machines", 10100, 1, m)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	f := frozenRow(p.Store, 10100)
	if obj(f["freeze_backup"])["volid"] != "pbs:backup/vm/10100/kept" || f["freeze_runs"] != nil {
		t.Fatalf("record %s", encoded(f))
	}
	var sweep D
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "backup_sweep" {
			sweep = r
			return D{"orphans": []string{}, "removed": []string{}}, nil, true
		}
		return nil, nil, false
	})
	run := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	assertOK(t, run)
	awaitState(t, p, opOf(run), "succeeded")
	if !contains(arr(sweep["keep_volids"]), "pbs:backup/vm/10100/kept") {
		t.Fatalf("the sweep may remove the kept backup: %s", encoded(sweep))
	}
	// A machine row's run keys count, with no operation left to name them.
	p.Store.Put("machines", 10101, 1, merge(without(f, "freeze_backup"), D{"vmid": 10101, "name": "other", "state": "stopped", "freeze_runs": []any{"pruned-2"}}))
	run = p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	awaitState(t, p, opOf(run), "succeeded")
	if !contains(arr(sweep["keep_keys"]), "pruned-2") {
		t.Fatalf("keep_keys %v", sweep["keep_keys"])
	}
}

// On a storage that verifies no backup the plugin says "none": the record is
// a whole one, not one marked for an admin (#992).
func TestAFreezeOnAStorageThatVerifiesNothingIsWhole(t *testing.T) {
	p, b, _ := freezeSite(t)
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "freeze" {
			return D{"volid": "local:backup/vzdump-qemu-10100-2026_11_29-00_00_00.vma.zst", "size": 1 << 30, "verification": "none", "note": "carrel-freeze test"}, nil
		}
		return inner(r, target)
	}
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	f := frozenRow(p.Store, 10100)
	if f == nil || f["backup_unexpected"] != nil || f["backup_volid"] != "local:backup/vzdump-qemu-10100-2026_11_29-00_00_00.vma.zst" || p.Store.Get("machines", "10100") != nil {
		t.Fatalf("record %s", encoded(f))
	}
}

// A succeeded freeze whose backup is not verified still writes the record, and
// marks it for an admin: the core checks backup.verification itself.
func TestAnUnverifiedFreezeResultIsMarkedUnexpected(t *testing.T) {
	p, b, _ := freezeSite(t)
	shimPassUnverified = true
	t.Cleanup(func() { shimPassUnverified = false })
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "freeze" {
			return D{"volid": "local:backup/vzdump-qemu-10100-2026_11_29-00_00_00.vma.zst", "size": 1 << 30, "verification": "pending", "note": "carrel-freeze test"}, nil
		}
		return inner(r, target)
	}
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	f := frozenRow(p.Store, 10100)
	if f == nil || f["backup_unexpected"] != true || len(arr(f["freeze_runs"])) == 0 {
		t.Fatalf("record %s", encoded(f))
	}
}

// A freeze result that names no backup still writes the record, which keeps
// the run key so the sweep keeps the backup, and is marked for an admin.
func TestAMalformedFreezeResultKeepsTheRunKey(t *testing.T) {
	p, b, _ := freezeSite(t)
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "freeze" {
			return D{"volid": "pbs:backup/vm/10100/x", "size": 1 << 30, "verification": "ok"}, nil
		}
		return inner(r, target)
	}
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	f := frozenRow(p.Store, 10100)
	if f == nil || f["backup_unexpected"] != true || len(arr(f["freeze_runs"])) == 0 {
		t.Fatalf("record %s", encoded(f))
	}
	var sweep D
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "backup_sweep" {
			sweep = r
			return D{"orphans": []string{}, "removed": []string{}}, nil, true
		}
		return nil, nil, false
	})
	run := p.Execute(context.Background(), "reconcile_run", D{}, person("alice", true))
	awaitState(t, p, opOf(run), "succeeded")
	if !contains(arr(sweep["keep_keys"]), str(arr(f["freeze_runs"])[0])) {
		t.Fatalf("keep_keys %v", sweep["keep_keys"])
	}
}

// Just after a start no node has reported the freeze plugin yet: a freeze
// waits for one rather than fail as unsupported, which no retry resumes.
func TestAFreezeWaitsForTheAgentsAfterAStart(t *testing.T) {
	p, _, _ := freezeSite(t)
	saved, recheck, start := pluginPoll, pluginRecheck, processStart
	pluginPoll, pluginRecheck, processStart = 5*time.Millisecond, 0.05, time.Now()
	t.Cleanup(func() { pluginPoll, pluginRecheck, processStart = saved, recheck, start })
	// No agent has polled since the start.
	p.Hub.mu.Lock()
	for _, n := range p.Hub.nodes {
		n.seen = time.Time{}
	}
	p.Hub.mu.Unlock()
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box", "wait_seconds": 0})
	awaitState(t, p, opOf(r), "waiting_for_plugin")
	reportFreeze(p)
	awaitStateWithin(t, p, opOf(r), "succeeded", 10*time.Second)
}

// A thaw that restored and recorded the machine but left its frozen row: a
// delete drops the stale row, keeps the machine and its backup, and says so.
func TestDeletingAStaleFrozenRowKeepsTheThawedMachine(t *testing.T) {
	p, _, seen := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	f := frozenRow(p.Store, 10100)
	f["thaw_node"] = "pve1"
	putFrozen(p.Store, 1, f)
	live := thawRecord(f, nodeRef{Name: "pve1"})
	live["thaw_backup"] = D{"volid": f["backup_volid"], "note": f["backup_note"]}
	p.Store.Put("machines", 10100, 1, live)
	before := frozenOps(*seen, "backup_remove")
	r := member(p, "machine_delete", D{"machine": "box", "confirm": "box"})
	assertOK(t, r)
	m := p.Store.Get("machines", "10100")
	if frozenRow(p.Store, 10100) != nil || m == nil || m["thaw_backup"] == nil || frozenOps(*seen, "backup_remove") != before {
		t.Fatalf("the delete touched the thawed machine: %s", encoded(r))
	}
	if !strings.Contains(string(encoded(r)), "machine_delete") {
		t.Fatalf("no hint: %s", encoded(r))
	}
}

// A thaw is placed only on a node that reports the freeze plugin (#952): the
// first node here ties on memory and would win, but does not report it.
func TestThawIsPlacedOnANodeWithTheFreezePlugin(t *testing.T) {
	p, b, _ := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	// The freeze queued a gateway sync on the background sender. Let it
	// finish before swapping the backend it reads.
	settleGateway(t, p)
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		v, err := inner(r, target)
		if r["op"] == "inventory" && target == "carrel02" {
			v = merge(obj(v), D{"node": "carrel02"})
		}
		return v, err
	}
	p.Config.Nodes = []NodeConfig{{Name: "carrel02", Target: "carrel02"}, p.Config.Nodes[0]}
	assertOK(t, member(p, "machine_thaw", D{"machine": "box"}))
	m := p.Store.Get("machines", "10100")
	if m == nil || m["node"] != "carrel01" {
		t.Fatalf("the thaw was placed on %v", m)
	}
}

// A thaw start the plugin refuses on one node is placed again on another
// (#1015): the first node ties on memory and wins, but refuses the start.
func TestRefusedThawStartIsPlacedOnAnotherNode(t *testing.T) {
	p, b, _ := freezeSite(t)
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	inner := b.call
	started := []string{}
	var mu sync.Mutex
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "inventory" && target == "carrel02" {
			v, err := inner(r, target)
			return merge(obj(v), D{"node": "carrel02"}), err
		}
		return inner(r, target)
	}
	shimRefuses = func(r D, target string) bool {
		if r["operation"] != "thaw" {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		started = append(started, target)
		return target == "carrel02"
	}
	t.Cleanup(func() { shimRefuses = nil })
	p.Config.Nodes = []NodeConfig{{Name: "carrel02", Target: "carrel02"}, p.Config.Nodes[0]}
	p.Hub.Hello("carrel02", "s", AgentProtocol, "test", []PluginInfo{freezePluginInfo()})
	p.Hub.Heartbeat("carrel02", "s", uint64(time.Now().UnixNano()), nil)
	assertOK(t, member(p, "machine_thaw", D{"machine": "box"}))
	m := p.Store.Get("machines", "10100")
	if m == nil || m["node"] != "carrel01" || len(started) != 2 || started[0] != "carrel02" || started[1] != "carrel-node" {
		t.Fatalf("the thaw ended on %v, starts %v", m, started)
	}
}

func TestBackupVolumeAcceptsUpperCaseStorageID(t *testing.T) {
	for _, v := range []string{"Backup:backup/vzdump-qemu-100-x.vma.zst", "backup:backup/vzdump-qemu-100-x.vma.zst"} {
		if !backupVolume.MatchString(v) {
			t.Errorf("backupVolume rejected %q", v)
		}
	}
	for _, v := range []string{"1backup:backup/x", "-b:backup/x", ":backup/x"} {
		if backupVolume.MatchString(v) {
			t.Errorf("backupVolume accepted %q", v)
		}
	}
}
