package carrel

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestFreezeReservationRecord(t *testing.T) {
	p, _, _ := freezeSite(t)
	e := &Execution{P: p, S: p.Store, Ctx: context.Background()}
	m := p.Store.Get("machines", "10100")
	disk := num(m["disk_gb"])
	state := func(step string, wantRows int, wantHeld float64) {
		t.Helper()
		if got := len(p.Store.Objects(freezeReservations)); got != wantRows {
			t.Fatalf("%s: %d reservations, want %d", step, got, wantRows)
		}
		if got := num(e.Usage(p.Store.TenantN(1), "")["frozen_gb"]); got != wantHeld {
			t.Fatalf("%s: frozen_gb %v, want %v", step, got, wantHeld)
		}
		if got := e.reservedDisks(""); got != wantHeld {
			t.Fatalf("%s: site total %v, want %v", step, got, wantHeld)
		}
	}
	state("empty", 0, 0)
	// A reservation counts only while its operation exists.
	p.Store.Put("operations", "op1", 1, D{"id": "op1", "tool": "machine_freeze", "state": "running", "tenant_n": 1})
	e.reserveFrozen("op1", 1, m)
	state("reserved", 1, disk)
	e.reserveFrozen("op1", 1, m)
	state("reserved again", 1, disk)
	if e.reservedDisks("op1") != 0 || e.reservedDisks("other") != disk {
		t.Fatal("excludeOp is not honored")
	}
	if e.reservedDisks("", 2) != 0 {
		t.Fatal("another tenant is charged")
	}
	e.releaseFrozen("op1")
	state("released", 0, 0)
	e.releaseFrozen("op1")
	state("released again", 0, 0)
}

// A freeze in flight holds its disk: a second freeze that would pass the site
// cap only without that hold is refused, and the hold goes with the success.
func TestFreezeReservesCapacityWhileInFlight(t *testing.T) {
	p, b, _ := freezeSite(t)
	seedMachine(p, "box2", 10200)
	for _, vmid := range []string{"10100", "10200"} {
		m := p.Store.Get("machines", vmid)
		m["disk_gb"] = 10
		p.Store.Put("machines", vmid, 1, m)
	}
	p.Config.FrozenTotalGB = 15
	var second D
	var held int
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "freeze" && second == nil {
			held = len(p.Store.Objects(freezeReservations))
			second = member(p, "machine_freeze", D{"machine": "box2", "confirm": "box2"})
		}
		return nil, nil, false
	})
	assertOK(t, member(p, "machine_freeze", D{"machine": "box", "confirm": "box"}))
	if held != 1 {
		t.Fatalf("reservations while in flight: %d", held)
	}
	if failure(second)["code"] != "quota_exceeded" || failure(second)["dimension"] != "frozen_total_gb" {
		t.Fatalf("second freeze: %s", encoded(second))
	}
	if n := len(p.Store.Objects(freezeReservations)); n != 0 {
		t.Fatalf("%d reservations left after the freeze finished", n)
	}
}

// A reservation counts only while its operation and its machine exist, and
// PruneOperations removes one that has lost either: nothing else could ever
// release it.
func TestOrphanedFreezeReservationsHoldNothing(t *testing.T) {
	p, _, _ := freezeSite(t)
	e := &Execution{P: p, S: p.Store, Ctx: context.Background()}
	m := p.Store.Get("machines", "10100")
	disk := num(m["disk_gb"])
	for _, id := range []string{"owned", "pruned", "gone"} {
		e.reserveFrozen(id, 1, m)
	}
	p.Store.Put("operations", "owned", 1, D{"id": "owned", "tool": "machine_freeze", "state": "failed", "tenant_n": 1, "updated_at": now()})
	p.Store.Put("operations", "gone", 1, D{"id": "gone", "tool": "machine_freeze", "state": "failed", "tenant_n": 1, "updated_at": now()})
	gone := p.Store.Get(freezeReservations, "gone")
	gone["vmid"] = 10999
	p.Store.Put(freezeReservations, "gone", 1, gone)
	if got := e.reservedDisks(""); got != disk {
		t.Fatalf("site total %v, want only the owned reservation's %v", got, disk)
	}
	if got := num(e.Usage(p.Store.TenantN(1), "")["frozen_gb"]); got != disk {
		t.Fatalf("frozen_gb %v, want %v", got, disk)
	}
	p.Store.PruneOperations()
	if p.Store.Get(freezeReservations, "owned") == nil || p.Store.Get(freezeReservations, "pruned") != nil || p.Store.Get(freezeReservations, "gone") != nil {
		t.Fatalf("prune kept the wrong reservations: %s", encoded(p.Store.Objects(freezeReservations)))
	}
	// The owner is pruned after the retention: its reservation goes with it.
	owned := p.Store.Get("operations", "owned")
	owned["updated_at"] = now() - operationRetention - 1
	p.Store.Put("operations", "owned", 1, owned)
	p.Store.PruneOperations()
	if n := len(p.Store.Objects(freezeReservations)); n != 0 {
		t.Fatalf("%d reservations outlived their operation", n)
	}
}

// A freeze whose run fate is unknown keeps its reservation; once the member
// deletes the machine, a retry ends as already_deleted and releases it.
func TestAlreadyDeletedFreezeRetryReleasesItsReservation(t *testing.T) {
	p, b, _ := freezeSite(t)
	saved := pluginPatience
	pluginPatience = 20 * time.Millisecond
	t.Cleanup(func() { pluginPatience = saved })
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "freeze" {
			return nil, errUnreachable, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	if failure(r)["code"] != "backend_unavailable" || p.Store.Get(freezeReservations, opOf(r)) == nil {
		t.Fatalf("an uncertain failure must keep the reservation: %s", encoded(r))
	}
	assertOK(t, member(p, "machine_delete", D{"machine": "box", "confirm": "box"}))
	retried := member(p, "operation_retry", D{"id": opOf(r)})
	assertOK(t, retried)
	if op := p.Store.Get("operations", opOf(r)); !boolean(obj(op["result"])["already_deleted"]) {
		t.Fatalf("the retry did not end as already_deleted: %s", encoded(op))
	}
	if p.Store.Get(freezeReservations, opOf(r)) != nil {
		t.Fatal("the reservation outlived the deleted machine")
	}
}

// A freeze that fails with any error, a panic included, and has no run
// pending gives its reservation back; one with a pending run keeps it.
func TestFreezeFailureWithoutPendingRunReleases(t *testing.T) {
	p, _, _ := freezeSite(t)
	m := p.Store.Get("machines", "10100")
	for _, c := range []struct {
		name string
		run  D
		keep bool
	}{{"no run", nil, false}, {"pending run", D{"key": "op-1", "runs": 1}, true}} {
		op := D{"id": "op-" + c.name, "tool": "machine_freeze", "state": "running", "tenant_n": 1}
		if c.run != nil {
			op["freeze_run"] = c.run
		}
		p.Store.Put("operations", op["id"], 1, op)
		e := &Execution{P: p, S: p.Store, Ctx: context.Background(), Op: op}
		e.reserveFrozen(str(op["id"]), 1, m)
		p.Operations.handleError(e, errors.New("store write failed"))
		if held := p.Store.Get(freezeReservations, str(op["id"])) != nil; held != c.keep {
			t.Fatalf("%s: reservation held %v, want %v", c.name, held, c.keep)
		}
	}
}

// FinishFreeze of an operation whose record is already written (committed)
// drops a reservation that an earlier attempt left, machine row still present.
func TestFinishFreezeCommittedReleasesLeftoverReservation(t *testing.T) {
	p, _, _ := freezeSite(t)
	m := p.Store.Get("machines", "10100")
	op := D{"id": "op-done", "tool": "machine_freeze", "state": "running", "tenant_n": 1, "freeze": D{"vmid": m["vmid"], "freeze_id": "op-done"}}
	p.Store.Put("operations", "op-done", 1, op)
	e := &Execution{P: p, S: p.Store, Ctx: context.Background(), Op: op}
	putFrozen(p.Store, 1, merge(m, D{"state": "frozen", "frozen_by": "op-done"}))
	e.reserveFrozen("op-done", 1, m)
	e.FinishFreeze(p.Store.TenantN(1))
	if p.Store.Get(freezeReservations, "op-done") != nil {
		t.Fatal("the reservation outlived a committed freeze")
	}
	if got := num(e.Usage(p.Store.TenantN(1), "")["frozen_gb"]); got != num(m["disk_gb"]) {
		t.Fatalf("frozen_gb %v, want charged once (%v)", got, m["disk_gb"])
	}
}

// Two stopped 10 GiB machines race for room that fits one: both freezes are
// planned before either finishes, and exactly one goes (#950).
func TestConcurrentFreezesRaceForTheFrozenLimits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit func(p *Platform)
		dim   string
	}{
		{"site total", func(p *Platform) { p.Config.FrozenTotalGB = 15 }, "frozen_total_gb"},
		{"tenant frozen_gb", func(p *Platform) {
			p.Store.Exec(`UPDATE tenants SET quota='{"frozen_gb":15}' WHERE n=1`)
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, b, _ := freezeSite(t)
			seedMachine(p, "box2", 10200)
			for _, vmid := range []string{"10100", "10200"} {
				m := p.Store.Get("machines", vmid)
				m["disk_gb"] = 10
				p.Store.Put("machines", vmid, 1, m)
			}
			tc.limit(p)
			var second D
			intercept(b, func(r D) (any, error, bool) {
				// The first freeze is on the node and holds its reservation.
				if r["op"] == "freeze" && second == nil {
					second = member(p, "machine_freeze", D{"machine": "box2", "confirm": "box2"})
				}
				return nil, nil, false
			})
			first := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
			assertOK(t, first)
			if failure(second)["code"] != "quota_exceeded" {
				t.Fatalf("second freeze: %s", encoded(second))
			}
			if tc.dim != "" && failure(second)["dimension"] != tc.dim {
				t.Fatalf("second freeze: %s", encoded(second))
			}
			if frozenRow(p.Store, 10100) == nil || frozenRow(p.Store, 10200) != nil || p.Store.Get("machines", "10200") == nil {
				t.Fatal("exactly the first machine should be frozen")
			}
			if n := len(p.Store.Objects(freezeReservations)); n != 0 {
				t.Fatalf("%d reservations left", n)
			}
			if got := num(p.execution(context.Background()).Usage(p.Store.TenantN(1), "")["frozen_gb"]); got != 10 {
				t.Fatalf("frozen_gb %v, want 10", got)
			}
		})
	}
}

// A retry of one operation id replaces its reservation instead of adding one.
func TestFreezeRetryKeepsOneReservation(t *testing.T) {
	p, b, _ := freezeSite(t)
	saved := pluginPatience
	pluginPatience = 20 * time.Millisecond
	t.Cleanup(func() { pluginPatience = saved })
	fail := true
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "freeze" && fail {
			return nil, errUnreachable, true
		}
		return nil, nil, false
	})
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	id := opOf(r)
	if p.Store.Get(freezeReservations, id) == nil || len(p.Store.Objects(freezeReservations)) != 1 {
		t.Fatalf("an uncertain failure must keep one reservation: %s", encoded(r))
	}
	e := &Execution{P: p, S: p.Store, Ctx: context.Background()}
	disk := num(p.Store.Get("machines", "10100")["disk_gb"])
	fail = false
	assertOK(t, member(p, "operation_retry", D{"id": id}))
	if n := len(p.Store.Objects(freezeReservations)); n != 0 {
		t.Fatalf("%d reservations after the retry finished", n)
	}
	if got := num(e.Usage(p.Store.TenantN(1), "")["frozen_gb"]); got != disk {
		t.Fatalf("frozen_gb %v, want charged once (%v)", got, disk)
	}
}

// A freeze that the node refuses for good gives its reservation back.
func TestFreezeRefusedByTheNodeReleasesItsReservation(t *testing.T) {
	p, b, _ := freezeSite(t)
	intercept(b, func(r D) (any, error, bool) {
		if r["op"] == "freeze" {
			return nil, errors.New("backup storage is full"), true
		}
		return nil, nil, false
	})
	r := member(p, "machine_freeze", D{"machine": "box", "confirm": "box"})
	if failure(r) == nil {
		t.Fatalf("the freeze should fail: %s", encoded(r))
	}
	if n := len(p.Store.Objects(freezeReservations)); n != 0 {
		t.Fatalf("%d reservations left after a failed freeze: %s", n, encoded(r))
	}
}
