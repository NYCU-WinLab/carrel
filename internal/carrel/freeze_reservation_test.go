package carrel

import (
	"context"
	"testing"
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
		if got := num(e.Usage(p.Store.TenantN(1))["frozen_gb"]); got != wantHeld {
			t.Fatalf("%s: frozen_gb %v, want %v", step, got, wantHeld)
		}
		if got := e.reservedDisks(""); got != wantHeld {
			t.Fatalf("%s: site total %v, want %v", step, got, wantHeld)
		}
	}
	state("empty", 0, 0)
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
