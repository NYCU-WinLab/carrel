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
