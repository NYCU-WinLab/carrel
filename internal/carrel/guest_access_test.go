package carrel

import (
	"context"
	"strings"
	"testing"
)

const accessKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceAliceAliceAliceAliceAliceAliceAlic"

func accessCall(p *Platform, vmid int, token, source string) (D, any) {
	var out D
	err := attempt(func() {
		out = p.execution(context.Background()).GuestAccess(D{"vmid": vmid, "token": token}, source)
	})
	return out, err
}

func TestGuestAccessAnswersPrincipalsAndKeys(t *testing.T) {
	p, _ := fixture(t)
	m := seedMachine(p, "box", 10100)
	m["ca_principals"] = []any{"alice"}
	p.Store.Put("machines", 10100, 1, m)
	p.Store.Put("keys", "1-a", 1, D{"id": "a", "key": accessKey, "by": "alice"})
	out, err := accessCall(p, 10100, "test-token", "10.200.1.10")
	if err != nil {
		t.Fatal(err)
	}
	if !equal(out["principals"], []any{"alice"}) || out["keys"] != accessKey+" carrel:alice\n" {
		t.Fatalf("unexpected answer: %v", out)
	}
}

func TestGuestAccessRefusesForgedAndStoppedCalls(t *testing.T) {
	p, _ := fixture(t)
	seedMachine(p, "box", 10100)
	if _, err := accessCall(p, 10100, "wrong", "10.200.1.10"); err == nil {
		t.Fatal("wrong token accepted")
	}
	if _, err := accessCall(p, 10100, "test-token", "10.200.9.9"); err == nil {
		t.Fatal("wrong source accepted")
	}
	p.Store.Exec("UPDATE tenants SET status='suspended' WHERE n=1")
	if _, err := accessCall(p, 10100, "test-token", "10.200.1.10"); err == nil {
		t.Fatal("inactive tenant accepted")
	}
}

func TestGuestAccessRefusesADeletingMachine(t *testing.T) {
	p, _ := fixture(t)
	m := seedMachine(p, "box", 10100)
	m["state"] = "deleting"
	p.Store.Put("machines", 10100, 1, m)
	if _, err := accessCall(p, 10100, "test-token", "10.200.1.10"); err == nil {
		t.Fatal("deleting machine accepted")
	}
}

func TestGuestAccessShowsAPrincipalChangeOnTheNextCall(t *testing.T) {
	p, _ := fixture(t)
	m := seedMachine(p, "box", 10100)
	m["ca_principals"] = []any{"alice"}
	p.Store.Put("machines", 10100, 1, m)
	if out, _ := accessCall(p, 10100, "test-token", "10.200.1.10"); !equal(out["principals"], []any{"alice"}) {
		t.Fatalf("first: %v", out)
	}
	m["ca_principals"] = []any{"bob"}
	p.Store.Put("machines", 10100, 1, m)
	if out, _ := accessCall(p, 10100, "test-token", "10.200.1.10"); !equal(out["principals"], []any{"bob"}) {
		t.Fatalf("second: %v", out)
	}
}

func TestGuestAccessRouteIsGatewayRouted(t *testing.T) {
	p, _ := fixture(t)
	seedMachine(p, "box", 10100)
	a := NewApp(p, nil)
	code, _ := do(t, a, "POST", "/apps/v1/guest/access", "", strings.NewReader(`{"vmid":10100,"token":"nope"}`))
	if code != 403 {
		t.Fatalf("want 403, got %d", code)
	}
}
