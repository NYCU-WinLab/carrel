package carrel

import (
	"context"
	"net/http/httptest"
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

// A guest calls 10.200.0.3:8080 directly, with that as the Host, as the
// helper does on a real guest.
func TestGuestAccessRouteAnswersAGuestOnTheInternalAddress(t *testing.T) {
	p, _ := fixture(t)
	m := seedMachine(p, "box", 10100)
	m["ca_principals"] = []any{"alice"}
	p.Store.Put("machines", 10100, 1, m)
	a := NewApp(p, nil)
	for token, want := range map[string]int{"nope": 403, "test-token": 200} {
		req := httptest.NewRequest("POST", "http://10.200.0.3:8080/internal/guest-access", strings.NewReader(`{"vmid":10100,"token":"`+token+`"}`))
		req.RemoteAddr = str(m["ip"]) + ":40000"
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("token %q: status %d, want %d: %s", token, w.Code, want, w.Body.String())
		}
		if want == 200 && !strings.Contains(w.Body.String(), `"principals":["alice"]`) {
			t.Fatalf("answer: %s", w.Body.String())
		}
	}
}
