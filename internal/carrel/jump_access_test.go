package carrel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const jumpHostAddr = siteJumpAddress

// jumpAccessFixture enables the jump host and writes a token file.
func jumpAccessFixture(t *testing.T) (*Platform, struct{}) {
	t.Helper()
	p, _ := fixture(t)
	p.Config.SSHJump = true
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.Config.JumpAccessTokenFile = file
	return p, struct{}{}
}

func jumpAccessCall(p *Platform, body D, token, source string) (code int, text string) {
	mux := http.NewServeMux()
	(&App{Platform: p}).jumpAccessRoutes(mux)
	req := httptest.NewRequest("POST", "/internal/jump-access", strings.NewReader(string(encoded(body))))
	req.RemoteAddr = source + ":4000"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestJumpAccessAnswersOnlyForTheOfferedKey(t *testing.T) {
	p, _ := jumpAccessFixture(t)
	alice, bob := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceAliceAliceAliceAliceAliceAliceAlice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBobBobBobBobBobBobBobBobBobBobBobBobBob"
	web := seedMachine(p, "web", 10100)
	web["ssh_keys"] = []any{alice}
	p.Store.Put("machines", 10100, 1, web)
	p.Store.Put("keys", "2-k", 2, D{"id": "k", "key": bob})
	p.Store.Put("machines", 10200, 2, D{"name": "box", "vmid": 10200, "tenant_n": 2, "ip": "10.200.2.10", "state": "ready"})
	ask := func(key string) (int, string) {
		f := strings.Fields(key)
		return jumpAccessCall(p, D{"user": "jump", "type": f[0], "key": f[1]}, "s3cret", jumpHostAddr)
	}
	code, text := ask(alice)
	want := "restrict,port-forwarding,command=\"/usr/sbin/nologin\",permitopen=\"10.200.1.10:22\" " + alice + "\n"
	if code != 200 || text != want {
		t.Fatal(code, text)
	}
	if _, text = ask(bob); strings.Contains(text, alice) || !strings.Contains(text, "10.200.2.10:22") {
		t.Fatal(text)
	}
	// An unknown key gets nothing.
	if code, text = ask("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUnknownUnknownUnknownUnknownUnknownUnknown"); code != 200 || text != "" {
		t.Fatal(code, text)
	}
	// A revoked grant is gone on the very next call.
	p.Store.Exec("UPDATE tenants SET status='suspended' WHERE n=2")
	if _, text = ask(bob); text != "" {
		t.Fatal("revoked key still answered", text)
	}
}

func TestJumpAccessRefusesBadCallers(t *testing.T) {
	p, _ := jumpAccessFixture(t)
	body := D{"user": "jump", "type": "ssh-ed25519", "key": "AAAA"}
	for name, c := range map[string]struct{ token, source string }{
		"wrong token":  {"nope", jumpHostAddr},
		"no token":     {"", jumpHostAddr},
		"wrong source": {"s3cret", "10.200.1.10"},
		"the gateway":  {"s3cret", "10.200.0.2"},
	} {
		if code, text := jumpAccessCall(p, body, c.token, c.source); code != 403 || strings.Contains(text, "ssh-") {
			t.Fatal(name, code, text)
		}
	}
	// No token configured: nothing is accepted, not even an empty token.
	p.Config.JumpAccessTokenFile = ""
	if code, _ := jumpAccessCall(p, body, "s3cret", jumpHostAddr); code != 403 {
		t.Fatal(code)
	}
	// Jump disabled.
	p.Config.JumpAccessTokenFile = filepath.Join(t.TempDir(), "missing")
	p.Config.SSHJump = false
	if code, _ := jumpAccessCall(p, body, "s3cret", jumpHostAddr); code != 403 {
		t.Fatal(code)
	}
}

func TestJumpAccessJumpDisabledRefusesAValidCall(t *testing.T) {
	p, _ := jumpAccessFixture(t)
	p.Config.SSHJump = false
	if code, _ := jumpAccessCall(p, D{"user": "jump", "type": "ssh-ed25519", "key": "AAAA"}, "s3cret", jumpHostAddr); code != 403 {
		t.Fatal(code)
	}
}

func TestJumpAccessCertificateLineFollowsTheStore(t *testing.T) {
	p, _ := jumpAccessFixture(t)
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	caSigner, _ := ssh.NewSignerFromKey(caPriv)
	ca := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caSigner.PublicKey())))
	p.Config.SSHUserCA = ca
	m := seedMachine(p, "own", 10100)
	m["ssh_user_ca"], m["ca_principals"] = ca, []any{"alice"}
	m["ca_grants"] = []D{{"username": "bob", "by": "alice", "at": 1.0}}
	p.Store.Put("machines", 10100, 1, m)
	cert := func(principals ...string) (string, string) {
		userPub, _, _ := ed25519.GenerateKey(rand.Reader)
		pub, _ := ssh.NewPublicKey(userPub)
		c := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, ValidPrincipals: principals, ValidBefore: ssh.CertTimeInfinity}
		if err := c.SignCert(rand.Reader, caSigner); err != nil {
			t.Fatal(err)
		}
		return c.Type(), base64.StdEncoding.EncodeToString(c.Marshal())
	}
	ask := func(user, kind, blob string) (int, string) {
		return jumpAccessCall(p, D{"user": user, "type": kind, "key": blob}, "s3cret", jumpHostAddr)
	}
	kind, blob := cert("alice", "bob", "carol")
	want := "cert-authority,principals=\"alice,bob\",restrict,port-forwarding,command=\"/usr/sbin/nologin\",permitopen=\"10.200.1.10:22\" " + ca + "\n"
	if code, text := ask("ca", kind, blob); code != 200 || text != want {
		t.Fatal(code, text)
	}
	// Only the ca user gets certificate lines, and a stranger's principal opens nothing.
	if _, text := ask("jump", kind, blob); text != "" {
		t.Fatal(text)
	}
	kind2, blob2 := cert("carol")
	if _, text := ask("ca", kind2, blob2); text != "" {
		t.Fatal(text)
	}
	// Revoking bob's grant shows on the next call.
	m["ca_grants"] = []D{}
	p.Store.Put("machines", 10100, 1, m)
	if _, text := ask("ca", kind, blob); !strings.Contains(text, `principals="alice"`) {
		t.Fatal(text)
	}
	// A site without a CA answers nothing.
	p.Config.SSHUserCA = ""
	if _, text := ask("ca", kind, blob); text != "" {
		t.Fatal(text)
	}
}

// Nothing is pushed to the jump host (#1396), so the login-time answer is the
// only place a removed key or a revoked grant can show. Both follow the tool
// call at once.
//
// The machine here holds no copy of the key in its record. A key some machine
// was created with stays in the answer after ssh_key_remove: #1464.
func TestARemovedSavedKeyOpensNothingAtTheNextLogin(t *testing.T) {
	p, _ := jumpAccessFixture(t)
	app := NewApp(p, nil)
	alice := groupMember("alice")
	const body = "AAAAC3NzaC1lZDI1NTE5AAAAIAliceAliceAliceAliceAliceAliceAliceAlic"
	r := app.Call(context.Background(), "ssh_key_add", D{"tenant": "shared", "key": "ssh-ed25519 " + body}, alice)
	assertOK(t, r)
	n := integer(p.Store.Tenant("winlab-projects/shared")["n"])
	p.Store.Put("machines", 10300, n, D{"name": "box", "vmid": 10300, "tenant_n": n, "ip": "10.200.3.10", "state": "ready"})
	ask := func() string {
		code, text := jumpAccessCall(p, D{"user": "jump", "type": "ssh-ed25519", "key": body}, "s3cret", jumpHostAddr)
		if code != 200 {
			t.Fatal(code, text)
		}
		return text
	}
	if text := ask(); !strings.Contains(text, body) || !strings.Contains(text, `permitopen="10.200.3.10:22"`) {
		t.Fatalf("the saved key opens nothing: %q", text)
	}
	assertOK(t, app.Call(context.Background(), "ssh_key_remove", D{"tenant": "shared", "id": r["id"]}, alice))
	if text := ask(); text != "" {
		t.Fatalf("the removed key is still answered: %q", text)
	}
}

func TestARevokedGrantOpensNothingAtTheNextCertificateLogin(t *testing.T) {
	p, _ := jumpAccessFixture(t)
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	caSigner, _ := ssh.NewSignerFromKey(caPriv)
	ca := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caSigner.PublicKey())))
	p.Config.SSHUserCA = ca
	m := seedMachine(p, "box", 10100)
	m["ssh_user_ca"], m["ca_sync"], m["ca_principals"] = ca, "pull", []any{"alice"}
	m["ca_grants"] = []D{{"username": "bob", "by": "alice", "at": 1.0}}
	p.Store.Put("machines", 10100, 1, m)
	userPub, _, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(userPub)
	c := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, ValidPrincipals: []string{"bob"}, ValidBefore: ssh.CertTimeInfinity}
	if err := c.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatal(err)
	}
	ask := func() string {
		code, text := jumpAccessCall(p, D{"user": "ca", "type": c.Type(), "key": base64.StdEncoding.EncodeToString(c.Marshal())}, "s3cret", jumpHostAddr)
		if code != 200 {
			t.Fatal(code, text)
		}
		return text
	}
	if text := ask(); !strings.Contains(text, `principals="bob"`) {
		t.Fatalf("the granted member's certificate opens nothing: %q", text)
	}
	app := NewApp(p, nil)
	assertOK(t, app.Call(context.Background(), "machine_access", D{"machine": "box", "revoke": []any{"bob"}}, person("alice", false)))
	if text := ask(); text != "" {
		t.Fatalf("the revoked member's certificate is still answered: %q", text)
	}
}

// Through the full middleware chain, a call relayed by the HTTPS gateway
// (10.200.0.2) is refused even with a valid token, and so is one from the
// internet; only the jump host's own address is served.
func TestJumpAccessThroughTheAppOnlyServesTheJumpHost(t *testing.T) {
	p, _ := jumpAccessFixture(t)
	a := NewApp(p, nil)
	for source, want := range map[string]int{"10.200.0.2": 403, "198.51.100.9": 403, "10.200.1.10": 403, siteJumpAddress: 200} {
		req := httptest.NewRequest("POST", "http://10.200.0.3:8080/internal/jump-access", strings.NewReader(`{"user":"jump","type":"ssh-ed25519","key":"AAAA"}`))
		req.RemoteAddr = source + ":40000"
		req.Header.Set("Authorization", "Bearer s3cret")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("from %s: status %d, want %d", source, w.Code, want)
		}
	}
}
