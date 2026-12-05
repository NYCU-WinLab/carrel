package carrel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestJumpKeysOpenOnlyTheirTenantsMachines(t *testing.T) {
	p, _ := fixture(t)
	alice, bob := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceAliceAliceAliceAliceAliceAliceAlice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBobBobBobBobBobBobBobBobBobBobBobBobBob"
	web := seedMachine(p, "web", 10100)
	web["ssh_keys"] = []any{alice + " alice@laptop,command=\"sh\""}
	p.Store.Put("machines", 10100, 1, web)
	p.Store.Put("keys", "2-k", 2, D{"id": "k", "key": bob})
	other := D{"name": "box", "vmid": 10200, "tenant_n": 2, "ip": "10.200.2.10", "state": "ready", "ssh_keys": []any{bob, "not a key"}}
	p.Store.Put("machines", 10200, 2, other)
	text := jumpAuthorizedKeys(p.Store)
	want := "restrict,port-forwarding,command=\"/usr/sbin/nologin\",permitopen=\"10.200.1.10:22\" " + alice + "\n" +
		"restrict,port-forwarding,command=\"/usr/sbin/nologin\",permitopen=\"10.200.2.10:22\" " + bob + "\n"
	if text != want {
		t.Fatalf("%q", text)
	}
	// A suspended tenant's keys open nothing.
	p.Store.Exec("UPDATE tenants SET status='suspended' WHERE n=2")
	if strings.Contains(jumpAuthorizedKeys(p.Store), "10.200.2.10") {
		t.Fatal("suspended tenant still reachable")
	}
}

func TestAMachineWithoutAPublicPortConnectsThroughTheJumpHost(t *testing.T) {
	p, _ := fixture(t)
	p.Config.SSHJump = true
	m := seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	pub := e.PublicMachine(m, nil)
	if pub["ssh"] != "ssh -J jump@carrel.winlab.tw user@10.200.1.10" || !strings.Contains(str(pub["ssh_config"]), "ProxyJump jump@carrel.winlab.tw") {
		t.Fatal(pub)
	}
	withPort := e.PublicMachine(m, []portGrant{{VMID: 10100, Port: 22, Proto: "tcp", PublicPort: 20010}})
	if withPort["ssh"] != "ssh -p 20010 user@carrel.winlab.tw" || withPort["ssh_jump"] == nil {
		t.Fatal(withPort)
	}
	// A lab certificate goes through the certificate user, only to a
	// machine that trusts the CA.
	if pub["ssh_jump_certificate"] != nil {
		t.Fatal(pub)
	}
	m["ssh_user_ca"] = "ecdsa-sha2-nistp256 AAAA"
	if got := e.PublicMachine(m, nil)["ssh_jump_certificate"]; got != "ssh -J ca@carrel.winlab.tw user@10.200.1.10" {
		t.Fatal(got)
	}
}

func TestSavedKeysAreBounded(t *testing.T) {
	p, _ := fixture(t)
	ctx, alice := context.Background(), person("alice", false)
	for i := range maxSavedKeys + 1 {
		key := fmt.Sprintf("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI%040d", i)
		r := p.Execute(ctx, "ssh_key_add", D{"key": key}, alice)
		if (i < maxSavedKeys) != (r["ok"] == true) {
			t.Fatalf("key %d: %v", i, r)
		}
	}
}

func TestMachinesWithoutPublicSSHUseNoPort(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	tenant := p.Store.TenantN(1)
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceAliceAliceAliceAliceAliceAliceAlice"
	spec := D{"name": "hidden", "public_ssh": false, "ssh_keys": []any{key}}
	if f := attempt(func() { e.MachineSpec(tenant, spec, false) }); f == nil {
		t.Fatal("a site without a jump host accepted public_ssh false")
	}
	p.Config.SSHJump = true
	// More machines than the tenant's 10 public ports.
	for i := range 12 {
		s := merge(spec, D{"name": fmt.Sprintf("hidden%d", i)})
		m := e.MachineSpec(tenant, s, false)
		if machineDelta(m)["public_ports"] != 0 {
			t.Fatal("counted a public port")
		}
		m, grant := e.AllocateMachine(tenant, merge(m, D{"node": "carrel01"}))
		if grant.PublicPort != 0 {
			t.Fatal("allocated a port", grant)
		}
		if pub := e.PublicMachine(m, e.ports(1)); !strings.Contains(str(pub["ssh_config"]), "ProxyJump jump@carrel.winlab.tw") {
			t.Fatal(pub)
		}
	}
	if len(e.ports(1)) != 0 {
		t.Fatal("ports were granted")
	}
}

func TestJumpCertificatesMapEachPrincipalToTheMachinesThatLetItIn(t *testing.T) {
	p, _ := fixture(t)
	ca := "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY="
	if jumpCertificates(p.Store, "") != nil {
		t.Fatal("a site without a CA sent a map")
	}
	own := seedMachine(p, "own", 10100)
	own["ssh_user_ca"], own["ca_principals"] = ca, []any{"alice"}
	own["ca_grants"] = []D{{"username": "bob", "by": "alice", "at": 1.0}}
	p.Store.Put("machines", 10100, 1, own)
	project := D{"name": "lab", "vmid": 10200, "tenant_n": 2, "ip": "10.200.2.10", "state": "ready", "ssh_user_ca": ca, "ca_principals": []any{"project:robotics"}}
	p.Store.Put("machines", 10200, 2, project)
	// Not counted: no CA, another CA, a web image without SSH, being deleted.
	plain := D{"name": "plain", "vmid": 10201, "tenant_n": 2, "ip": "10.200.2.11", "state": "ready", "ca_principals": []any{"alice"}}
	other := merge(plain, D{"name": "other", "vmid": 10202, "ip": "10.200.2.12", "ssh_user_ca": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther"})
	web := merge(plain, D{"name": "web", "vmid": 10203, "ip": "10.200.2.13", "ssh_user_ca": ca, "service_ports": []any{80}})
	gone := merge(plain, D{"name": "gone", "vmid": 10204, "ip": "10.200.2.14", "ssh_user_ca": ca, "state": "deleting"})
	for _, m := range []D{plain, other, web, gone} {
		p.Store.Put("machines", m["vmid"], 2, m)
	}
	got := jumpCertificates(p.Store, ca)
	want := D{"ca": ca, "principals": D{
		"alice":            []string{"10.200.1.10:22"},
		"bob":              []string{"10.200.1.10:22"},
		"project:robotics": []string{"10.200.2.10:22"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%#v", got)
	}
	// A suspended tenant's machines take no certificate through the jump host.
	p.Store.Exec("UPDATE tenants SET status='suspended' WHERE n=2")
	if _, ok := obj(jumpCertificates(p.Store, ca)["principals"])["project:robotics"]; ok {
		t.Fatal("suspended tenant still reachable")
	}
}

func TestSyncJumpAlwaysSendsTheCertificateMapAndKeepsKeysWhenItFails(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	// No CA: the map still goes, as null, so the jump host drops an old one.
	if r := e.SyncJump("", nil, 1); r != "synced" || b.count("certs") != 1 {
		t.Fatal(r, b.calls)
	}
	if last := b.calls[len(b.calls)-1]; last["certs"] != nil {
		t.Fatal(last)
	}
	// A jump host without certificate support still takes keys.
	b.call = func(r D, _ string) (any, error) {
		if r["op"] == "certs" {
			return nil, fmt.Errorf("unknown operation")
		}
		return D{}, nil
	}
	if r := e.SyncJump("", D{"ca": "x", "principals": D{}}, 1); r != "keys_only" || b.count("sync") != 2 {
		t.Fatal(r)
	}
}

func TestAnOlderJumpSyncCannotFollowARevoke(t *testing.T) {
	p, b := fixture(t)
	ca := "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY="
	p.Config.SSHJump, p.Config.SSHUserCA = true, ca
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceAliceAliceAliceAliceAliceAliceAlice"
	m := seedMachine(p, "web", 10100)
	m["ssh_user_ca"], m["ca_principals"] = ca, []any{"alice"}
	m["ca_grants"] = []D{{"username": "bob", "by": "alice", "at": 1.0}}
	p.Store.Put("machines", 10100, 1, m)
	p.Store.Put("keys", "1-k", 1, D{"id": "k", "key": key})
	// The reconcile sync starts with the old state and waits at the jump host.
	started, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	first := true
	var lastKeys string
	var lastCerts any
	b.call = func(r D, target string) (any, error) {
		if target != "carrel-jump" {
			return D{}, nil
		}
		mu.Lock()
		wait := r["op"] == "sync" && first
		first = false
		mu.Unlock()
		if wait {
			close(started)
			<-release
		}
		mu.Lock()
		defer mu.Unlock()
		switch r["op"] {
		case "sync":
			lastKeys = str(r["authorized"])
		case "certs":
			lastCerts = r["certs"]
		}
		return D{}, nil
	}
	e := p.execution(context.Background())
	reconciled := make(chan struct{})
	go func() { e.Reconcile(); close(reconciled) }()
	waitFor(t, started, "the reconcile sync did not reach the jump host")
	// The revoke removes the key and the grant, then syncs.
	revoked := make(chan struct{})
	go func() {
		e.S.Remove("keys", "1-k")
		m["ca_grants"] = []D{}
		p.Store.Put("machines", 10100, 1, m)
		e.syncJumpNow()
		close(revoked)
	}()
	// The worker has taken its ask and is on its way to jumpMu, which the
	// reconcile sync still holds. Without the lock it would finish here.
	waitJumpWorkerClaimed(t, p)
	waitFor(t, revoked, "the revoke did not return")
	close(release)
	waitFor(t, reconciled, "the reconcile did not finish")
	waitJumpIdle(t, p)
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(lastKeys, key) {
		t.Fatalf("removed key came back: %q", lastKeys)
	}
	if lastCerts == nil {
		t.Fatal("no certificate map was sent")
	}
	principals := obj(obj(lastCerts)["principals"])
	if _, ok := principals["bob"]; ok {
		t.Fatalf("revoked grant came back: %#v", lastCerts)
	}
}

func TestAFailedJumpReadDoesNotBlockLaterJumpSyncs(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	b.call = func(r D, target string) (any, error) { return D{}, nil }
	seedMachine(p, "web", 10100)
	// A broken keys row makes the reconcile's jump read panic.
	p.Store.Exec("INSERT INTO objects VALUES('keys','1-bad',1,'{not json')")
	e := p.execution(context.Background())
	if attempt(func() { e.Reconcile() }) == nil {
		t.Fatal("the broken keys row did not fail the reconcile")
	}
	p.Store.Remove("keys", "1-bad")
	e.syncJumpNow()
	waitJumpIdle(t, p)
	if b.count("sync") == 0 {
		t.Fatal("the jump sync never ran after a failed reconcile")
	}
}

// waitJumpIdle waits until the background jump sync has drained.
func waitFor(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(msg)
	}
}

// waitJumpWorkerClaimed waits until the background worker runs and has taken
// its pending ask, so it is past the queue and heading for jumpMu.
func waitJumpWorkerClaimed(t *testing.T, p *Platform) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.jumpQueueMu.Lock()
		claimed := p.jumpRunning && !p.jumpPending
		p.jumpQueueMu.Unlock()
		if claimed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the background jump worker did not start")
		}
		time.Sleep(time.Millisecond)
	}
}

func waitJumpIdle(t *testing.T, p *Platform) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.jumpQueueMu.Lock()
		idle := !p.jumpRunning
		p.jumpQueueMu.Unlock()
		if idle {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the background jump sync did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAJumpSyncDoesNotHoldUpTheRequest(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	seedMachine(p, "web", 10100)
	release := make(chan struct{})
	var mu sync.Mutex
	syncs := 0
	b.call = func(r D, target string) (any, error) {
		if target == "carrel-jump" && r["op"] == "sync" {
			<-release
			mu.Lock()
			syncs++
			mu.Unlock()
		}
		return D{}, nil
	}
	e := p.execution(context.Background())
	returned := make(chan struct{})
	go func() {
		e.syncJumpNow()
		e.syncJumpNow()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("syncJumpNow waited for the jump host")
	}
	mu.Lock()
	if syncs != 0 {
		t.Fatal("the backend answered before it was released")
	}
	mu.Unlock()
	close(release)
	waitJumpIdle(t, p)
	mu.Lock()
	defer mu.Unlock()
	// The two asks coalesce: at most one running pass and one follow-up.
	if syncs < 1 || syncs > 2 {
		t.Fatalf("expected the sync to arrive once or twice, got %d", syncs)
	}
}

func TestAJumpRevokeCommittedDuringASendIsPushedOnce(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJumpRevokeTestKey"
	m := seedMachine(p, "web", 10100)
	m["ssh_keys"] = []string{key}
	p.Store.Put("machines", 10100, 1, m)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	var sent []string
	b.call = func(r D, target string) (any, error) {
		if target == "carrel-jump" && r["op"] == "sync" {
			first := false
			once.Do(func() { first = true })
			if first {
				entered <- struct{}{}
				<-release
			}
			mu.Lock()
			sent = append(sent, str(r["authorized"]))
			mu.Unlock()
		}
		return D{}, nil
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	e := p.execution(context.Background())
	e.syncJumpNow()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the first send never reached the backend")
	}
	m["ssh_keys"] = []string{}
	p.Store.Put("machines", 10100, 1, m)
	for i := 0; i < 5; i++ {
		e.syncJumpNow()
	}
	close(release)
	waitJumpIdle(t, p)
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 2 {
		t.Fatalf("expected the blocked send and one follow-up, got %d", len(sent))
	}
	if !strings.Contains(sent[0], "AAAAC3NzaC1lZDI1NTE5AAAAIJumpRevokeTestKey") {
		t.Fatal("the first send did not carry the key")
	}
	if sent[1] != "" {
		t.Fatalf("the follow-up still carries the revoked key: %q", sent[1])
	}
}

func TestAJumpAskAfterCloseStartsNoWorker(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	p.Close()
	e.syncJumpNow()
	if p.jumpRunning || b.count("sync") != 0 {
		t.Fatal("a jump worker started after Close")
	}
}

func TestAJumpAskWhileCloseWaitsOnABlockedSendStartsNoWorker(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	seedMachine(p, "web", 10100)
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	// A failed assertion must not leave the send blocked under Close.
	t.Cleanup(unblock)
	b.call = func(r D, target string) (any, error) {
		if target == "carrel-jump" && r["op"] == "sync" {
			started <- struct{}{}
			<-release
		}
		return D{}, nil
	}
	e := p.execution(context.Background())
	e.syncJumpNow()
	waitFor(t, started, "the first jump send did not start")
	closed := make(chan struct{})
	go func() {
		p.Close()
		close(closed)
	}()
	// Close must shut the queue before it waits, so jumpClosed turns true
	// while the blocked send still holds Wait.
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.jumpQueueMu.Lock()
		shut := p.jumpClosed
		p.jumpQueueMu.Unlock()
		if shut {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Close did not close the jump queue before waiting")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-closed:
		t.Fatal("Close returned while a jump send was blocked")
	default:
	}
	e.syncJumpNow()
	p.jumpQueueMu.Lock()
	pending := p.jumpPending
	p.jumpQueueMu.Unlock()
	if pending {
		t.Fatal("an ask during Close was queued")
	}
	unblock()
	waitFor(t, closed, "Close did not return after the send was released")
	if n := b.count("sync"); n != 1 {
		t.Fatalf("expected the one blocked send, got %d", n)
	}
	select {
	case <-started:
		t.Fatal("a second jump send started")
	default:
	}
}

func TestReconcileWithDeferredJumpDoesNotPushJump(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	var mu sync.Mutex
	pushes := 0
	b.call = func(r D, target string) (any, error) {
		if target == "carrel-jump" && r["op"] == "sync" {
			mu.Lock()
			pushes++
			mu.Unlock()
		}
		return D{}, nil
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return pushes }
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	e.deferJump = true
	e.Reconcile()
	if n := count(); n != 0 {
		t.Fatalf("reconcile pushed the jump state under the writer: %d syncs", n)
	}
	e.syncJumpNow()
	waitJumpIdle(t, p)
	if count() == 0 {
		t.Fatal("the deferred jump push never ran")
	}
}

func TestKeyToolsReportAPendingJumpSyncWithoutWaiting(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	release := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(release) }) }
	t.Cleanup(open)
	b.call = func(r D, target string) (any, error) {
		if target == "carrel-jump" && r["op"] == "sync" {
			<-release
		}
		return D{}, nil
	}
	app := NewApp(p, nil)
	alice := groupMember("alice")
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceAliceAliceAliceAliceAliceAliceAlic"
	done := make(chan D, 1)
	go func() {
		done <- app.Call(context.Background(), "ssh_key_add", D{"tenant": "shared", "key": key}, alice)
	}()
	var r D
	select {
	case r = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ssh_key_add waited for the jump host")
	}
	assertOK(t, r)
	if got := r["jump"]; got != "pending" {
		t.Fatalf("jump = %v: %s", got, encoded(r))
	}
	open()
	waitJumpIdle(t, p)
	// Once the host took the change, the field is gone.
	r = app.Call(context.Background(), "ssh_key_remove", D{"tenant": "shared", "id": r["id"]}, alice)
	assertOK(t, r)
	// The worker may already have finished: pending or absent, never a failure.
	if got := r["jump"]; got != nil && got != "pending" {
		t.Fatalf("jump = %v: %s", got, encoded(r))
	}
	waitJumpIdle(t, p)
	p.jumpQueueMu.Lock()
	last := p.jumpLast
	p.jumpQueueMu.Unlock()
	if last != "synced" || (&Execution{P: p}).jumpStatus() != "" {
		t.Fatalf("last = %q", last)
	}
}

func TestAFailedJumpSyncIsRecordedForLaterReads(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	b.call = func(r D, target string) (any, error) {
		if target == "carrel-jump" {
			return nil, fmt.Errorf("jump host down")
		}
		return D{}, nil
	}
	e := p.execution(context.Background())
	e.syncJumpNow()
	waitJumpIdle(t, p)
	if got := e.jumpStatus(); got != "unavailable" {
		t.Fatalf("jumpStatus = %q", got)
	}
}

func TestAKeyRemovalDuringShutdownReportsJumpPending(t *testing.T) {
	p, _ := fixture(t)
	p.Config.SSHJump = true
	app := NewApp(p, nil)
	alice := groupMember("alice")
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceAliceAliceAliceAliceAliceAliceAlic"
	r := app.Call(context.Background(), "ssh_key_add", D{"tenant": "shared", "key": key}, alice)
	assertOK(t, r)
	waitJumpIdle(t, p)
	p.Close()
	// Close drops the queued sync, so the old key stays on the jump host
	// until the next Start: the result must not read as confirmed.
	r = app.Call(context.Background(), "ssh_key_remove", D{"tenant": "shared", "id": r["id"]}, alice)
	assertOK(t, r)
	if got := r["jump"]; got != "pending" {
		t.Fatalf("jump = %v: %s", got, encoded(r))
	}
}

func TestEachJumpSyncSendsAHigherGenOnBothOps(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	for i := 0; i < 2; i++ {
		keys, certs, gen := e.lockJumpState()
		e.SyncJump(keys, certs, gen)
		p.jumpMu.Unlock()
	}
	last := map[any]float64{}
	n := 0
	for _, c := range b.calls {
		if c["op"] != "sync" && c["op"] != "certs" {
			continue
		}
		gen, ok := c["gen"].(float64)
		if !ok || gen <= last[c["op"]] {
			t.Fatalf("%v gen %v after %v", c["op"], c["gen"], last[c["op"]])
		}
		last[c["op"]] = gen
		n++
	}
	if n != 4 {
		t.Fatal(n, b.calls)
	}
}

func TestARefusedJumpWriteIsNotReportedAsSynced(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	for op, want := range map[string]string{"sync": "stale", "certs": "keys_only"} {
		b.call = func(r D, _ string) (any, error) {
			if r["op"] == op {
				return D{"changed": false, "stale": true}, nil
			}
			return D{"changed": true}, nil
		}
		if r := e.SyncJump("", nil, 1); r != want {
			t.Fatal(op, r)
		}
	}
	if b.count("certs") != 1 {
		t.Fatal("certs went after a refused keys write", b.calls)
	}
}

func TestTheStartPushRetriesUntilTheJumpHostTakesIt(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	p.jumpBackoff, p.jumpBackoffMax = time.Millisecond, 4*time.Millisecond
	var mu sync.Mutex
	fails := 3
	b.call = func(r D, target string) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		if target == "carrel-jump" && fails > 0 {
			fails--
			return nil, fmt.Errorf("jump host down")
		}
		return D{}, nil
	}
	p.execution(context.Background()).syncJumpUntilSynced()
	waitJumpIdle(t, p)
	if got := p.execution(context.Background()).jumpStatus(); got != "" {
		t.Fatalf("jumpStatus = %q", got)
	}
	if n := b.count("sync"); n != 4 {
		t.Fatalf("sync sent %d times, want 3 failures and 1 success", n)
	}
	// Synced once: the retry is over.
	if n := b.count("certs"); n != 1 {
		t.Fatalf("certs sent %d times", n)
	}
	p.jumpQueueMu.Lock()
	retry := p.jumpRetry
	p.jumpQueueMu.Unlock()
	if retry {
		t.Fatal("retry still on after a synced push")
	}
}

func TestCloseEndsTheStartPushRetryWhileItBacksOff(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	p.jumpBackoff, p.jumpBackoffMax = time.Hour, time.Hour
	b.call = func(r D, target string) (any, error) {
		if target == "carrel-jump" {
			return nil, fmt.Errorf("jump host down")
		}
		return D{}, nil
	}
	p.execution(context.Background()).syncJumpUntilSynced()
	deadline := time.Now().Add(5 * time.Second)
	for b.count("sync") < 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	done := make(chan struct{})
	go func() { p.Close(); close(done) }()
	waitFor(t, done, "Close was held up by the jump retry")
	waitJumpIdle(t, p)
}

func TestSSHKeyRemoveQueuesAJumpSyncWithoutTheKey(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	app := NewApp(p, nil)
	alice := groupMember("alice")
	const body = "AAAAC3NzaC1lZDI1NTE5AAAAIAliceAliceAliceAliceAliceAliceAliceAlic"
	r := app.Call(context.Background(), "ssh_key_add", D{"tenant": "shared", "key": "ssh-ed25519 " + body}, alice)
	assertOK(t, r)
	waitJumpIdle(t, p)
	m := seedMachine(p, "box", 10100)
	p.Store.Put("machines", 10100, integer(p.Store.Tenant("winlab-projects/shared")["n"]), m)
	b.mu.Lock()
	b.calls = nil
	b.mu.Unlock()
	assertOK(t, app.Call(context.Background(), "ssh_key_remove", D{"tenant": "shared", "id": r["id"]}, alice))
	waitJumpIdle(t, p)
	b.mu.Lock()
	defer b.mu.Unlock()
	syncs := 0
	for _, c := range b.calls {
		if c["op"] == "sync" {
			syncs++
			if strings.Contains(str(c["authorized"]), body) {
				t.Fatalf("the sync still carries the removed key: %q", c["authorized"])
			}
		}
	}
	if syncs == 0 {
		t.Fatal("ssh_key_remove queued no jump sync")
	}
}

func TestMachineAccessRevokeQueuesAJumpCertificateSync(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	ca := "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY="
	p.Config.SSHUserCA = ca
	m := seedMachine(p, "box", 10100)
	m["ssh_user_ca"], m["ca_sync"], m["ca_principals"] = ca, "pull", []any{"alice"}
	m["ca_grants"] = []D{{"username": "bob", "by": "alice", "at": 1.0}}
	p.Store.Put("machines", 10100, 1, m)
	b.mu.Lock()
	b.calls = nil
	b.mu.Unlock()
	app := NewApp(p, nil)
	assertOK(t, app.Call(context.Background(), "machine_access", D{"machine": "box", "revoke": []any{"bob"}}, person("alice", false)))
	waitJumpIdle(t, p)
	b.mu.Lock()
	defer b.mu.Unlock()
	certs := 0
	for _, c := range b.calls {
		if c["op"] != "certs" {
			continue
		}
		certs++
		if _, ok := obj(obj(c["certs"])["principals"])["bob"]; ok {
			t.Fatalf("the sync still maps the revoked principal: %v", c)
		}
	}
	if certs == 0 {
		t.Fatal("machine_access queued no jump sync")
	}
}

func TestTheStartPushArrivesWhileTheFirstNodeReconcileIsBlocked(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	seedMachine(p, "web", 10100)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	b.call = func(r D, target string) (any, error) {
		if target != "carrel-jump" {
			once.Do(func() { close(entered) })
			<-release
		}
		return D{}, nil
	}
	p.Start()
	// Deferred last-in first-out: release the node call before Close waits.
	defer p.Close()
	defer unblock()
	waitFor(t, entered, "the first reconcile never called a node")
	deadline := time.Now().Add(5 * time.Second)
	for b.count("sync") < 1 {
		if time.Now().After(deadline) {
			t.Fatal("no jump sync arrived while the first node call was blocked")
		}
		time.Sleep(time.Millisecond)
	}
	unblock()
}

func TestAJumpHostHoldingAHigherGenIsRecoveredFrom(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	e.lockJumpState()
	p.jumpMu.Unlock()
	held := p.jumpGen + 1_000_000
	b.call = func(r D, _ string) (any, error) {
		if r["gen"].(int64) < held {
			return D{"changed": false, "stale": true, "held": float64(held)}, nil
		}
		return D{"changed": true}, nil
	}
	if r := e.SyncJump("", nil, 1); r != "stale" {
		t.Fatal(r)
	}
	if p.jumpGen != held {
		t.Fatal(p.jumpGen)
	}
	_, _, gen := e.lockJumpState()
	p.jumpMu.Unlock()
	if gen <= held {
		t.Fatal(gen, held)
	}
}

// jumpGens lists the op and gen of each jump request, in order. Only jump
// requests carry gen (the gateway also has a sync op).
func jumpGens(b *fakeBackend) (ops []any, gens []float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.calls {
		if _, ok := c["gen"]; ok {
			ops = append(ops, c["op"])
			gens = append(gens, c["gen"].(float64))
		}
	}
	return ops, gens
}

func TestTheJumpWorkerResendsAboveTheHeldGen(t *testing.T) {
	for _, tc := range []struct {
		name, refuse, last string
		legacy             bool
		ops                []any
	}{
		{"sync", "sync", "synced", false, []any{"sync", "sync", "certs"}},
		{"certs", "certs", "synced", false, []any{"sync", "certs", "sync", "certs"}},
		{"legacy", "sync", "stale", true, []any{"sync"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, b := fixture(t)
			p.Config.SSHJump = true
			held := time.Now().UnixMicro() + 1_000_000_000
			b.call = func(r D, target string) (any, error) {
				if target == jumpTarget && r["op"] == tc.refuse && r["gen"].(int64) < held {
					if tc.legacy {
						return D{"changed": false, "stale": true}, nil
					}
					return D{"changed": false, "stale": true, "held": float64(held)}, nil
				}
				return D{"changed": true}, nil
			}
			p.execution(context.Background()).syncJumpNow()
			waitJumpIdle(t, p)
			p.jumpQueueMu.Lock()
			last := p.jumpLast
			p.jumpQueueMu.Unlock()
			if last != tc.last {
				t.Fatalf("last = %q", last)
			}
			ops, gens := jumpGens(b)
			if fmt.Sprint(ops) != fmt.Sprint(tc.ops) {
				t.Fatal(ops, gens)
			}
			if tc.legacy {
				return
			}
			// The resend is the last sync and certs pair, both above held.
			n := len(gens)
			if gens[n-2] != float64(held+1) || gens[n-1] != gens[n-2] {
				t.Fatal(gens, held)
			}
		})
	}
}

func TestAReconcileSendsOneGenAboveAnAheadCounter(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	b.call = func(r D, target string) (any, error) {
		if target == jumpTarget {
			return D{"changed": true}, nil
		}
		return nil, nil
	}
	// The counter is ahead of the clock, so the next gen is last + 1.
	ahead := time.Now().UnixMicro() + 1_000_000_000
	p.jumpGen = ahead
	e := p.execution(context.Background())
	attempt(func() { e.Reconcile() })
	ops, gens := jumpGens(b)
	if fmt.Sprint(ops) != "[sync certs]" || gens[0] != float64(ahead+1) || gens[1] != gens[0] {
		t.Fatal(ops, gens, ahead)
	}
}

func TestAnUnusableJumpAcknowledgmentIsNotReportedAsSynced(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	for _, bad := range []any{nil, "ok", []any{}} {
		for op, want := range map[string]string{"sync": "unavailable", "certs": "keys_only"} {
			b.call = func(r D, _ string) (any, error) {
				if r["op"] == op {
					return bad, nil
				}
				return D{"changed": true}, nil
			}
			if r := e.SyncJump("", nil, 1); r != want {
				t.Fatalf("%s %v: %s", op, bad, r)
			}
		}
	}
}

func TestAReconcileResendsAfterAStaleRefusal(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	held := time.Now().UnixMicro() + 1_000_000_000
	b.call = func(r D, target string) (any, error) {
		if target == jumpTarget && r["gen"].(int64) < held {
			return D{"changed": false, "stale": true, "held": float64(held)}, nil
		}
		if target == jumpTarget {
			return D{"changed": true}, nil
		}
		return nil, nil
	}
	e := p.execution(context.Background())
	var res D
	attempt(func() { res = e.Reconcile() })
	ops, gens := jumpGens(b)
	n := len(gens)
	if n < 2 || fmt.Sprint(ops[n-2:]) != "[sync certs]" || gens[n-2] != float64(held+1) || gens[n-1] != gens[n-2] {
		t.Fatal(ops, gens, held)
	}
	if res["jump"] != "synced" {
		t.Fatal(res["jump"])
	}
}

func TestAHeldGenOutsideTheExactIntegerRangeIsIgnored(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	for _, held := range []float64{-5, 1.5, 1 << 53, 1e300} {
		e.raiseJumpGen(D{"held": held})
		if p.jumpGen != 0 {
			t.Fatal(held, p.jumpGen)
		}
	}
	e.raiseJumpGen(D{"held": float64(42)})
	if p.jumpGen != 42 {
		t.Fatal(p.jumpGen)
	}
}

func TestTheResendStopsAfterMaxJumpResendsAndReleasesJumpMu(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHJump = true
	held := time.Now().UnixMicro() + 1_000_000_000
	// The jump host keeps holding a floor above whatever was sent.
	b.call = func(r D, target string) (any, error) {
		if target == jumpTarget && r["op"] == "certs" {
			held = r["gen"].(int64) + 1_000
			return D{"changed": false, "stale": true, "held": float64(held)}, nil
		}
		return D{"changed": true}, nil
	}
	p.execution(context.Background()).syncJumpNow()
	waitJumpIdle(t, p)
	p.jumpQueueMu.Lock()
	last := p.jumpLast
	p.jumpQueueMu.Unlock()
	if last != "keys_only" {
		t.Fatalf("last = %q", last)
	}
	ops, gens := jumpGens(b)
	if want := 2 * (1 + maxJumpResends); len(ops) != want {
		t.Fatal(len(ops), want, ops, gens)
	}
	if !p.jumpMu.TryLock() {
		t.Fatal("jumpMu is still held")
	}
	p.jumpMu.Unlock()
}

func TestTheResendStopsWhenItsTimeBudgetIsSpent(t *testing.T) {
	p, b := fixture(t)
	old := jumpResendBudget
	jumpResendBudget = 20 * time.Millisecond
	defer func() { jumpResendBudget = old }()
	b.call = func(r D, _ string) (any, error) {
		time.Sleep(30 * time.Millisecond)
		return D{"changed": false, "stale": true, "held": float64(r["gen"].(int64) + 5)}, nil
	}
	e := p.execution(context.Background())
	p.jumpMu.Lock()
	defer p.jumpMu.Unlock()
	if r := e.syncJumpResending("", nil, 1); r != "stale" {
		t.Fatal(r)
	}
	if ops, _ := jumpGens(b); len(ops) != 1 {
		t.Fatal(ops)
	}
}

func TestNoGenAtOrAbove2To53IsSent(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	if r := e.SyncJump("", nil, maxJumpGen); r != "unavailable" {
		t.Fatal(r)
	}
	p.jumpMu.Lock()
	defer p.jumpMu.Unlock()
	p.jumpGen = maxJumpGen - 3
	b.call = func(r D, _ string) (any, error) {
		return D{"changed": false, "stale": true, "held": float64(maxJumpGen - 1)}, nil
	}
	// A held value at the top is damage, so it does not lift jumpGen and
	// nothing is resent at 2^53-1 or above.
	e.syncJumpResending("", nil, maxJumpGen-3)
	if _, gens := jumpGens(b); len(gens) != 1 {
		t.Fatal(gens)
	}
}

func TestLockJumpStateFallsBackToTheClockAtTheTop(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	p.jumpGen = maxJumpGen - 1
	last := int64(0)
	for i := 0; i < 2; i++ {
		_, _, gen := e.lockJumpState()
		if gen >= maxJumpGen-1 || gen <= last || p.jumpGen != gen {
			t.Fatal(i, gen, last, p.jumpGen)
		}
		if r := e.SyncJump("", nil, gen); r != "synced" {
			t.Fatal(r)
		}
		p.jumpMu.Unlock()
		last = gen
		// A refusal at the top raises jumpGen back there; the fallback still rises.
		p.jumpGen = maxJumpGen - 1
	}
}

func TestARepairedJumpHostSyncsAfterTheTopRefusal(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	p.jumpGen = maxJumpGen - 1
	held := int64(maxJumpGen - 1)
	b.call = func(r D, _ string) (any, error) {
		gen := r["gen"].(int64)
		if gen < held {
			return D{"changed": false, "stale": true, "held": float64(held)}, nil
		}
		held = gen
		return D{"changed": true}, nil
	}
	keys, certs, gen := e.lockJumpState()
	if gen >= maxJumpGen-1 {
		t.Fatal(gen)
	}
	if r := e.syncJumpResending(keys, certs, gen); r != "stale" {
		t.Fatal(r)
	}
	p.jumpMu.Unlock()
	held = 0 // an operator repairs the jump host's state
	keys, certs, first := e.lockJumpState()
	if first >= maxJumpGen-1 || first <= gen {
		t.Fatal(first, gen)
	}
	if r := e.syncJumpResending(keys, certs, first); r != "synced" {
		t.Fatal(r)
	}
	p.jumpMu.Unlock()
	keys, certs, next := e.lockJumpState()
	defer p.jumpMu.Unlock()
	if next <= first || next >= maxJumpGen-1 {
		t.Fatal(next, first)
	}
	if r := e.syncJumpResending(keys, certs, next); r != "synced" {
		t.Fatal(r)
	}
}

// ctxBlockingBackend never answers: a call returns only when its context ends.
type ctxBlockingBackend struct{ fakeBackend }

func (b *ctxBlockingBackend) Call(ctx context.Context, r D, target string) (any, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestTheResendBudgetCutsACallThatIsStillRunning(t *testing.T) {
	p, _ := fixture(t)
	p.Backend = &ctxBlockingBackend{}
	old := jumpResendBudget
	jumpResendBudget = 50 * time.Millisecond
	defer func() { jumpResendBudget = old }()
	e := p.execution(context.Background())
	p.jumpMu.Lock()
	defer p.jumpMu.Unlock()
	start := time.Now()
	if r := e.syncJumpResending("", nil, 1); r != "unavailable" {
		t.Fatal(r)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatal("returned after", d)
	}
}

// A write this process sent above a large held value can still land on the jump
// host (the ssh client timed out, the remote write did not), so once a refusal
// raises jumpGen to the top the clock fallback must not go below it.
func TestTheClockFallbackStaysAboveTheResendsSent(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	held := time.Now().UnixMicro() + 1_000_000_000
	b.call = func(r D, _ string) (any, error) {
		if r["gen"].(int64) < held {
			return D{"changed": false, "stale": true, "held": float64(held)}, nil
		}
		return D{"changed": true}, nil
	}
	keys, certs, gen := e.lockJumpState()
	if r := e.syncJumpResending(keys, certs, gen); r != "synced" {
		t.Fatal(r)
	}
	p.jumpMu.Unlock()
	_, gens := jumpGens(b)
	sent := int64(gens[len(gens)-1])
	if sent != held+1 {
		t.Fatal(gens, held)
	}
	// A later refusal reports a damaged floor at the top: it is not followed.
	b.call = func(r D, _ string) (any, error) {
		return D{"changed": false, "stale": true, "held": float64(maxJumpGen - 1)}, nil
	}
	keys, certs, gen = e.lockJumpState()
	e.syncJumpResending(keys, certs, gen)
	p.jumpMu.Unlock()
	if p.jumpGen != gen {
		t.Fatal(p.jumpGen, gen)
	}
	// jumpGen at the top (from before #432) still falls back above the sends.
	p.jumpGen = maxJumpGen - 1
	for i := 0; i < 2; i++ {
		_, _, next := e.lockJumpState()
		p.jumpMu.Unlock()
		if next <= sent || next >= maxJumpGen-1 {
			t.Fatal(i, next, sent)
		}
		sent = next
		p.jumpGen = maxJumpGen - 1
	}
}

// A clock that stepped back after a send must not make the fallback repeat or
// undercut a generation already sent from the clock path.
func TestTheClockFallbackStaysAboveASendBeforeAClockStepBack(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	// The clock was an hour ahead when this generation went out.
	ahead := time.Now().UnixMicro() + 3_600_000_000
	p.jumpMu.Lock()
	if r := e.SyncJump("", nil, ahead); r != "synced" {
		t.Fatal(r)
	}
	p.jumpGen = maxJumpGen - 1
	p.jumpMu.Unlock()
	_, _, gen := e.lockJumpState()
	p.jumpMu.Unlock()
	if gen <= ahead || gen >= maxJumpGen-1 {
		t.Fatal(gen, ahead)
	}
}

// A generation at the top is not tracked: the fallback stays in range.
func TestTheClockFallbackIgnoresASendAtTheTop(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	p.jumpMu.Lock()
	if r := e.SyncJump("", nil, maxJumpGen-1); r != "synced" {
		t.Fatal(r)
	}
	p.jumpGen = maxJumpGen - 1
	p.jumpMu.Unlock()
	_, _, gen := e.lockJumpState()
	p.jumpMu.Unlock()
	if gen >= maxJumpGen-1 {
		t.Fatal(gen)
	}
}

// A send just below the top must not push the fallback to 2^53-1 and then out
// of range, where no later pass could be sent.
func TestTheClockFallbackStaysInRangeAfterASendJustBelowTheTop(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	p.jumpMu.Lock()
	if r := e.SyncJump("", nil, maxJumpGen-2); r != "synced" {
		t.Fatal(r)
	}
	p.jumpMu.Unlock()
	for i := 0; i < 3; i++ {
		p.jumpGen = maxJumpGen - 1
		_, _, gen := e.lockJumpState()
		r := e.SyncJump("", nil, gen)
		p.jumpMu.Unlock()
		if gen >= maxJumpGen-1 || r != "synced" {
			t.Fatal(i, gen, r)
		}
	}
}

// A send far above the clock (a resend above a damaged held value) must not
// keep the fallback at the top: once an operator repairs the jump host, syncs
// pass again and return to clock scale.
func TestTheClockFallbackReturnsToTheClockAfterARepair(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	b.call = func(r D, _ string) (any, error) {
		return D{"changed": false, "stale": true, "held": float64(maxJumpGen - 1)}, nil
	}
	p.jumpMu.Lock()
	if r := e.SyncJump("", nil, maxJumpGen-3); r != "stale" {
		t.Fatal(r)
	}
	p.jumpMu.Unlock()
	// The held value at the top is damage and is not followed (#432); start
	// from jumpGen at the top as a process from before that change would.
	if p.jumpGen == maxJumpGen-1 {
		t.Fatal(p.jumpGen)
	}
	p.jumpGen = maxJumpGen - 1
	// The operator resets the jump host to 0.
	held := map[any]int64{}
	b.call = func(r D, _ string) (any, error) {
		gen := r["gen"].(int64)
		if gen <= held[r["op"]] {
			return D{"changed": false, "stale": true, "held": float64(held[r["op"]])}, nil
		}
		held[r["op"]] = gen
		return D{"changed": true}, nil
	}
	for i := 0; i < 4; i++ {
		keys, certs, gen := e.lockJumpState()
		r := e.syncJumpResending(keys, certs, gen)
		p.jumpMu.Unlock()
		if r != "synced" || gen >= time.Now().UnixMicro()+maxJumpGenAhead {
			t.Fatal(i, gen, r)
		}
	}
}

// A send far above the clock must not hide a later send inside the window from
// the floor: the fallback stays above a write at now+1h that may still land.
func TestTheClockFallbackStaysAboveASendAfterAFarAheadSend(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	p.jumpMu.Lock()
	if r := e.SyncJump("", nil, maxJumpGen-3); r != "synced" {
		t.Fatal(r)
	}
	ahead := time.Now().UnixMicro() + 3_600_000_000
	if r := e.SyncJump("", nil, ahead); r != "synced" {
		t.Fatal(r)
	}
	p.jumpGen = maxJumpGen - 1
	p.jumpMu.Unlock()
	_, _, gen := e.lockJumpState()
	p.jumpMu.Unlock()
	if gen <= ahead || gen >= maxJumpGen-1 {
		t.Fatal(gen, ahead)
	}
}

// A send recorded before the clock stepped back more than maxJumpGenAhead still
// raises the fallback: the bound applies at record time, not when it is read.
func TestTheClockFallbackStaysAboveASendBeforeALongClockStepBack(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	sent := time.Now().UnixMicro() + 2*maxJumpGenAhead
	p.jumpMu.Lock()
	p.jumpSentGen = sent
	p.jumpGen = maxJumpGen - 1
	p.jumpMu.Unlock()
	_, _, gen := e.lockJumpState()
	p.jumpMu.Unlock()
	if gen <= sent || gen >= maxJumpGen-1 {
		t.Fatal(gen, sent)
	}
}

// After the clock stepped back more than maxJumpGenAhead, the normal +1 sends
// above the old clock-scale generations are still counted: the fallback stays
// above the last of them.
func TestTheClockFallbackStaysAboveNormalSendsAfterALongClockStepBack(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	held := map[any]int64{}
	b.call = func(r D, _ string) (any, error) {
		gen := r["gen"].(int64)
		if gen < held[r["op"]] {
			return D{"changed": false, "stale": true, "held": float64(held[r["op"]])}, nil
		}
		held[r["op"]] = gen
		return D{"changed": true}, nil
	}
	start := time.Now().UnixMicro() + 2*maxJumpGenAhead
	p.jumpMu.Lock()
	p.jumpSentGen, p.jumpGen = start, start
	p.jumpMu.Unlock()
	var last int64
	for i := 0; i < 3; i++ {
		keys, certs, gen := e.lockJumpState()
		if r := e.SyncJump(keys, certs, gen); r != "synced" {
			t.Fatal(i, r)
		}
		p.jumpMu.Unlock()
		last = gen
	}
	if last != start+3 {
		t.Fatal(last, start)
	}
	p.jumpMu.Lock()
	p.jumpGen = maxJumpGen - 1
	p.jumpMu.Unlock()
	_, _, gen := e.lockJumpState()
	p.jumpMu.Unlock()
	if gen <= last || gen >= maxJumpGen-1 {
		t.Fatal(gen, last)
	}
}

// Two top refusals after a long clock step back, with a normal send between
// them, never repeat a fallback number.
func TestTheClockFallbackDoesNotRepeatAfterALongClockStepBack(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	sent := time.Now().UnixMicro() + 2*maxJumpGenAhead
	p.jumpMu.Lock()
	p.jumpSentGen = sent
	p.jumpGen = maxJumpGen - 1
	p.jumpMu.Unlock()
	keys, certs, first := e.lockJumpState()
	if r := e.SyncJump(keys, certs, first); r != "synced" {
		t.Fatal(r)
	}
	p.jumpMu.Unlock()
	keys, certs, normal := e.lockJumpState()
	if r := e.SyncJump(keys, certs, normal); r != "synced" {
		t.Fatal(r)
	}
	p.jumpGen = maxJumpGen - 1
	p.jumpMu.Unlock()
	_, _, second := e.lockJumpState()
	p.jumpMu.Unlock()
	if first != sent+1 || normal != sent+2 || second <= normal || second >= maxJumpGen-1 {
		t.Fatal(first, normal, second, sent)
	}
}

// A held value far above the clock is a damaged sidecar (#432): a resend above
// it would climb into the top of the range and saturate the other sidecar, as
// keys.gen=2^53-2 with certs.gen=2^53-1 makes a resend write 2^53-1 into keys.gen.
func TestAHeldGenFarAboveTheClockCausesNoResend(t *testing.T) {
	for _, tc := range []struct {
		name, refuse, outcome string
		held                  int64
		ops                   []any
	}{
		{"keys", "sync", "stale", maxJumpGen - 2, []any{"sync"}},
		{"certs", "certs", "keys_only", maxJumpGen - 1, []any{"sync", "certs"}},
		{"day ahead", "sync", "stale", time.Now().UnixMicro() + 2*maxJumpGenAhead, []any{"sync"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, b := fixture(t)
			e := p.execution(context.Background())
			b.call = func(r D, _ string) (any, error) {
				if r["op"] == tc.refuse {
					return D{"changed": false, "stale": true, "held": float64(tc.held)}, nil
				}
				return D{"changed": true}, nil
			}
			keys, certs, gen := e.lockJumpState()
			r := e.syncJumpResending(keys, certs, gen)
			p.jumpMu.Unlock()
			if r != tc.outcome {
				t.Fatal(r)
			}
			if p.jumpGen != gen {
				t.Fatal(p.jumpGen, gen)
			}
			ops, gens := jumpGens(b)
			if fmt.Sprint(ops) != fmt.Sprint(tc.ops) {
				t.Fatal(ops, gens)
			}
			for _, g := range gens {
				if g != float64(gen) {
					t.Fatal(ops, gens)
				}
			}
		})
	}
}

// A held value only a little above the clock (a clock step back) still
// resends above it.
func TestAHeldGenSlightlyAboveTheClockStillResends(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	held := time.Now().UnixMicro() + int64(time.Hour/time.Microsecond)
	b.call = func(r D, _ string) (any, error) {
		if r["gen"].(int64) <= held {
			return D{"changed": false, "stale": true, "held": float64(held)}, nil
		}
		return D{"changed": true}, nil
	}
	keys, certs, gen := e.lockJumpState()
	r := e.syncJumpResending(keys, certs, gen)
	p.jumpMu.Unlock()
	if r != "synced" || p.jumpGen != held+1 {
		t.Fatal(r, p.jumpGen, held)
	}
}

// Refusals that each report a held value just under the bound must not move the
// bound: after a resend counted in jumpSentGen, the next held value of the same
// distance from the clock is still damage (#545).
func TestRefusalDrivenResendsDoNotMoveTheHeldDamageBound(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)
	held := time.Now().UnixMicro() + maxJumpGenAhead - 1_000_000
	b.call = func(r D, _ string) (any, error) {
		if r["gen"].(int64) <= held {
			return D{"changed": false, "stale": true, "held": float64(held)}, nil
		}
		return D{"changed": true}, nil
	}
	keys, certs, gen := e.lockJumpState()
	if r := e.syncJumpResending(keys, certs, gen); r != "synced" {
		t.Fatal(r)
	}
	p.jumpMu.Unlock()
	if p.jumpSentGen != held+1 {
		t.Fatal(p.jumpSentGen, held)
	}
	// The next sync's refusal reports a value above the first, still within a
	// day of jumpSentGen but beyond a day of the clock and the baseline.
	held += 2 * 3_600_000_000
	keys, certs, gen = e.lockJumpState()
	r := e.syncJumpResending(keys, certs, gen)
	p.jumpMu.Unlock()
	if r != "stale" || p.jumpGen > gen {
		t.Fatal(r, p.jumpGen, gen)
	}
	if !strings.Contains(logs.String(), "jump_sync_held_damaged") {
		t.Fatal(logs.String())
	}
}

// A held value exactly at the bound is followed with a held+1 resend; one above
// it is not.
func TestAHeldGenAtTheBoundResendsAndOneAboveDoesNot(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	p.jumpMu.Lock()
	p.jumpBaseGen = time.Now().UnixMicro() + 10*maxJumpGenAhead
	base := p.jumpBaseGen
	p.jumpMu.Unlock()
	e.raiseJumpGen(D{"held": float64(base + maxJumpGenAhead)})
	if p.jumpGen != base+maxJumpGenAhead {
		t.Fatal(p.jumpGen)
	}
	e.raiseJumpGen(D{"held": float64(base + maxJumpGenAhead + 1)})
	if p.jumpGen != base+maxJumpGenAhead {
		t.Fatal(p.jumpGen)
	}
}

// A high send that fails may still have written on the jump host, so it is
// counted before the call: after a top-of-range refusal, the clock fallback
// stays above it (#436).
func TestTheClockFallbackStaysAboveAHighSendThatFailed(t *testing.T) {
	p, b := fixture(t)
	e := p.execution(context.Background())
	b.call = func(D, string) (any, error) { return nil, errors.New("timed out") }
	high := time.Now().UnixMicro() + maxJumpGenAhead/2
	p.jumpMu.Lock()
	if r := e.SyncJump("", nil, high); r != "unavailable" {
		t.Fatal(r)
	}
	if p.jumpSentGen != high {
		t.Fatal(p.jumpSentGen, high)
	}
	p.jumpGen = maxJumpGen - 1
	p.jumpMu.Unlock()
	_, _, gen := e.lockJumpState()
	p.jumpMu.Unlock()
	if gen <= high || gen >= maxJumpGen-1 {
		t.Fatal(gen, high)
	}
}

func TestAKeyCopiedIntoAMachineRecordOpensOnlyThatMachine(t *testing.T) {
	p, _ := fixture(t)
	k := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICopyCopyCopyCopyCopyCopyCopyCopyCopy"
	a := seedMachine(p, "a", 10100)
	a["ssh_keys"] = []any{k}
	p.Store.Put("machines", 10100, 1, a)
	b := seedMachine(p, "b", 10101)
	b["ip"] = "10.200.1.11"
	p.Store.Put("machines", 10101, 1, b)
	text := jumpAuthorizedKeys(p.Store)
	if !strings.Contains(text, `permitopen="10.200.1.10:22" `+k) || strings.Contains(text, "10.200.1.11") {
		t.Fatalf("%q", text)
	}
	// The same key saved on the tenant opens the whole tenant.
	p.Store.Put("keys", "1-k", 1, D{"id": "k", "key": k})
	text = jumpAuthorizedKeys(p.Store)
	if !strings.Contains(text, `permitopen="10.200.1.10:22",permitopen="10.200.1.11:22" `+k) {
		t.Fatalf("%q", text)
	}
}

// A key copied into two machine records opens both, and not a third machine
// of the tenant whose record does not hold it.
func TestAKeyCopiedIntoTwoMachineRecordsOpensBoth(t *testing.T) {
	p, _ := fixture(t)
	k := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITwoTwoTwoTwoTwoTwoTwoTwoTwoTwoTwoTwo"
	a := seedMachine(p, "a", 10100)
	a["ssh_keys"] = []any{k}
	p.Store.Put("machines", 10100, 1, a)
	b := seedMachine(p, "b", 10101)
	b["ip"] = "10.200.1.11"
	b["ssh_keys"] = []any{k}
	p.Store.Put("machines", 10101, 1, b)
	c := seedMachine(p, "c", 10102)
	c["ip"] = "10.200.1.12"
	p.Store.Put("machines", 10102, 1, c)
	text := jumpAuthorizedKeys(p.Store)
	if !strings.Contains(text, `permitopen="10.200.1.10:22",permitopen="10.200.1.11:22" `+k) || strings.Contains(text, "10.200.1.12") {
		t.Fatalf("%q", text)
	}
}
