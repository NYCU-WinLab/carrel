package carrel

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// resetNode answers like a node for machine_reset_access: the VM's power,
// and the rewritten files for the reset action.
func resetNode(b *fakeBackend, power string, actions *[]D) {
	b.call = func(r D, _ string) (any, error) {
		switch r["op"] {
		case "status":
			return D{"status": power}, nil
		case "action":
			*actions = append(*actions, r)
			switch r["action"] {
			case "reset_access":
				return D{"cloud_init": D{"user": "#cloud-config\n{\"reset\":true}", "network": "{\"version\":2}"}}, nil
			case "shutdown", "stop":
				power = "stopped"
			case "start":
				power = "running"
			}
			return D{"power_state": power, "changed": true, "boot_changed": r["action"] == "start"}, nil
		}
		return D{}, nil
	}
}

func TestResetAccessStoresTheNewFilesAndRestartsARunningVM(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "running", &actions)
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	key := "ssh-ed25519 AAAAnew owner@laptop"
	r := e.ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{key}}, D{"sub": "alice"}, p.Store.TenantN(1))
	if r["restart"] != true || r["host_keys"] != "kept" {
		t.Fatal(r)
	}
	if len(actions) != 3 || actions[0]["action"] != "reset_access" || actions[1]["action"] != "shutdown" || actions[2]["action"] != "start" {
		t.Fatal("reset, then shutdown and start", actions)
	}
	if !equal(actions[0]["ssh_keys"], []any{key}) {
		t.Fatal(actions[0])
	}
	stored := e.cloudInitFiles(p.Store.Get("machines", "10100"))
	if stored["user"] != "#cloud-config\n{\"reset\":true}" {
		t.Fatal("the record must hold the bytes the node wrote", stored)
	}
	if !equal(actions[2]["cloud_init"], stored) {
		t.Fatal("the start must carry the new files", actions[2])
	}
	if !contains(arr(p.Store.Get("machines", "10100")["ssh_keys"]), key) {
		t.Fatal("the jump host admits a machine's keys, so the record keeps the new one")
	}
	if len(p.Store.Rows("SELECT at FROM audit WHERE tool='machine_reset_access'")) != 1 {
		t.Fatal("every reset is audited")
	}
}

func TestResetAccessStoresTheNewMetaOfAPinnedVM(t *testing.T) {
	p, b := fixture(t)
	seedMachine(p, "web", 10100)
	b.call = func(r D, _ string) (any, error) {
		switch r["op"] {
		case "status":
			return D{"status": "stopped"}, nil
		case "action":
			if r["action"] == "reset_access" {
				return D{"cloud_init": D{"user": "#cloud-config\n{}", "network": "{}", "meta": "instance-id: carrel-new\n"}}, nil
			}
		}
		return D{}, nil
	}
	e := p.execution(context.Background())
	e.ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAnew owner@laptop"}}, D{"sub": "alice"}, p.Store.TenantN(1))
	if got := e.cloudInitFiles(p.Store.Get("machines", "10100")); got["meta"] != "instance-id: carrel-new\n" {
		t.Fatal("the record must hold the new meta with the keys", got)
	}
}

func TestResetAccessOnAStoppedVMDoesNotStartIt(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "stopped", &actions)
	seedMachine(p, "web", 10100)
	r := p.execution(context.Background()).ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAnew"}}, D{}, p.Store.TenantN(1))
	if r["restart"] != false || len(actions) != 1 {
		t.Fatal("a stopped VM takes the keys at its next start", actions)
	}
}

func TestResetAccessDryRunChangesNothing(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "running", &actions)
	seedMachine(p, "web", 10100)
	r := p.execution(context.Background()).ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAnew"}, "dry_run": true}, D{}, p.Store.TenantN(1))
	if r["dry_run"] != true || r["restart"] != true || len(actions) != 0 {
		t.Fatal(r, actions)
	}
}

func TestResetAccessRefusals(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "running", &actions)
	seedMachine(p, "web", 10100)
	ct := seedMachine(p, "box", 10101)
	ct["kind"] = "ct"
	p.Store.Put("machines", 10101, 1, ct)
	iso := seedMachine(p, "inst", 10102)
	iso["guest_management"] = 0
	p.Store.Put("machines", 10102, 1, iso)
	e := p.execution(context.Background())
	key := []any{"ssh-ed25519 AAAAnew"}
	for name, a := range map[string]D{
		"wrong confirm": {"machine": "web", "confirm": "box", "ssh_keys": key},
		"a CT":          {"machine": "box", "confirm": "box", "ssh_keys": key},
		"an ISO VM":     {"machine": "inst", "confirm": "inst", "ssh_keys": key},
		"no key":        {"machine": "web", "confirm": "web"},
		"not a key":     {"machine": "web", "confirm": "web", "ssh_keys": []any{"command=\"sh\" ssh-ed25519 AAAA"}},
	} {
		if attempt(func() { e.ResetAccess(a, D{}, p.Store.TenantN(1)) }) == nil {
			t.Fatal("accepted", name)
		}
	}
	if len(actions) != 0 {
		t.Fatal("a refusal must not reach the node", actions)
	}
}

func TestResetAccessNeverForcesAMachineOff(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "running", &actions)
	next := b.call
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "action" && r["action"] == "shutdown" {
			actions = append(actions, r)
			return nil, errors.New("shutdown timed out")
		}
		return next(r, target)
	}
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	if attempt(func() {
		e.ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAnew"}}, D{}, p.Store.TenantN(1))
	}) == nil {
		t.Fatal("a failed shutdown must fail the reset")
	}
	for _, a := range actions {
		if a["action"] == "stop" || a["action"] == "start" {
			t.Fatal("forced off or started after a failed shutdown", actions)
		}
	}
	if e.cloudInitFiles(p.Store.Get("machines", "10100"))["user"] != "#cloud-config\n{\"reset\":true}" {
		t.Fatal("the keys are saved for the next start")
	}
}

func TestResetAccessReadsTheFilesWhenTheNodeReplaysItsAnswer(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "stopped", &actions)
	next := b.call
	reads := 0
	b.call = func(r D, target string) (any, error) {
		switch {
		case r["op"] == "action" && r["action"] == "reset_access":
			// A journal replay: the node strips the files from it.
			return D{}, nil
		case r["op"] == "cloud_init_read":
			reads++
			return D{"cloud_init": D{"user": "#cloud-config\n# carrel reset x\n{}", "network": "{}"}}, nil
		}
		return next(r, target)
	}
	seedMachine(p, "web", 10100)
	p.execution(context.Background()).ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAnew"}}, D{}, p.Store.TenantN(1))
	if reads != 1 || p.execution(context.Background()).cloudInitFiles(p.Store.Get("machines", "10100"))["user"] != "#cloud-config\n# carrel reset x\n{}" {
		t.Fatal("the record must hold what the node has", reads)
	}
}

func TestResetAccessBoundsAndDeduplicatesTheMachinesKeys(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "stopped", &actions)
	m := seedMachine(p, "web", 10100)
	full := []any{}
	for i := 0; i < maxMachineKeys; i++ {
		full = append(full, "ssh-ed25519 AAAA"+string(rune('a'+i%26))+string(rune('a'+i/26))+" n")
	}
	m["ssh_keys"] = full
	p.Store.Put("machines", 10100, 1, m)
	e := p.execution(context.Background())
	// The same key under another comment is not a new key.
	e.ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAaa other"}}, D{}, p.Store.TenantN(1))
	if len(arr(p.Store.Get("machines", "10100")["ssh_keys"])) != maxMachineKeys {
		t.Fatal("a known key was added twice")
	}
	if attempt(func() {
		e.ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAzzz"}}, D{}, p.Store.TenantN(1))
	}) == nil {
		t.Fatal("accepted a 51st key")
	}
}

func TestResetAccessInAnOperationKeepsItsKeysAndResumesTheRestart(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "running", &actions)
	next := b.call
	startFails := true
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "action" && r["action"] == "start" && startFails {
			actions = append(actions, r)
			return nil, errors.New("start failed")
		}
		return next(r, target)
	}
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	e.Op = D{"id": "op-reset-1", "tenant_n": 1, "tool": "machine_reset_access"}
	a := D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAnew"}}
	if attempt(func() { e.ResetAccess(a, D{}, p.Store.TenantN(1)) }) == nil {
		t.Fatal("the failed start must fail the attempt")
	}
	first := str(actions[0]["reset_id"])
	if !equal(actions[0]["ssh_keys"], []any{"ssh-ed25519 AAAAnew"}) || first == "" {
		t.Fatal("the first attempt sends its keys and an ID", actions[0])
	}
	// The retry finds the VM shut down and still starts it, with the same ID.
	startFails, actions = false, nil
	r := e.ResetAccess(a, D{}, p.Store.TenantN(1))
	if r["restart"] != true || actions[0]["reset_id"] != first || actions[len(actions)-1]["action"] != "start" {
		t.Fatal("the retry must resume the reset", r, actions)
	}
}

func TestResetAccessLogsANoticeForTheAlerts(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	p, b := fixture(t)
	var actions []D
	resetNode(b, "stopped", &actions)
	seedMachine(p, "web", 10100)
	p.execution(context.Background()).ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAnew"}}, D{"username": "alice"}, p.Store.TenantN(1))
	out := buf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "machine_access_reset") || !strings.Contains(out, "machine=web") || !strings.Contains(out, "actor=alice") {
		t.Fatal("a reset must leave the WARN notice", out)
	}
	if strings.Contains(out, "AAAAnew") {
		t.Fatal("the notice must not carry key material", out)
	}
	// golem titles an incident with the message only (#821).
	if !strings.Contains(out, `msg="machine_access_reset: tenant 1 machine web by alice, 1 key added, `) {
		t.Fatal("the message must name the tenant, machine, actor and key count", out)
	}
}

func TestResetAccessRetryResumesAfterTheTenantDeletesItsLastSavedKey(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "running", &actions)
	next := b.call
	startFails := true
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "action" && r["action"] == "start" && startFails {
			return nil, errors.New("start failed")
		}
		return next(r, target)
	}
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	e.Op = D{"id": "op-reset-2", "tenant_n": 1, "tool": "machine_reset_access"}
	a := D{"machine": "web", "confirm": "web"}
	p.Store.Put("keys", "k1", 1, D{"id": "k1", "key": "ssh-ed25519 AAAAsaved"})
	if attempt(func() { e.ResetAccess(a, D{}, p.Store.TenantN(1)) }) == nil {
		t.Fatal("the failed start must fail the attempt")
	}
	// The tenant removes its last saved key, then the operation retries.
	p.Store.Exec("DELETE FROM objects WHERE kind='keys'")
	startFails, actions = false, nil
	r := e.ResetAccess(a, D{}, p.Store.TenantN(1))
	if r["restart"] != true || actions[0]["reset_id"] == "" || !equal(actions[0]["ssh_keys"], []any{"ssh-ed25519 AAAAsaved"}) {
		t.Fatal("the retry must resume with the saved keys", r, actions)
	}
}

func TestResetAccessRetryResumesWithMoreThan20SavedKeys(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "stopped", &actions)
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	e.Op = D{"id": "op-reset-3", "tenant_n": 1, "tool": "machine_reset_access",
		"reset": D{"id": "r1", "keys": []any{"ssh-ed25519 AAAAone"}, "restart": false}}
	for i := 0; i < 21; i++ {
		id := "k" + string(rune('a'+i))
		p.Store.Put("keys", id, 1, D{"id": id, "key": "ssh-ed25519 AAAA" + id})
	}
	e.ResetAccess(D{"machine": "web", "confirm": "web"}, D{}, p.Store.TenantN(1))
	if len(actions) != 1 || actions[0]["reset_id"] != "r1" || !equal(actions[0]["ssh_keys"], []any{"ssh-ed25519 AAAAone"}) {
		t.Fatal(actions)
	}
}

func TestResetAccessTwiceOnAStoppedVMSendsBothKeys(t *testing.T) {
	p, b := fixture(t)
	var actions []D
	resetNode(b, "stopped", &actions)
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	e.ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAa"}}, D{}, p.Store.TenantN(1))
	e.ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAb"}}, D{}, p.Store.TenantN(1))
	if !equal(actions[1]["ssh_keys"], []any{"ssh-ed25519 AAAAb", "ssh-ed25519 AAAAa"}) {
		t.Fatal("key A must still reach the guest", actions[1]["ssh_keys"])
	}
	// A boot consumes the reset: the next one carries only its own key.
	e.PowerMachine(e.Machine(p.Store.TenantN(1), "web"), D{"action": "start"}, p.Store.TenantN(1))
	e.PowerMachine(e.Machine(p.Store.TenantN(1), "web"), D{"action": "shutdown"}, p.Store.TenantN(1))
	actions = nil
	e.ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAc"}}, D{}, p.Store.TenantN(1))
	if !equal(actions[0]["ssh_keys"], []any{"ssh-ed25519 AAAAc"}) {
		t.Fatal(actions[0]["ssh_keys"])
	}
}

// A reset that does not start the VM waits for no guest report (issue #832).
func TestResetAccessOnAStoppedVMNotReadyDoesNotWaitForTheGuest(t *testing.T) {
	for _, state := range []string{"initializing", "needs_owner_fix"} {
		t.Run(state, func(t *testing.T) {
			p, b := fixture(t)
			var actions []D
			resetNode(b, "stopped", &actions)
			m := seedMachine(p, "web", 10100)
			m["state"] = state
			p.Store.Put("machines", 10100, 1, m)
			runQueue(p)
			r := p.Execute(context.Background(), "machine_reset_access", D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAnew"}, "wait_seconds": 0}, person("alice", false))
			op := awaitState(t, p, str(obj(r["operation"])["id"]), "succeeded")
			if obj(op["error"])["code"] == "guest_not_ready" || b.count("action") != 1 {
				t.Fatal("no wait and no start for a stopped VM", op, actions)
			}
		})
	}
}

const resetTestCA = "ssh-ed25519 AAAAca lab-ca"

func resetCAArgs() D {
	return D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAnew"}}
}

func TestResetAccessInstallsTheCAOnAPreCAVM(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHUserCA = resetTestCA
	var actions []D
	resetNode(b, "stopped", &actions)
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	w := D{"sub": "alice", "username": "alice"}
	if plan := e.ResetAccess(merge(resetCAArgs(), D{"dry_run": true}), w, p.Store.TenantN(1)); plan["ca"] != "installed" || len(actions) != 0 {
		t.Fatal("the dry run plans the CA", plan, actions)
	}
	e.ResetAccess(resetCAArgs(), w, p.Store.TenantN(1))
	a := actions[0]
	if a["ssh_user_ca"] != resetTestCA || a["readiness_token"] != "test-token" || a["ca_principal"] != "alice" {
		t.Fatal(a)
	}
	m := p.Store.Get("machines", "10100")
	if m["ssh_user_ca"] != resetTestCA || !equal(m["ca_principals"], []any{"alice"}) || m["ca_sync"] != "pull" || m["ca_backfilled"] != nil || m["ca_created"] != nil {
		t.Fatal(m)
	}
}

func TestResetAccessFailedNodeCallLeavesTheCAOffTheRecord(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHUserCA = resetTestCA
	b.call = func(r D, _ string) (any, error) {
		if r["op"] == "status" {
			return D{"status": "stopped"}, nil
		}
		if r["op"] == "action" {
			return nil, errors.New("node down")
		}
		return D{}, nil
	}
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	if attempt(func() { e.ResetAccess(resetCAArgs(), D{"username": "alice"}, p.Store.TenantN(1)) }) == nil {
		t.Fatal("the node failure must surface")
	}
	if m := p.Store.Get("machines", "10100"); m["ssh_user_ca"] != nil || m["ca_principals"] != nil || m["ca_sync"] != nil {
		t.Fatal(m)
	}
}

func TestResetAccessRetryResendsTheSavedCA(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHUserCA = resetTestCA
	var actions []D
	resetNode(b, "stopped", &actions)
	next := b.call
	fail := true
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "action" && r["action"] == "reset_access" && fail {
			actions = append(actions, r)
			return nil, errors.New("node down")
		}
		return next(r, target)
	}
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	e.Op = D{"id": "op-reset-ca", "tenant_n": 1, "tool": "machine_reset_access"}
	if attempt(func() { e.ResetAccess(resetCAArgs(), D{"username": "alice"}, p.Store.TenantN(1)) }) == nil {
		t.Fatal("the node failure must surface")
	}
	// The config and the caller change before the retry; the saved values win.
	p.Config.SSHUserCA, fail = "", false
	e.ResetAccess(resetCAArgs(), D{"username": "bob"}, p.Store.TenantN(1))
	if len(actions) != 2 || !equal(actions[0]["ssh_user_ca"], actions[1]["ssh_user_ca"]) || actions[1]["ca_principal"] != "alice" || actions[1]["readiness_token"] != "test-token" {
		t.Fatal(actions)
	}
	if m := p.Store.Get("machines", "10100"); m["ssh_user_ca"] != resetTestCA || !equal(m["ca_principals"], []any{"alice"}) {
		t.Fatal(m)
	}
}

func TestResetAccessSendsNoCAWhenItDoesNotApply(t *testing.T) {
	for name, setup := range map[string]func(p *Platform, m D){
		"already has a CA": func(p *Platform, m D) { m["ssh_user_ca"] = "old-ca"; m["ca_principals"] = []any{"x"} },
		"no CA configured": func(p *Platform, m D) { p.Config.SSHUserCA = "" },
		"no token":         func(p *Platform, m D) { delete(m, "readiness_token") },
	} {
		t.Run(name, func(t *testing.T) {
			p, b := fixture(t)
			p.Config.SSHUserCA = resetTestCA
			var actions []D
			resetNode(b, "stopped", &actions)
			m := seedMachine(p, "web", 10100)
			setup(p, m)
			p.Store.Put("machines", 10100, 1, m)
			p.execution(context.Background()).ResetAccess(resetCAArgs(), D{"username": "alice"}, p.Store.TenantN(1))
			a := actions[0]
			if a["ssh_user_ca"] != nil || a["readiness_token"] != nil || a["ca_principal"] != nil {
				t.Fatal(a)
			}
			got := p.Store.Get("machines", "10100")
			if got["ssh_user_ca"] != m["ssh_user_ca"] || got["ca_sync"] != nil {
				t.Fatal(got)
			}
		})
	}
}

// A second reset before the first boot rebuilds the node's file without the
// first reset's written files, so it must send the CA again (#1453).
func TestResetAccessTwiceOnAStoppedPreCAVMResendsTheCA(t *testing.T) {
	p, b := fixture(t)
	p.Config.SSHUserCA = resetTestCA
	var actions []D
	resetNode(b, "stopped", &actions)
	seedMachine(p, "web", 10100)
	e := p.execution(context.Background())
	e.ResetAccess(resetCAArgs(), D{"username": "alice"}, p.Store.TenantN(1))
	// Another caller, and the CA config gone: the recorded values still go.
	p.Config.SSHUserCA = ""
	e.ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAb"}}, D{"username": "bob"}, p.Store.TenantN(1))
	a := actions[1]
	if a["ssh_user_ca"] != resetTestCA || a["readiness_token"] != "test-token" || a["ca_principal"] != "alice" {
		t.Fatal("the second reset must carry the CA", a)
	}
	if m := p.Store.Get("machines", "10100"); !equal(m["ca_principals"], []any{"alice"}) || m["pending_reset_ca"] != true {
		t.Fatal(m)
	}
	// A boot consumes the reset: the next one sends no CA.
	e.PowerMachine(e.Machine(p.Store.TenantN(1), "web"), D{"action": "start"}, p.Store.TenantN(1))
	e.PowerMachine(e.Machine(p.Store.TenantN(1), "web"), D{"action": "shutdown"}, p.Store.TenantN(1))
	if m := p.Store.Get("machines", "10100"); m["pending_reset_ca"] != nil {
		t.Fatal(m)
	}
	actions = nil
	e.ResetAccess(D{"machine": "web", "confirm": "web", "ssh_keys": []any{"ssh-ed25519 AAAAc"}}, D{"username": "alice"}, p.Store.TenantN(1))
	if actions[0]["ssh_user_ca"] != nil {
		t.Fatal(actions[0])
	}
}
