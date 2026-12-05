package carrel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A private site's agent relays its guests' reports: accepted for a machine
// carrel placed on that node with its token, refused for another source,
// another node's guest or a lab node (#1099).
func TestAPrivateAgentRelaysItsGuestsReports(t *testing.T) {
	e, _, _, _ := privateStateFixture(t)
	p := e.P
	p.reports = map[int]chan struct{}{}
	mux := http.NewServeMux()
	p.agentRoutes(mux, func(*http.Request, string) bool { return true })
	report := `{"vmid":10110,"token":"TOKEN-alice","initialization_status":"complete","application_status":"not_checked","checks":[],"boot_id":"00000000-0000-0000-0000-000000000000"}`
	post := func(node, kind, source, body string) int {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", "/sites/v1/agent/guest/"+kind+"?node="+node, strings.NewReader(`{"source":"`+source+`","body":`+body+`}`)))
		return w.Code
	}
	if code := post("s1-pve1", "status", "10.1.1.10", report); code != 200 {
		t.Fatal("a good relay", code)
	}
	if r := e.S.guestReport("10110"); r.InitializationStatus != "complete" {
		t.Fatal("the report was not stored", r)
	}
	// guest-access.py on a private guest asks through the same relay (#1387).
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/sites/v1/agent/guest/access?node=s1-pve1", strings.NewReader(`{"source":"10.1.1.10","body":{"vmid":10110,"token":"TOKEN-alice"}}`)))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"principals":`) || !strings.Contains(w.Body.String(), `"keys":`) {
		t.Fatal("an access relay", w.Code, w.Body.String())
	}
	for _, c := range []struct{ node, kind, source, body string }{
		{"s1-pve1", "status", "10.1.1.11", report},                                         // not a machine there
		{"s1-pve1", "status", "10.200.2.10", strings.ReplaceAll(report, "10110", "10210")}, // bob's lab guest
		{"pve1", "status", "10.200.1.11", report},                                          // a lab node
		{"s1-pve1", "other", "10.1.1.10", report},                                          // an unknown kind
		{"s1-pve1", "status", "10.1.1.10", strings.ReplaceAll(report, "TOKEN-alice", "TOKEN-bob")},
		{"s1-pve1", "access", "10.1.1.11", `{"vmid":10110,"token":"TOKEN-alice"}`}, // not a machine there
		{"s1-pve1", "access", "10.1.1.10", `{"vmid":10110,"token":"TOKEN-bob"}`},
	} {
		if code := post(c.node, c.kind, c.source, c.body); code != 403 {
			t.Error(c.node, c.kind, c.source, code)
		}
	}
}

// A private machine reports to its gateway and is probed by its node; a
// lab machine keeps the control plane for both.
func TestAPrivateMachineIsProbedByItsNode(t *testing.T) {
	e, _, alice, _ := privateStateFixture(t)
	b := &recordingBackend{}
	e.P.Backend = b
	tenant := find(e.S.Tenants(), func(t D) bool { return integer(t["n"]) == alice })
	m, _ := e.AllocateMachine(tenant, D{"name": "box", "node": "s1-pve1"})
	if !strings.HasPrefix(str(m["report_base"]), "http://10.1.") || !strings.HasSuffix(str(m["report_base"]), ".1:8080") {
		t.Fatal(m["report_base"])
	}
	if lab, _ := e.AllocateMachine(tenant, D{"name": "lab", "node": "pve1"}); lab["report_base"] != nil {
		t.Fatal("a lab machine got a report base")
	}
	e.sshProbe()(context.Background(), m)
	if got := b.sent["s1-pve1"]; len(got) != 1 || got[0]["op"] != "probe_ssh" || obj(got[0]["machine"])["ip"] != m["ip"] {
		t.Fatal(b.sent)
	}
	if _, leak := e.PublicMachine(m, nil)["report_base"]; leak {
		t.Fatal("a member sees the report base")
	}
}
