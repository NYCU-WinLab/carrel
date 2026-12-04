package carrel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testHostToken = "cfh_test-host-token"

func serviceFixture(t *testing.T) (*Platform, *App) {
	t.Helper()
	p, _ := fixture(t)
	p.Config.ServiceHosts = []ServiceHostConfig{{Name: "fn01", Router: "10.200.0.20:8090", TokenSHA256: digest(testHostToken)}}
	// A preview's address is a name under the tenant's domain (#990).
	p.Config.CloudflareZone, p.Config.CloudflareToken = "test", "test"
	return p, NewApp(p, nil)
}

// hostCall sends a host agent's request from the infra network.
func hostCall(t *testing.T, a *App, method, path, token, body string) (int, D) {
	t.Helper()
	req := httptest.NewRequest(method, "http://10.200.0.3:8080"+path, strings.NewReader(body))
	req.RemoteAddr = "10.200.0.20:40000"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	out := D{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func report(t *testing.T, a *App, inventory string) {
	t.Helper()
	if code, out := hostCall(t, a, "POST", "/services/v1/agent/report", testHostToken, inventory); code != 200 {
		t.Fatalf("report: %d %v", code, out)
	}
}

func hostState(t *testing.T, a *App) D {
	t.Helper()
	code, out := hostCall(t, a, "GET", "/services/v1/agent/state?since=-1", testHostToken, "")
	if code != 200 {
		t.Fatalf("state: %d %v", code, out)
	}
	return out
}

func TestServiceDeployBuildRollbackRemove(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	call := func(tool string, args D) D { return a.Call(context.Background(), tool, args, alice) }

	r := call("service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1", "port": 9000})
	assertOK(t, r)
	if r["state"] != "building" || obj(r["service"])["pending"] != "v1" {
		t.Fatalf("deploy %v", r)
	}
	// A second deploy waits for the first build.
	assertCode(t, call("service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:2"}), "conflict")

	state := hostState(t, a)
	fns := arr(state["services"])
	if len(fns) != 1 {
		t.Fatalf("state %v", state)
	}
	f := obj(fns[0])
	if f["id"] != "t1-hook" || f["current"] != nil {
		t.Fatalf("desired %v", f)
	}
	v := obj(arr(f["versions"])[0])
	if v["version"] != "v1" || v["image"] != "ghcr.io/alice/hook:1" || integer(v["port"]) != 9000 || v["mode"] != "reuse" || integer(v["max_instances"]) != 1 {
		t.Fatalf("desired version %v", v)
	}

	// The host built v1: it becomes current.
	report(t, a, `{"revision":1,"services":[{"id":"t1-hook","versions":[{"version":"v1","state":"ready","bytes":1073741824,"digest":"sha256:`+strings.Repeat("a", 64)+`"}]}]}`)
	got := obj(call("service_get", D{"service": "hook"})["service"])
	if got["state"] != "deployed" || got["current"] != "v1" || got["pending"] != nil || got["host"] != "connected" || got["image"] != "ghcr.io/alice/hook:1" {
		t.Fatalf("after build %v", got)
	}
	if obj(hostState(t, a)["services"].([]any)[0])["current"] != "v1" {
		t.Fatal("state does not name v1 current")
	}
	quota := call("quota_get", D{})
	if used := obj(obj(quota["quota"])["used"]); integer(used["services"]) != 1 || num(used["service_gb"]) != 1 {
		t.Fatalf("quota %v", quota)
	}

	// v2 fails: v1 stays current and the state stops naming v2.
	assertOK(t, call("service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:2"}))
	report(t, a, `{"revision":2,"services":[{"id":"t1-hook","current":"v1","versions":[{"version":"v1","state":"ready","bytes":1073741824},{"version":"v2","state":"failed","error":"pull failed"}]}]}`)
	got = obj(call("service_get", D{"service": "hook"})["service"])
	if got["current"] != "v1" || got["pending"] != nil || got["state"] != "deployed" {
		t.Fatalf("after a failed build %v", got)
	}
	if versions := arr(obj(arr(hostState(t, a)["services"])[0])["versions"]); len(versions) != 1 {
		t.Fatalf("a failed version is still desired: %v", versions)
	}

	// v3 builds; rollback returns to v1 without a build.
	assertOK(t, call("service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:3"}))
	report(t, a, `{"revision":3,"services":[{"id":"t1-hook","current":"v1","versions":[{"version":"v1","state":"ready"},{"version":"v3","state":"ready"}]}]}`)
	got = obj(call("service_get", D{"service": "hook"})["service"])
	if got["current"] != "v3" || got["previous"] != "v1" {
		t.Fatalf("after v3 %v", got)
	}
	r = call("service_rollback", D{"service": "hook"})
	assertOK(t, r)
	if f := obj(r["service"]); f["current"] != "v1" || f["previous"] != "v3" {
		t.Fatalf("rollback %v", r)
	}

	assertCode(t, call("service_remove", D{"service": "hook", "confirm": "nope"}), "invalid")
	assertOK(t, call("service_remove", D{"service": "hook", "confirm": "hook"}))
	if fns := arr(hostState(t, a)["services"]); len(fns) != 0 {
		t.Fatalf("removed service still desired: %v", fns)
	}
	if n := len(p.Store.Objects("service_versions")); n != 0 {
		t.Fatalf("%d versions left", n)
	}
	// A late report about a removed service changes nothing.
	report(t, a, `{"revision":9,"services":[{"id":"t1-hook","versions":[{"version":"v3","state":"ready"}]}]}`)
	assertCode(t, call("service_get", D{"service": "hook"}), "not_found")
}

func TestServiceHostAccess(t *testing.T) {
	_, a := serviceFixture(t)
	for _, token := range []string{"", "cfh_wrong", "cdt_" + testHostToken[4:], testHostToken + "x"} {
		if code, _ := hostCall(t, a, "GET", "/services/v1/agent/state?since=-1", token, ""); code != 403 {
			t.Fatalf("token %q: %d", token, code)
		}
	}
	// The token works only from its host's address: a tenant machine on
	// 10.200.0.0/16 passes the infra gate but not this.
	req0 := httptest.NewRequest("GET", "http://10.200.0.3:8080/services/v1/agent/state?since=-1", nil)
	req0.RemoteAddr = "10.200.1.10:40000"
	req0.Header.Set("Authorization", "Bearer "+testHostToken)
	w0 := httptest.NewRecorder()
	a.ServeHTTP(w0, req0)
	if w0.Code != 403 {
		t.Fatalf("a tenant machine with the token: %d", w0.Code)
	}
	// Only the infra network reaches the agent paths, whatever the token.
	req := httptest.NewRequest("GET", "https://carrel.test/services/v1/agent/state?since=-1", nil)
	req.Header.Set("Authorization", "Bearer "+testHostToken)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("public request: %d", w.Code)
	}
}

func TestServiceReportTouchesOnlyItsHost(t *testing.T) {
	p, a := serviceFixture(t)
	p.Config.ServiceHosts = append(p.Config.ServiceHosts, ServiceHostConfig{Name: "fn02", Router: "10.200.0.20:8091", TokenSHA256: digest("cfh_other")})
	alice := person("alice", false)
	assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "hook", "image": "x/y:1"}, alice))
	// Another host cannot mark fn01's version built.
	if code, _ := hostCall(t, a, "POST", "/services/v1/agent/report", "cfh_other", `{"services":[{"id":"t1-hook","versions":[{"version":"v1","state":"ready"}]}]}`); code != 200 {
		t.Fatal(code)
	}
	if f := obj(a.Call(context.Background(), "service_get", D{"service": "hook"}, alice)["service"]); f["pending"] != "v1" {
		t.Fatalf("another host's report changed the service: %v", f)
	}
	if code, out := hostCall(t, a, "GET", "/services/v1/agent/state?since=-1", "cfh_other", ""); code != 200 || len(arr(out["services"])) != 0 {
		t.Fatalf("fn02 sees %v", out)
	}
	// Bad values in a report are ignored.
	report(t, a, `{"services":[{"id":"t1-hook","current":"../x","versions":[{"version":"../v1","state":"ready"},{"version":"v1","state":"ready","bytes":-5,"digest":"md5:1"}]}]}`)
	v := p.Store.Get("service_versions", "1-hook/v1")
	if v["state"] != "ready" || v["bytes"] != nil || v["digest"] != nil {
		t.Fatalf("version %v", v)
	}
}

func TestServiceDeployLimits(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	call := func(args D) D { return a.Call(context.Background(), "service_deploy", args, alice) }
	assertCode(t, call(D{"name": "x", "image": "a/b", "memory_mb": 4096}), "invalid")
	assertCode(t, call(D{"name": "x", "image": "a/b", "instance": "fresh", "max_instances": 11}), "invalid")
	assertCode(t, call(D{"name": "x", "image": "a/b", "timeout_seconds": 3601}), "invalid")
	assertCode(t, call(D{"name": "x", "image": "a b"}), "invalid")
	r := call(D{"name": "x", "image": "a/b", "instance": "fresh", "dry_run": true})
	assertOK(t, r)
	if len(p.Store.Objects("services")) != 0 {
		t.Fatal("dry run wrote a service")
	}
	p.Store.Exec(`UPDATE tenants SET quota=json_set(quota,'$.services',0) WHERE n=1`)
	assertCode(t, call(D{"name": "x", "image": "a/b"}), "quota_exceeded")
	p.Config.ServiceHosts = nil
	p.Store.Exec(`UPDATE tenants SET quota=json_set(quota,'$.services',5) WHERE n=1`)
	assertCode(t, call(D{"name": "x", "image": "a/b"}), "unsupported")
}

func TestServiceStateWaitsForAChange(t *testing.T) {
	p, a := serviceFixture(t)
	revision := p.Store.serviceRevision()
	done := make(chan D)
	go func() {
		_, out := hostCall(t, a, "GET", "/services/v1/agent/state?since="+json.Number(strings.TrimSpace(string(encoded(revision)))).String(), testHostToken, "")
		done <- out
	}()
	assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "hook", "image": "x/y:1"}, person("alice", false)))
	out := <-done
	if integer(out["revision"]) <= int(revision) || len(arr(out["services"])) != 1 {
		t.Fatalf("long poll answered %v", out)
	}
}

func TestServiceVersionsAreNeverReused(t *testing.T) {
	_, a := serviceFixture(t)
	alice := person("alice", false)
	call := func(tool string, args D) D { return a.Call(context.Background(), tool, args, alice) }
	assertOK(t, call("service_deploy", D{"name": "hook", "image": "x/old:1"}))
	report(t, a, `{"services":[{"id":"t1-hook","versions":[{"version":"v1","state":"ready"}]}]}`)
	assertOK(t, call("service_remove", D{"service": "hook", "confirm": "hook"}))
	r := call("service_deploy", D{"name": "hook", "image": "x/new:1"})
	assertOK(t, r)
	if pending := obj(r["service"])["pending"]; pending == "v1" {
		t.Fatal("a removed service's version name came back")
	}
	// A late report of the old v1 does not make anything current.
	report(t, a, `{"services":[{"id":"t1-hook","current":"v1","versions":[{"version":"v1","state":"ready"}]}]}`)
	if f := obj(call("service_get", D{"service": "hook"})["service"]); f["current"] != nil || f["state"] != "building" {
		t.Fatalf("old report changed the new service: %v", f)
	}
}

func TestServiceBuildsHoldQuota(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	p.Store.Exec(`UPDATE tenants SET quota=json_set(quota,'$.service_gb',6) WHERE n=1`)
	call := func(name string) D {
		return a.Call(context.Background(), "service_deploy", D{"name": name, "image": "x/y:1"}, alice)
	}
	// Each build holds 2.5 GiB at 512 MiB until its size is known.
	assertOK(t, call("a"))
	assertOK(t, call("b"))
	assertCode(t, call("c"), "quota_exceeded")
	// A reported size replaces the reserve.
	report(t, a, `{"services":[{"id":"t1-a","versions":[{"version":"v1","state":"ready","bytes":536870912}]}]}`)
	assertOK(t, call("c"))
}

// A suspended tenant's service must stop answering on its domains: unlike
// a machine, a service wakes on any request.
func TestServiceRoutesSkipSuspendedTenants(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1", "port": 9000}, alice))
	e := p.execution(context.Background())
	if routes := e.serviceRoutes(); len(routes) != 1 || routes[0]["host_id"] != "t1-hook" {
		t.Fatalf("routes %v", routes)
	}
	p.Store.Exec("UPDATE tenants SET status='suspended' WHERE n=1")
	if routes := e.serviceRoutes(); len(routes) != 0 {
		t.Fatalf("suspended tenant still routed: %v", routes)
	}
}

func TestServiceLogsAskTheHost(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1"}, alice))
	done := make(chan D, 1)
	go func() {
		done <- a.Call(context.Background(), "service_logs", D{"service": "hook", "since_seconds": 60, "max_bytes": 100}, alice)
	}()
	code, asked := hostCall(t, a, "GET", "/services/v1/agent/logs", testHostToken, "")
	reqs := arr(asked["requests"])
	if code != 200 || len(reqs) != 1 {
		t.Fatalf("requests: %d %v", code, asked)
	}
	req := obj(reqs[0])
	if req["service"] != "t1-hook" || integer(req["max_bytes"]) != 100 || req["build"] != false || int64(integer(req["since"])) < time.Now().Unix()-61 {
		t.Fatalf("request %v", req)
	}
	// Another host's token cannot answer it, and a tenant machine cannot ask.
	p.Config.ServiceHosts = append(p.Config.ServiceHosts, ServiceHostConfig{Name: "fn02", Router: "10.200.0.20:8091", TokenSHA256: digest("cfh_other")})
	if code, _ := hostCall(t, a, "POST", "/services/v1/agent/logs", "cfh_other", `{"id":"`+str(req["id"])+`","text":"forged\n"}`); code != 200 {
		t.Fatalf("other host: %d", code)
	}
	if code, _ := hostCall(t, a, "POST", "/services/v1/agent/logs", testHostToken, `{"id":"`+str(req["id"])+`","text":"2026-11-13T00:00:00.000Z hello\n"}`); code != 200 {
		t.Fatalf("answer: %d", code)
	}
	r := <-done
	assertOK(t, r)
	if r["log"] != "2026-11-13T00:00:00.000Z hello\n" {
		t.Fatalf("logs %v", r)
	}
}

func TestServiceLogsWhenTheHostIsAway(t *testing.T) {
	p, a := serviceFixture(t)
	old := serviceLogWait
	serviceLogWait = 50 * time.Millisecond
	defer func() { serviceLogWait = old }()
	alice := person("alice", false)
	assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1"}, alice))
	assertCode(t, a.Call(context.Background(), "service_logs", D{"service": "hook"}, alice), "unavailable")
	// The unanswered request is gone, not handed to the next poll.
	if len(p.fnLogs.waiting["fn01"]) != 0 || len(p.fnLogs.asked) != 0 {
		t.Fatalf("stale request %v", p.fnLogs.waiting)
	}
}

// Requests a host never collected leave nothing behind, in any order.
func TestServiceLogRequestsAreReleased(t *testing.T) {
	var l serviceLogs
	old := serviceLogWait
	serviceLogWait = 20 * time.Millisecond
	defer func() { serviceLogWait = old }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	for i := 0; i < 50; i++ {
		go func() {
			l.ask(ctx, "fn01", D{"id": randomID()})
			done <- struct{}{}
		}()
	}
	cancel()
	for i := 0; i < 50; i++ {
		<-done
	}
	if len(l.waiting) != 0 || len(l.asked) != 0 {
		t.Fatalf("left behind: %d hosts, %d asks", len(l.waiting), len(l.asked))
	}
}

// The largest log of the worst characters for JSON still gets through.
func TestServiceLogsLargestAnswerFits(t *testing.T) {
	_, a := serviceFixture(t)
	alice := person("alice", false)
	assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1"}, alice))
	done := make(chan D, 1)
	go func() {
		done <- a.Call(context.Background(), "service_logs", D{"service": "hook", "max_bytes": serviceLogMax}, alice)
	}()
	_, asked := hostCall(t, a, "GET", "/services/v1/agent/logs", testHostToken, "")
	text := strings.Repeat("<\x1b", serviceLogMax/2)
	body, _ := json.Marshal(D{"id": obj(arr(asked["requests"])[0])["id"], "text": text})
	if code, out := hostCall(t, a, "POST", "/services/v1/agent/logs", testHostToken, string(body)); code != 200 {
		t.Fatalf("answer of %d bytes: %d %v", len(body), code, out)
	}
	r := <-done
	assertOK(t, r)
	if r["log"] != text {
		t.Fatalf("log of %d bytes", len(str(r["log"])))
	}
}

// A host's read error can name its paths: the member sees a fixed message.
func TestServiceLogsHideTheHostError(t *testing.T) {
	_, a := serviceFixture(t)
	alice := person("alice", false)
	assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1"}, alice))
	done := make(chan D, 1)
	go func() { done <- a.Call(context.Background(), "service_logs", D{"service": "hook"}, alice) }()
	_, asked := hostCall(t, a, "GET", "/services/v1/agent/logs", testHostToken, "")
	body, _ := json.Marshal(D{"id": obj(arr(asked["requests"])[0])["id"], "error": "openat2 /srv/services/t1-hook/log: permission denied"})
	if code, out := hostCall(t, a, "POST", "/services/v1/agent/logs", testHostToken, string(body)); code != 200 {
		t.Fatalf("answer: %d %v", code, out)
	}
	r := <-done
	assertCode(t, r, "unavailable")
	if out, _ := json.Marshal(r); strings.Contains(string(out), "/srv/") || strings.Contains(string(out), "openat2") {
		t.Fatalf("host error reached the member: %s", out)
	}
}

const testEnvKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" // 32 bytes

// putEnv uploads an environment file to a service_env link, from outside.
func putEnv(t *testing.T, a *App, link, body string) (int, D) {
	t.Helper()
	req := httptest.NewRequest("PUT", link, strings.NewReader(body))
	req.RemoteAddr = "198.51.100.7:40000"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	out := D{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestServiceEnvUploadBuildsAVersion(t *testing.T) {
	p, a := serviceFixture(t)
	p.Config.ServiceEnvKey = testEnvKey
	alice := person("alice", false)
	call := func(tool string, args D) D { return a.Call(context.Background(), tool, args, alice) }
	assertOK(t, call("service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1", "port": 9000}))
	report(t, a, `{"revision":1,"services":[{"id":"t1-hook","versions":[{"version":"v1","state":"ready","bytes":1073741824}]}]}`)

	r := call("service_env", D{"service": "hook"})
	assertOK(t, r)
	link := str(r["url"])
	if !strings.HasPrefix(link, "https://carrel.test/services/v1/env/cfe_") || !strings.Contains(str(r["upload"]), "--data-binary @.env") {
		t.Fatalf("link %v", r)
	}
	// A file with a mistake leaves the link usable.
	if code, out := putEnv(t, a, link, "PORT=1\n"); code != 400 || !strings.Contains(str(obj(out["error"])["message"]), "PORT") {
		t.Fatalf("reserved key: %d %v", code, out)
	}
	for _, bad := range []string{"not a pair\n", "A=x\x1by\n"} {
		if code, _ := putEnv(t, a, link, bad); code != 400 {
			t.Fatalf("bad file %q: %d", bad, code)
		}
	}
	secret := "s3cr3t-value-" + randomID()
	code, out := putEnv(t, a, link, "# comment\nexport API_KEY=\""+secret+"\"\nMODE=prod\nMODE=test\n")
	if code != 200 || out["state"] != "building" || strings.Join(strs(out["keys"]), ",") != "API_KEY,MODE" {
		t.Fatalf("upload: %d %v", code, out)
	}
	if strings.Contains(string(encoded(out)), secret) {
		t.Fatal("the answer holds a value")
	}
	// Single use.
	if code, _ := putEnv(t, a, link, "A=1\n"); code != 404 {
		t.Fatalf("second use: %d", code)
	}
	// The host gets the values for the new version, in file order, the last MODE winning.
	versions := arr(obj(arr(hostState(t, a)["services"])[0])["versions"])
	var v2 D
	for _, v := range versions {
		if obj(v)["version"] == "v2" {
			v2 = obj(v)
		}
	}
	if v2 == nil || v2["has_env"] != true || v2["env"] != nil || integer(v2["port"]) != 9000 {
		t.Fatalf("desired v2 %v", v2)
	}
	if env := hostEnv(t, a, "v2"); strings.Join(env, "|") != "API_KEY="+secret+"|MODE=test" {
		t.Fatalf("env of v2 %q", env)
	}
	// Another host gets nothing.
	p.Config.ServiceHosts = append(p.Config.ServiceHosts, ServiceHostConfig{Name: "fn02", Router: "10.200.0.20:8091", TokenSHA256: digest("cfh_other")})
	if code, _ := hostCall(t, a, "GET", "/services/v1/agent/env?service=t1-hook&version=v2", "cfh_other", ""); code != 404 {
		t.Fatalf("other host: %d", code)
	}
	// Nothing at rest or in the audit log holds the value.
	for _, table := range []string{"objects", "audit", "site"} {
		for _, row := range p.Store.Rows("SELECT * FROM " + table) {
			if strings.Contains(string(encoded(row)), secret) {
				t.Fatalf("%s holds the value: %v", table, row)
			}
		}
	}
	got := obj(call("service_get", D{"service": "hook"})["service"])
	// The service shows its live version's names; the building one has its own.
	if len(strs(got["env_keys"])) != 0 || strings.Join(strs(obj(arr(got["versions"])[0])["env_keys"]), ",") != "API_KEY,MODE" || strings.Contains(string(encoded(got)), secret) {
		t.Fatalf("service_get %v", got)
	}
	// A deploy keeps the live version's environment.
	report(t, a, `{"revision":3,"services":[{"id":"t1-hook","current":"v1","versions":[{"version":"v1","state":"ready","bytes":1},{"version":"v2","state":"ready","bytes":1}]}]}`)
	assertOK(t, call("service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:2", "port": 9000}))
	if env := hostEnv(t, a, "v3"); len(env) != 2 {
		t.Fatalf("deploy dropped the environment: %q", env)
	}
	// After a rollback to v2 (with the environment) from v3, and a clear in v4,
	// rolling back to v3 and deploying again brings v3's values, not v4's none.
	report(t, a, `{"revision":4,"services":[{"id":"t1-hook","current":"v3","versions":[{"version":"v2","state":"ready","bytes":1},{"version":"v3","state":"ready","bytes":1}]}]}`)
	assertOK(t, call("service_env", D{"service": "hook", "clear": true}))
	report(t, a, `{"revision":5,"services":[{"id":"t1-hook","current":"v4","versions":[{"version":"v3","state":"ready","bytes":1},{"version":"v4","state":"ready","bytes":1}]}]}`)
	if got := obj(call("service_get", D{"service": "hook"})["service"]); len(strs(got["env_keys"])) != 0 {
		t.Fatalf("after clear %v", got["env_keys"])
	}
	assertOK(t, call("service_rollback", D{"service": "hook"}))
	assertOK(t, call("service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:3", "port": 9000}))
	if env := hostEnv(t, a, "v5"); len(env) != 2 {
		t.Fatalf("deploy after rollback took the wrong environment: %q", env)
	}
	// A link dies with its service, even if one of the same name follows.
	stale := str(call("service_env", D{"service": "hook"})["url"])
	assertOK(t, call("service_remove", D{"service": "hook", "confirm": "hook"}))
	assertOK(t, call("service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1"}))
	if code, _ := putEnv(t, a, stale, "A=1\n"); code != 404 {
		t.Fatalf("stale link: %d", code)
	}
	if code, _ := putEnv(t, a, str(call("service_env", D{"service": "hook"})["url"]), "A=\xff\n"); code != 400 {
		t.Fatalf("not UTF-8: %d", code)
	}
	// Another tenant cannot ask for a link to it.
	assertCode(t, a.Call(context.Background(), "service_env", D{"service": "hook"}, person("bob", false)), "not_found")
}

func hostEnv(t *testing.T, a *App, version string) []string {
	t.Helper()
	code, out := hostCall(t, a, "GET", "/services/v1/agent/env?service=t1-hook&version="+version, testHostToken, "")
	if code != 200 {
		t.Fatalf("env of %s: %d %v", version, code, out)
	}
	return strs(out["env"])
}

func TestServiceEnvNeedsAKeyAndStaysWithItsService(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1"}, alice))
	assertCode(t, a.Call(context.Background(), "service_env", D{"service": "hook"}, alice), "unavailable")
	p.Config.ServiceEnvKey = testEnvKey
	sealed := p.sealServiceEnv("1-hook", []string{"A=1"})
	if got := p.openServiceEnv("1-hook", sealed); len(got) != 1 || got[0] != "A=1" {
		t.Fatalf("open %v", got)
	}
	if err := attempt(func() { p.openServiceEnv("2-hook", sealed) }); err == nil {
		t.Fatal("an environment opened for another service")
	}
}

func TestServiceEnvOpensWithAnOldKeyAndSealsWithTheNewOne(t *testing.T) {
	p, _ := serviceFixture(t)
	p.Config.ServiceEnvKey = testEnvKey
	before := p.sealServiceEnv("1-hook", []string{"A=1"})
	fresh := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	// Rotated without keeping the old key: the value cannot be opened, and
	// the host is told not to ask again.
	p.Config.ServiceEnvKey = fresh
	err := attempt(func() { p.openServiceEnv("1-hook", before) })
	if f, ok := err.(Failure); !ok || obj(f.Result["error"])["code"] != "conflict" {
		t.Fatalf("open with the wrong key: %v", err)
	}
	p.Config.ServiceEnvOldKeys = []string{testEnvKey}
	if got := p.openServiceEnv("1-hook", before); len(got) != 1 || got[0] != "A=1" {
		t.Fatalf("open with the old key %v", got)
	}
	after := p.sealServiceEnv("1-hook", []string{"B=2"})
	p.Config.ServiceEnvOldKeys = nil
	if got := p.openServiceEnv("1-hook", after); len(got) != 1 || got[0] != "B=2" {
		t.Fatalf("a new value was not sealed with the new key: %v", got)
	}
	// An old key does not let a value move to another service.
	p.Config.ServiceEnvOldKeys = []string{testEnvKey}
	if err := attempt(func() { p.openServiceEnv("2-hook", before) }); err == nil {
		t.Fatal("an old key opened a value for another service")
	}
}

func TestServiceEnvOldKeysNeedTheCurrentKey(t *testing.T) {
	for _, c := range []struct {
		key  string
		old  []string
		want string
	}{
		{"", []string{testEnvKey}, "needs service_env_key"},
		{testEnvKey, []string{"short"}, "32 bytes"},
		{testEnvKey, []string{testEnvKey}, ""},
	} {
		cfg := Config{PublicAddress: "192.0.2.1", Origin: "https://carrel.winlab.tw", Domain: defaultDomain, Database: "x", Nodes: []NodeConfig{{Name: "pve1", Target: "pve1"}}, ServiceEnvKey: c.key, ServiceEnvOldKeys: c.old}
		err := cfg.WithDefaults().Validate()
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Fatalf("%+v: %v", c, err)
		}
	}
}

func strs(v any) []string {
	out := []string{}
	for _, x := range arr(v) {
		out = append(out, str(x))
	}
	return out
}

func TestServiceRegistryCredentialsGoToTheirRegistryOnly(t *testing.T) {
	p, a := serviceFixture(t)
	p.Config.ServiceEnvKey = testEnvKey
	alice := person("alice", false)
	call := func(tool string, args D) D { return a.Call(context.Background(), tool, args, alice) }
	assertOK(t, call("service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1"}))
	r := call("service_registry", D{"service": "hook"})
	assertOK(t, r)
	link := str(r["url"])
	if r["registry"] != "ghcr.io" || !strings.Contains(link, "/services/v1/registry/cfr_") || !strings.Contains(str(r["upload"]), "$REGISTRY_TOKEN") {
		t.Fatalf("link %v", r)
	}
	// An environment link does not open the registry path, nor the reverse.
	envLink := str(call("service_env", D{"service": "hook"})["url"])
	if code, _ := putEnv(t, a, strings.Replace(envLink, "/env/", "/registry/", 1), `{"username":"u","password":"p"}`); code != 404 {
		t.Fatalf("env link on the registry path: %d", code)
	}
	if code, _ := putEnv(t, a, strings.Replace(link, "/registry/", "/env/", 1), "A=1\n"); code != 404 {
		t.Fatalf("registry link on the env path: %d", code)
	}
	if code, _ := putEnv(t, a, link, `{"username":"alice"}`); code != 400 {
		t.Fatalf("no password: %d", code)
	}
	secret := "ghp_" + randomID()
	if code, out := putEnv(t, a, link, `{"username":"alice","password":"`+secret+`"}`); code != 200 || out["registry"] != "ghcr.io" {
		t.Fatalf("upload: %d %v", code, out)
	}
	if code, _ := putEnv(t, a, link, `{"username":"alice","password":"x"}`); code != 404 {
		t.Fatalf("second use: %d", code)
	}
	// The host is told v1 wants credentials, and gets them.
	v1 := obj(arr(obj(arr(hostState(t, a)["services"])[0])["versions"])[0])
	if v1["has_auth"] != true || strings.Contains(string(encoded(v1)), secret) {
		t.Fatalf("desired v1 %v", v1)
	}
	code, out := hostCall(t, a, "GET", "/services/v1/agent/auth?service=t1-hook&version=v1", testHostToken, "")
	if auth := obj(out["auth"]); code != 200 || auth["registry"] != "ghcr.io" || auth["username"] != "alice" || auth["password"] != secret {
		t.Fatalf("auth: %d %v", code, out)
	}
	// Nothing at rest, in the audit log or in service_get holds the token.
	for _, table := range []string{"objects", "audit", "site"} {
		for _, row := range p.Store.Rows("SELECT * FROM " + table) {
			if strings.Contains(string(encoded(row)), secret) {
				t.Fatalf("%s holds the token", table)
			}
		}
	}
	got := obj(call("service_get", D{"service": "hook"})["service"])
	if got["registry"] != "ghcr.io" || strings.Contains(string(encoded(got)), secret) {
		t.Fatalf("service_get %v", got)
	}
	// An image on another registry never gets them.
	report(t, a, `{"revision":3,"services":[{"id":"t1-hook","versions":[{"version":"v1","state":"ready","bytes":1}]}]}`)
	assertOK(t, call("service_deploy", D{"name": "hook", "image": "docker.io/library/nginx:1"}))
	for _, v := range arr(obj(arr(hostState(t, a)["services"])[0])["versions"]) {
		if obj(v)["version"] == "v2" && obj(v)["has_auth"] != false {
			t.Fatalf("credentials for another registry: %v", v)
		}
	}
	if code, _ := hostCall(t, a, "GET", "/services/v1/agent/auth?service=t1-hook&version=v2", testHostToken, ""); code != 404 {
		t.Fatalf("auth for another registry: %d", code)
	}
	// clear removes them, and a link not used yet.
	unused := str(call("service_registry", D{"service": "hook", "registry": "ghcr.io"})["url"])
	assertOK(t, call("service_registry", D{"service": "hook", "clear": true}))
	if code, _ := putEnv(t, a, unused, `{"username":"alice","password":"x"}`); code != 404 {
		t.Fatalf("link after clear: %d", code)
	}
	if code, _ := hostCall(t, a, "GET", "/services/v1/agent/auth?service=t1-hook&version=v1", testHostToken, ""); code != 404 {
		t.Fatalf("auth after clear: %d", code)
	}
}

func TestResealServiceValuesMovesStoredValuesToTheCurrentKey(t *testing.T) {
	p, _ := serviceFixture(t)
	p.Config.ServiceEnvKey = testEnvKey
	p.Store.Put("services", "1-hook", 1, D{"id": "1-hook", "tenant_n": 1, "registry_auth": p.sealValue("1-hook#registry", D{"registry": "r", "username": "u", "password": "p"})})
	p.Store.Put("service_versions", "1-hook-1", 1, D{"id": "1-hook-1", "service": "1-hook", "env": p.sealServiceEnv("1-hook", []string{"A=1"})})
	p.Store.Put("service_versions", "1-hook-2", 1, D{"id": "1-hook-2", "service": "1-hook"})
	fresh := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	p.Config.ServiceEnvKey, p.Config.ServiceEnvOldKeys = fresh, []string{testEnvKey}
	dry, err := p.ResealServiceValues(true)
	if err != nil || integer(obj(dry["counts"])["old:0"]) != 2 || p.sealedKey("1-hook", str(p.Store.Get("service_versions", "1-hook-1")["env"])) != "old:0" {
		t.Fatalf("dry run %v %v", dry, err)
	}
	done, err := p.ResealServiceValues(false)
	if err != nil || integer(done["resealed"]) != 2 {
		t.Fatalf("reseal %v %v", done, err)
	}
	p.Config.ServiceEnvOldKeys = nil
	if got := p.openServiceEnv("1-hook", str(p.Store.Get("service_versions", "1-hook-1")["env"])); len(got) != 1 || got[0] != "A=1" {
		t.Fatalf("environment after reseal %v", got)
	}
	var auth D
	p.openValue("1-hook#registry", str(p.Store.Get("services", "1-hook")["registry_auth"]), &auth)
	if auth["password"] != "p" {
		t.Fatalf("registry credentials after reseal %v", auth)
	}
	again, _ := p.ResealServiceValues(true)
	if integer(obj(again["counts"])["current"]) != 2 {
		t.Fatalf("counts after reseal %v", again)
	}
}

// A deploy counts the version it prunes as freed: the host deletes it
// before it builds (#249), so a tenant at its limit can still redeploy.
func TestPrunedBytesStayChargedToOtherServicesUntilTheHostDropsThem(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	p.Store.Exec(`UPDATE tenants SET quota=json_set(quota,'$.service_gb',7) WHERE n=1`)
	deploy := func(name string) D {
		return a.Call(context.Background(), "service_deploy", D{"name": name, "image": "x/y:1"}, alice)
	}
	versions := ""
	for i := 1; i <= 3; i++ {
		assertOK(t, deploy("z"))
		if versions != "" {
			versions += ","
		}
		versions += fmt.Sprintf(`{"version":"v%d","state":"ready","bytes":1073741824}`, i)
		report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-z","current":"v%d","versions":[%s]}]}`, i, versions))
	}
	// z's redeploy prunes v1 and is credited for it: 3 - 1 + 2.5 GiB.
	assertOK(t, deploy("z"))
	// a builds before the host prunes z/v1, so v1 still counts for a.
	if out := deploy("a"); out["ok"] != false || obj(out["error"])["code"] != "quota_exceeded" {
		t.Fatalf("a deployed into space z has not freed yet: %v", out)
	}
	// The host pruned v1 and reports z without it.
	report(t, a, `{"services":[{"id":"t1-z","current":"v3","versions":[{"version":"v2","state":"ready","bytes":1073741824},{"version":"v3","state":"ready","bytes":1073741824}]}]}`)
	assertOK(t, deploy("a"))
}

func TestAKeptVersionStaysCharged(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	p.Store.Exec(`UPDATE tenants SET quota=json_set(quota,'$.service_gb',20) WHERE n=1`)
	deploy := func() D {
		return a.Call(context.Background(), "service_deploy", D{"name": "z", "image": "x/y:1"}, alice)
	}
	versions := ""
	for i := 1; i <= 3; i++ {
		assertOK(t, deploy())
		if versions != "" {
			versions += ","
		}
		versions += fmt.Sprintf(`{"version":"v%d","state":"ready","bytes":1073741824}`, i)
		report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-z","current":"v%d","versions":[%s]}]}`, i, versions))
	}
	assertOK(t, deploy())
	e := p.execution(context.Background())
	before := e.serviceBytes(1)
	// The host still holds v1 (kept, live or a busy lock): it stays charged.
	report(t, a, `{"services":[{"id":"t1-z","current":"v1","versions":[{"version":"v2","state":"ready","bytes":1073741824},{"version":"v3","state":"ready","bytes":1073741824},{"version":"v1","state":"kept"}]}]}`)
	if got := e.serviceBytes(1); got != before {
		t.Fatalf("charged %v, want %v while v1 is on the host", got, before)
	}
	report(t, a, `{"services":[{"id":"t1-z","current":"v3","versions":[{"version":"v2","state":"ready","bytes":1073741824},{"version":"v3","state":"ready","bytes":1073741824}]}]}`)
	if got := e.serviceBytes(1); got != before-GiB {
		t.Fatalf("charged %v, want %v once v1 is gone", got, before-GiB)
	}
}

func TestARedeployDoesNotCountTheLiveVersionAsFreed(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	p.Store.Exec(`UPDATE tenants SET quota=json_set(quota,'$.service_gb',5) WHERE n=1`)
	deploy := func() D {
		return a.Call(context.Background(), "service_deploy", D{"name": "a", "image": "x/y:1"}, alice)
	}
	versions := ""
	for i := 1; i <= 3; i++ {
		assertOK(t, deploy())
		if versions != "" {
			versions += ","
		}
		versions += fmt.Sprintf(`{"version":"v%d","state":"ready","bytes":1073741824}`, i)
		// The host still serves v1: it reads a stale current.
		report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-a","current":"v1","versions":[%s]}]}`, versions))
	}
	// v1 is live on the host, so the next deploy frees nothing.
	if out := deploy(); out["ok"] != false || obj(out["error"])["code"] != "quota_exceeded" {
		t.Fatalf("deploy over the limit: %v", out)
	}
}

func TestARedeployCountsTheVersionItPrunes(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	p.Store.Exec(`UPDATE tenants SET quota=json_set(quota,'$.service_gb',5) WHERE n=1`)
	deploy := func() D {
		return a.Call(context.Background(), "service_deploy", D{"name": "a", "image": "x/y:1"}, alice)
	}
	held := `{"services":[{"id":"t1-a","current":"%s","versions":[%s]}]}`
	versions := ""
	for i := 1; i <= 3; i++ {
		assertOK(t, deploy())
		if versions != "" {
			versions += ","
		}
		versions += fmt.Sprintf(`{"version":"v%d","state":"ready","bytes":1073741824}`, i)
		report(t, a, fmt.Sprintf(held, fmt.Sprintf("v%d", i), versions))
	}
	// 3 GiB kept, plus a 2.5 GiB build, is over 5 GiB; v1 is pruned.
	assertOK(t, deploy())
	// The host prunes v1 before it builds and reports it gone.
	report(t, a, `{"services":[{"id":"t1-a","current":"v3","versions":[{"version":"v2","state":"ready","bytes":1073741824},{"version":"v3","state":"ready","bytes":1073741824}]}]}`)
	e := p.execution(context.Background())
	if used := e.serviceBytes(1); used > 5*GiB {
		t.Fatalf("kept %v bytes, over the limit", used)
	}
}

// A pruned version stays as a removed tombstone: charged, but hidden from
// the API and never named to the host.
func TestAPrunedVersionIsAChargedTombstone(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	p.Store.Exec(`UPDATE tenants SET quota=json_set(quota,'$.service_gb',20) WHERE n=1`)
	versions := ""
	for i := 1; i <= 4; i++ {
		assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "z", "image": "x/y:1"}, alice))
		if versions != "" {
			versions += ","
		}
		versions += fmt.Sprintf(`{"version":"v%d","state":"ready","bytes":1073741824}`, i)
		report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-z","current":"v%d","versions":[%s]}]}`, i, versions))
	}
	assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "z", "image": "x/y:1"}, alice))
	e := p.execution(context.Background())
	var f D
	for _, s := range p.Store.Objects("services") {
		if s["name"] == "z" {
			f = s
		}
	}
	tombs := e.removedVersions(f)
	if len(tombs) == 0 {
		t.Fatal("no tombstone after a prune")
	}
	for _, v := range e.ServiceVersions(f) {
		if v["state"] == "removed" {
			t.Fatalf("ServiceVersions lists a tombstone: %v", v)
		}
	}
	if got := e.serviceBytes(1); got < num(tombs[0]["bytes"]) || num(tombs[0]["bytes"]) != GiB {
		t.Fatalf("tombstone not charged: %v", got)
	}
	for _, s := range arr(p.desiredServices(ServiceHostConfig{Name: str(f["host"])})["services"]) {
		for _, v := range arr(obj(s)["versions"]) {
			if str(obj(v)["version"]) == str(tombs[0]["version"]) {
				t.Fatalf("host told to keep the tombstone: %v", v)
			}
		}
	}
}

// A tombstone is deleted once a report from its host covers the service and
// no longer lists the version; anything else leaves it charged.
func TestAReportClearsATombstoneOnlyWhenTheHostDropsIt(t *testing.T) {
	p, a := serviceFixture(t)
	p.Config.ServiceHosts = append(p.Config.ServiceHosts, ServiceHostConfig{Name: "fn02", Router: "10.200.0.20:8091", TokenSHA256: digest("cfh_other")})
	alice := person("alice", false)
	p.Store.Exec(`UPDATE tenants SET quota=json_set(quota,'$.service_gb',20) WHERE n=1`)
	var all []string
	for i := 1; i <= 4; i++ {
		assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "z", "image": "x/y:1"}, alice))
		all = append(all, fmt.Sprintf(`{"version":"v%d","state":"ready","bytes":1073741824}`, i))
		report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-z","current":"v%d","versions":[%s]}]}`, i, strings.Join(all, ",")))
	}
	assertOK(t, a.Call(context.Background(), "service_deploy", D{"name": "z", "image": "x/y:1"}, alice))
	e := p.execution(context.Background())
	var f D
	for _, s := range p.Store.Objects("services") {
		if s["name"] == "z" {
			f = s
		}
	}
	tombs := e.removedVersions(f)
	if len(tombs) == 0 {
		t.Fatal("no tombstone after a prune")
	}
	gone := str(tombs[0]["version"])
	var others []string
	for _, v := range all {
		if !strings.Contains(v, `"`+gone+`"`) {
			others = append(others, v)
		}
	}
	count := func() int { return len(p.execution(context.Background()).removedVersions(f)) }
	before, used := count(), p.execution(context.Background()).serviceBytes(1)

	// Still listed: kept and charged.
	report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-z","versions":[%s]}]}`, strings.Join(all, ",")))
	// A report that omits the service changes nothing.
	report(t, a, `{"services":[]}`)
	// Another host's report changes nothing.
	if code, _ := hostCall(t, a, "POST", "/services/v1/agent/report", "cfh_other", fmt.Sprintf(`{"services":[{"id":"t1-z","versions":[%s]}]}`, strings.Join(others, ","))); code != 200 {
		t.Fatal(code)
	}
	if count() != before || p.execution(context.Background()).serviceBytes(1) != used {
		t.Fatalf("tombstone changed early: %d, %v", count(), p.execution(context.Background()).serviceBytes(1))
	}

	// Dropped by its own host: deleted and its bytes freed.
	report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-z","versions":[%s]}]}`, strings.Join(others, ",")))
	if p.Store.Get("service_versions", serviceVersionID(str(f["id"]), gone)) != nil {
		t.Fatal("tombstone survived a report that dropped it")
	}
	if got := p.execution(context.Background()).serviceBytes(1); got != used-GiB {
		t.Fatalf("bytes %v, want %v", got, used-GiB)
	}
}

// A failed activation leaves the old live version serving, so its bytes stay
// charged until the host stops listing it (#1351).
func TestAFailedActivationDoesNotFreeTheLiveVersionsQuota(t *testing.T) {
	p, a := serviceFixture(t)
	alice := person("alice", false)
	p.Store.Exec(`UPDATE tenants SET quota=json_set(quota,'$.service_gb',6) WHERE n=1`)
	deploy := func(memory int) D {
		return a.Call(context.Background(), "service_deploy", D{"name": "z", "image": "x/y:1", "memory_mb": memory}, alice)
	}
	ready := func(i int) string { return fmt.Sprintf(`{"version":"v%d","state":"ready","bytes":1073741824}`, i) }
	var all []string
	for i := 1; i <= 3; i++ {
		assertOK(t, deploy(512))
		all = append(all, ready(i))
		report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-z","current":"v%d","versions":[%s]}]}`, i, strings.Join(all, ",")))
	}
	// 1. The host reports v1 live while the record says current v3.
	report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-z","current":"v1","versions":[%s]}]}`, strings.Join(all, ",")))
	// 2. v4 fits (3 + 2.5 GiB, no credit for live v1); v1 becomes a tombstone.
	assertOK(t, deploy(512))
	e := p.execution(context.Background())
	var f D
	for _, s := range p.Store.Objects("services") {
		if s["name"] == "z" {
			f = s
		}
	}
	if tombs := e.removedVersions(f); len(tombs) != 1 || str(tombs[0]["version"]) != "v1" {
		t.Fatalf("tombstones %v, want v1", tombs)
	}
	// 3. v4 fails to activate; v1 keeps serving and the host still lists it.
	report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-z","current":"v1","versions":[%s,{"version":"v1","state":"kept"},{"version":"v4","state":"failed","error":"boom"}]}]}`, strings.Join(all[1:], ",")))
	if got := p.execution(context.Background()).serviceBytes(1); got != 3*GiB {
		t.Fatalf("charged %v, want 3 GiB with v1 still held", got)
	}
	// 4. v5 would peak at 3 + 4 GiB with v1 counted: over 6 GiB.
	if out := deploy(2048); out["ok"] != false || obj(out["error"])["code"] != "quota_exceeded" {
		t.Fatalf("v5 admitted while v1 is still on the host: %v", out)
	}
	// 5. The host stops listing v1: the same deploy fits (2 + 4 GiB).
	report(t, a, fmt.Sprintf(`{"services":[{"id":"t1-z","current":"v3","versions":[%s]}]}`, strings.Join(all[1:], ",")))
	assertOK(t, deploy(2048))
}
