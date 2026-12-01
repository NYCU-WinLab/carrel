package carrel

// A site with no DNS provider (#990): tenants register, the maintenance pass
// asks no provider, and a name under the site's own domain is refused before
// anything is written. A zone an admin adds brings its own token and works.

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// dnsOffFixture is a site with neither cloudflare_zone nor cloudflare_token.
// The provider's address is a server that counts what reaches it, and an
// issued certificate fails the test.
func dnsOffFixture(t *testing.T) (*Platform, *atomic.Int64) {
	t.Helper()
	p, _ := fixture(t)
	hits := &atomic.Int64{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "no provider", http.StatusInternalServerError)
	}))
	t.Cleanup(s.Close)
	p.Config.CloudflareAPI, p.Config.CertificateDir, p.Config.ZoneDir = s.URL, t.TempDir(), t.TempDir()
	p.issue = func(context.Context, string) ([]byte, []byte, error) {
		t.Error("issued a certificate on a site with no DNS provider")
		return nil, nil, errors.New("no provider")
	}
	return p, hits
}

func TestRegistrationWithoutDNSProvider(t *testing.T) {
	p, hits := dnsOffFixture(t)
	headers := map[string]string{"Authorization": "Bearer test", "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
	body := string(encoded(D{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": D{"name": "machine_list", "arguments": D{}}}))
	first := func(name string) D {
		requestApp(NewApp(p, testVerifier{who: person(name, false)}), "POST", "/mcp", body, headers)
		return p.Store.Tenant("user:" + name)
	}
	if first("newbie") == nil {
		t.Fatal("a first call did not register a tenant")
	}
	// The labels the platform keeps are still refused.
	if first("www") != nil {
		t.Fatal("a reserved label became a tenant")
	}
	// Half a provider is a mistake, not a choice: registration stays paused.
	p.Config.CloudflareZone = "test"
	if first("zoneonly") != nil {
		t.Fatal("registered with a zone and no token")
	}
	p.Config.CloudflareZone, p.Config.CloudflareToken = "", "test"
	if first("tokenonly") != nil {
		t.Fatal("registered with a token and no zone")
	}
	if hits.Load() != 0 {
		t.Fatalf("%d provider calls", hits.Load())
	}
}

func TestMaintenanceWithoutDNSProvider(t *testing.T) {
	p, hits := dnsOffFixture(t)
	p.Config.Origin = "https://carrel.winlab.tw"
	e := p.execution(context.Background())
	err := attempt(func() {
		e.MaintainDomains()
		e.MaintainGrants()
		e.MaintainSpecialPorts()
		e.MaintainOrigin()
	})
	if err != nil || hits.Load() != 0 {
		t.Fatalf("error %v, %d provider calls", err, hits.Load())
	}
	if _, _, ok := e.originFiles(); ok {
		t.Fatal("an origin pair appeared")
	}
}

func TestSiteNamesRefusedWithoutDNSProvider(t *testing.T) {
	p, hits := dnsOffFixture(t)
	seedMachine(p, "web", 1001)
	runQueue(p)
	app := NewApp(p, nil)
	ctx, alice, admin := context.Background(), person("alice", false), person("root", true)
	https := D{"publications": []any{D{"machine": "web", "protocol": "https", "port": 8080, "sub": "app"}}}
	for what, r := range map[string]D{
		"domain_add":         app.Call(ctx, "domain_add", D{"machine": "web", "sub": "app", "target_port": 8080}, alice),
		"domain_add dry run": app.Call(ctx, "domain_add", D{"machine": "web", "sub": "app", "target_port": 8080, "dry_run": true}, alice),
		"domain_request":     app.Call(ctx, "domain_request", D{"name": "video.winlab.tw", "reason": "a talk"}, alice),
		"deployment_plan":    app.Call(ctx, "deployment_plan", obj(copyValue(https)), alice),
		"deployment_apply":   app.Call(ctx, "deployment_apply", obj(copyValue(https)), alice),
	} {
		// A queued tool answers with its operation, which carries the failure.
		failure := obj(r["error"])
		if queued := obj(obj(r["operation"])["error"]); len(queued) > 0 {
			failure = queued
		}
		if failure["code"] != "unsupported" || failure["feature"] != "site_names" || !strings.Contains(str(failure["message"]), "no DNS provider") {
			t.Fatalf("%s: %s", what, encoded(r))
		}
	}
	// Nothing was written, so nothing is left for a later pass to retry.
	if d, r, o := p.Store.Objects("domains", 1), p.Store.Objects("requests", 1), p.Store.ActiveOperations(1); len(d)+len(r)+len(o) != 0 {
		t.Fatalf("left behind: domains %s, requests %s, operations %s", encoded(d), encoded(r), encoded(o))
	}
	if used := obj(p.execution(ctx).Quota(p.Store.TenantN(1), "")["used"]); integer(used["domains"]) != 0 {
		t.Fatalf("quota %s", encoded(used))
	}
	if err := attempt(func() { p.execution(ctx).MaintainDomains() }); err != nil || hits.Load() != 0 {
		t.Fatalf("error %v, %d provider calls", err, hits.Load())
	}
	// The site has no zone of its own to list, and the catalog says why.
	if zones := dicts(app.Call(ctx, "zone_list", D{}, admin)["zones"]); len(zones) != 0 {
		t.Fatalf("%s", encoded(zones))
	}
	feature := func() D {
		return obj(obj(dicts(app.Call(ctx, "catalog_get", D{}, alice)["sites"])[0]["features"])["site_names"])
	}
	if f := feature(); f["available"] != false || !strings.Contains(str(f["reason"]), "cloudflare_zone") {
		t.Fatalf("%s", encoded(f))
	}
	p.Config.CloudflareZone, p.Config.CloudflareToken = "test", "test"
	if f := feature(); f["available"] != true {
		t.Fatalf("%s", encoded(f))
	}
}

// zone_add brings a zone's own token, so its names need no site provider:
// request, approval, publication, maintenance and removal all work, and
// every provider call goes to the added zone.
func TestAddedZoneWithoutDNSProvider(t *testing.T) {
	p, _ := dnsOffFixture(t)
	zone := "0123456789abcdef0123456789abcdef"
	dns := &statefulDNS{records: map[string][]D{}, list: true, zones: []D{{"id": zone, "name": "lab.example", "token": "zone-token-0123456789abcdef"}}}
	p.Config.CloudflareAPI = dns.serve(t).URL
	p.issue = func(_ context.Context, domain string) ([]byte, []byte, error) {
		crt, key := testPair(t, domain)
		return crt, key, nil
	}
	seedMachine(p, "web", 1001)
	runQueue(p)
	logs := captureLog(t)
	app := NewApp(p, nil)
	ctx, alice, admin := context.Background(), person("alice", false), person("root", true)
	assertOK(t, app.Call(ctx, "zone_add", D{"name": "lab.example", "token": "zone-token-0123456789abcdef"}, admin))
	if zones := dicts(app.Call(ctx, "zone_list", D{}, admin)["zones"]); len(zones) != 1 || zones[0]["name"] != "lab.example" {
		t.Fatalf("%s", encoded(zones))
	}
	assertCode(t, app.Call(ctx, "domain_request", D{"name": "video.winlab.tw", "reason": "a talk"}, alice), "unsupported")
	request := app.Call(ctx, "domain_request", D{"name": "video.lab.example", "reason": "a talk"}, alice)
	assertOK(t, request)
	assertOK(t, app.Call(ctx, "request_approve", D{"id": obj(request["request"])["id"]}, admin))
	added := app.Call(ctx, "domain_add", D{"machine": "web", "name": "video.lab.example", "target_port": 8080}, alice)
	e := p.execution(ctx)
	if d, found := domainNamed(e.domains(1), "video.lab.example"); !boolean(added["ok"]) || obj(added["operation"])["state"] != "succeeded" || !found || d.State != "ready" {
		t.Fatalf("domain_add: %s, domain %+v", encoded(added), d)
	}
	if err := attempt(func() { e.MaintainDomains(); e.MaintainGrants() }); err != nil || strings.Contains(logs.String(), "maintenance_failed") {
		t.Fatalf("maintenance: %v\n%s", err, logs.String())
	}
	assertOK(t, app.Call(ctx, "domain_remove", D{"name": "video.lab.example"}, alice))
	if left := p.Store.Objects("domains", 1); len(left) != 0 {
		t.Fatalf("%s", encoded(left))
	}
	dns.mu.Lock()
	defer dns.mu.Unlock()
	if len(dns.log) == 0 {
		t.Fatal("the added zone was never written")
	}
	for _, line := range dns.log {
		if !strings.Contains(line, "/zones/"+zone+"/") {
			t.Fatalf("a provider call outside the added zone: %s", line)
		}
	}
}

// A preview is refused before its service or its domain is written.
func TestPreviewRefusedWithoutDNSProvider(t *testing.T) {
	p, a := serviceFixture(t)
	a.forges = fakeForge{"good": push("alice/hook", "42", "main"), "pr7": pullToken("alice/hook", "42", 7, "feature")}
	alice, ctx := person("alice", false), context.Background()
	assertOK(t, a.Call(ctx, "service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1"}, alice))
	report(t, a, `{"revision":1,"services":[{"id":"t1-hook","current":"v1","versions":[{"version":"v1","state":"ready"}]}]}`)
	assertOK(t, a.Call(ctx, "service_link", D{"service": "hook", "repo": "alice/hook", "previews": true}, alice))
	img := "ghcr.io/alice/hook@sha256:" + strings.Repeat("a", 64)
	do(t, a, "POST", "/services/v1/deploy/alice/hook", "good", strings.NewReader(`{"image":"`+img+`"}`))
	report(t, a, `{"revision":2,"services":[{"id":"t1-hook","current":"v2","versions":[{"version":"v2","state":"ready"}]}]}`)
	p.Config.CloudflareZone, p.Config.CloudflareToken = "", ""
	code, out := do(t, a, "POST", "/services/v1/deploy/alice/hook", "pr7", strings.NewReader(`{"image":"`+img+`"}`))
	if code != 409 || obj(out["error"])["feature"] != "site_names" {
		t.Fatalf("preview: %d %s", code, encoded(out))
	}
	assertCode(t, a.Call(ctx, "service_link", D{"service": "hook", "repo": "alice/hook", "previews": true}, alice), "unsupported")
	assertOK(t, a.Call(ctx, "service_link", D{"service": "hook", "repo": "alice/hook"}, alice))
	if p.Store.Get("services", serviceID(1, "pr-7-hook")) != nil || len(p.Store.Objects("domains", 1)) != 0 {
		t.Fatal("a refused preview left a service or a domain")
	}
}

// A site that had a provider and lost it: its names under the site's domain
// are left alone, a new one under an old grant is refused, and maintenance
// still reaches no provider.
func TestSiteNamesPausedAfterProviderRemoved(t *testing.T) {
	p, hits := dnsOffFixture(t)
	seedMachine(p, "web", 1001)
	ctx := context.Background()
	grant := domainGrant{ID: "g1", Kind: "exact", Name: "video.winlab.tw", RequestID: "r1", TenantN: 1, GrantedAt: 1}
	p.Store.Put("domain_grants", grant.ID, 1, grant.D())
	// An SRV grant keeps a record with no certificate to wait for.
	srv := domainGrant{ID: "g2", Kind: "srv", Name: "_minecraft._tcp.game.winlab.tw", RequestID: "r2", TenantN: 1, GrantedAt: 1}
	p.Store.Put("domain_grants", srv.ID, 1, srv.D())
	logs := captureLog(t)
	for _, d := range []domainRecord{
		{ID: "d1", TenantN: 1, VMID: 1001, Sub: "app", Slug: "alice", Name: "app.alice.winlab.tw", TargetPort: 8080, State: "queued"},
		{ID: "d2", TenantN: 1, VMID: 1001, Grant: grant.ID, Slug: "alice", Name: grant.Name, TargetPort: 8080, State: "queued"},
	} {
		p.Store.Put("domains", d.ID, 1, d.D())
	}
	p.Store.Put("certificates", "1", 1, D{"id": "1", "tenant_n": 1, "slug": "alice"})
	before := encoded(p.Store.Objects("domains", 1))
	e := p.execution(ctx)
	if err := attempt(func() { e.MaintainDomains(); e.MaintainGrants() }); err != nil || hits.Load() != 0 {
		t.Fatalf("error %v, %d provider calls", err, hits.Load())
	}
	if !strings.Contains(logs.String(), "site_names_paused") {
		t.Fatalf("no warning for the paused names:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "maintenance_failed") {
		t.Fatalf("maintenance failed on a paused name:\n%s", logs.String())
	}
	if after := encoded(p.Store.Objects("domains", 1)); string(after) != string(before) {
		t.Fatalf("maintenance changed a paused domain: %s", after)
	}
	if _, ok := rowOf[domainGrant](p.Store, "domain_grants", grant.ID); !ok {
		t.Fatal("the grant was released")
	}
	// A name can still be removed and a grant given back; a certificate
	// for a paused name is refused before the authority hears of it.
	app := NewApp(p, nil)
	runQueue(p)
	assertOK(t, app.Call(ctx, "domain_remove", D{"name": grant.Name}, person("alice", false)))
	assertOK(t, app.Call(ctx, "domain_remove", D{"name": "app.alice.winlab.tw"}, person("alice", false)))
	if left := p.Store.Objects("domains", 1); len(left) != 0 {
		t.Fatalf("%s", encoded(left))
	}
	if err := attempt(func() { e.releaseGrant(grant, "test"); e.releaseGrant(srv, "test") }); err != nil || len(e.grants(1)) != 0 || hits.Load() != 0 {
		t.Fatalf("release: %v, grants %d, %d provider calls", err, len(e.grants(1)), hits.Load())
	}
	// Another missing feature may be a fault and still reaches the alerts.
	if other := attempt(func() { p.requireFeature("node_drain") }); failureLevel(other) != slog.LevelError {
		t.Fatalf("feature refusal: %v", other)
	}
	refusal := attempt(func() { e.issueCertificate("alice", "*.alice.winlab.tw") })
	if obj(failureResult(refusal)["error"])["feature"] != "site_names" || failureLevel(refusal) != slog.LevelInfo {
		t.Fatalf("issue: %v", refusal)
	}
	p.Store.Put("domain_grants", grant.ID, 1, grant.D())
	r := app.Call(ctx, "domain_add", D{"machine": "web", "name": grant.Name, "target_port": 8080, "dry_run": true}, person("alice", false))
	if failure := obj(r["error"]); failure["code"] != "unsupported" || failure["feature"] != "site_names" {
		t.Fatalf("%s", encoded(r))
	}
}

// The app_link hints do not point a member at a name the site cannot publish.
func TestAppLinkHintsWithoutDNSProvider(t *testing.T) {
	p, _ := dnsOffFixture(t)
	p.Config.AppsDir = t.TempDir()
	app := NewApp(p, nil)
	for i, mode := range []string{"", "pull"} {
		machine := "web" + mode
		seedMachine(p, machine, 1001+i)
		in := D{"machine": machine, "name": "site" + mode, "repo": "https://git.example.org/a/b.git", "start": "./run", "port": 8000}
		if mode != "" {
			in["mode"] = mode
		} else {
			in["repo"] = "alice/site"
		}
		r := app.Call(context.Background(), "app_link", in, person("alice", false))
		assertOK(t, r)
		if steps := string(encoded(r["next_steps"])); strings.Contains(steps, "Publish the port with domain_add") || !strings.Contains(steps, "no DNS provider") {
			t.Fatalf("%q: %s", mode, steps)
		}
	}
}

// A site with one of the two provider keys sends nothing to the provider. The
// guard where a name is planned and the backstop where the request leaves each
// refuse alone, so each is tried with the other out of the way.
func TestHalfConfiguredProviderSendsNothing(t *testing.T) {
	for what, set := range map[string]func(*Config){
		"zone only":  func(c *Config) { c.CloudflareZone = "zone" },
		"token only": func(c *Config) { c.CloudflareToken = "token" },
	} {
		p, hits := dnsOffFixture(t)
		set(&p.Config)
		e := p.execution(context.Background())
		tenant := D{"n": 1, "slug": "alice"}
		for guard, call := range map[string]func(){
			"checkName guard": func() { e.checkName(tenant, "exact", "video.winlab.tw", "", "") },
			"siteZone":        func() { e.siteZone() },
			"backstop": func() {
				e.cfIn(zoneAccess{Name: specialZone, ID: p.Config.CloudflareZone, Token: p.Config.CloudflareToken}, "GET", "", nil)
			},
		} {
			err := attempt(call)
			if failure := obj(failureResult(err)["error"]); failure["code"] != "unsupported" {
				t.Fatalf("%s, %s: %v", what, guard, err)
			}
		}
		r := NewApp(p, nil).Call(context.Background(), "domain_request", D{"name": "video.winlab.tw", "reason": "a talk"}, person("alice", false))
		if hits.Load() != 0 || obj(r["error"])["code"] != "unsupported" && obj(obj(r["operation"])["error"])["code"] != "unsupported" {
			t.Fatalf("%s: %d provider calls, %s", what, hits.Load(), encoded(r))
		}
	}
}

// A deployment with an HTTPS name, resumed from its saved checkpoint after
// the provider was turned off, stops before it provisions a machine: the
// checkpoint skips DeploymentPlan, which refused it the first time (#1001).
func TestResumedDeploymentStopsWithoutDNSProvider(t *testing.T) {
	p, hits := dnsOffFixture(t)
	b := p.Backend.(*fakeBackend)
	m := seedMachine(p, "web", 1001)
	m["state"], m["operation_id"] = "queued", "op1"
	p.Store.Put("machines", 1001, 1, m)
	p.Store.Put("domains", "d1", 1, domainRecord{ID: "d1", TenantN: 1, VMID: 1001, Sub: "app", Slug: "alice", Name: "app.alice.winlab.tw", TargetPort: 8080, State: "queued", OperationID: "op1"}.D())
	e := p.execution(context.Background())
	e.Op = D{"id": "op1", "tool": "deployment_apply", "tenant_n": 1, "state": "running", "deployment": D{"machines": []any{1001}, "grants": D{"domains": []any{"d1"}}}}
	p.Store.Put("operations", "op1", 1, e.Op)
	before := b.count("create")
	err := attempt(func() { e.DeploymentApply(p.Store.TenantN(1), D{}, D{"sub": "alice"}) })
	if failure := obj(failureResult(err)["error"]); failure["code"] != "unsupported" || failure["feature"] != "site_names" {
		t.Fatalf("resumed: %v", err)
	}
	if b.count("create") != before || hits.Load() != 0 {
		t.Fatalf("provisioned %d, %d provider calls", b.count("create")-before, hits.Load())
	}
	if got := p.Store.Get("machines", "1001"); got["state"] != "queued" {
		t.Fatalf("machine state %v", got["state"])
	}
}

// With no DNS provider the operator places the origin pair in
// certificate_dir/live/_origin, a plain directory; the gateway serves it on
// the next build, with no tenant too, and the maintenance pass warns once a
// day while it is missing or due for replacement (#994).
func TestPlacedOriginPairWithoutDNSProvider(t *testing.T) {
	p, hits := dnsOffFixture(t)
	p.Config.Origin = "https://carrel.winlab.tw"
	e := p.execution(context.Background())
	logs := captureLog(t)
	e.MaintainOrigin()
	if !strings.Contains(logs.String(), "origin_certificate_missing") {
		t.Fatalf("no warning for a missing pair: %s", logs.String())
	}

	dir := filepath.Join(p.Config.CertificateDir, "live", originLineage)
	place := func(crt, key []byte) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), crt, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), key, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	place(testPair(t, "carrel.winlab.tw"))
	// A state with no tenant at all.
	sync := e.BuildGatewaySync(D{})
	if !strings.Contains(sync.caddy, "https://carrel.winlab.tw {") || sync.pairs["_origin"] == nil {
		t.Fatalf("the gateway does not serve the placed pair:\n%s", sync.caddy)
	}

	// Fresh: no warning. Due: one warning a day.
	p.originWarned = time.Time{}
	logs = captureLog(t)
	e.MaintainOrigin()
	if strings.Contains(logs.String(), "origin_certificate") {
		t.Fatalf("warned about a fresh pair: %s", logs.String())
	}
	place(testPairUntil(t, time.Now().Add(10*24*time.Hour), "carrel.winlab.tw"))
	e.MaintainOrigin()
	e.MaintainOrigin()
	if n := strings.Count(logs.String(), "msg=origin_certificate_expiring"); n != 1 || !strings.Contains(logs.String(), "days_left=9") {
		t.Fatalf("%d warnings: %s", n, logs.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("%d provider calls", hits.Load())
	}
}
