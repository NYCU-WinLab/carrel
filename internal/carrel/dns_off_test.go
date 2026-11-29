package carrel

// A site with no DNS provider (#990): tenants register, the maintenance pass
// asks no provider, and a name under the site's own domain is refused before
// anything is written. A zone an admin adds brings its own token and works.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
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
	if used := obj(p.execution(ctx).Quota(p.Store.TenantN(1))["used"]); integer(used["domains"]) != 0 {
		t.Fatalf("quota %s", encoded(used))
	}
	if err := attempt(func() { p.execution(ctx).MaintainDomains() }); err != nil || hits.Load() != 0 {
		t.Fatalf("error %v, %d provider calls", err, hits.Load())
	}
	// The site has no zone of its own to list, and the catalog says why.
	if zones := dicts(app.Call(ctx, "zone_list", D{}, admin)["zones"]); len(zones) != 0 {
		t.Fatal(encoded(zones))
	}
	feature := func() D {
		return obj(obj(dicts(app.Call(ctx, "catalog_get", D{}, alice)["sites"])[0]["features"])["site_names"])
	}
	if f := feature(); f["available"] != false || !strings.Contains(str(f["reason"]), "cloudflare_zone") {
		t.Fatal(encoded(f))
	}
	p.Config.CloudflareZone, p.Config.CloudflareToken = "test", "test"
	if f := feature(); f["available"] != true {
		t.Fatal(encoded(f))
	}
}

// zone_add brings a zone's own token, so its names need no site provider.
func TestAddedZoneWithoutDNSProvider(t *testing.T) {
	p, _ := dnsOffFixture(t)
	dns := &statefulDNS{records: map[string][]D{}, list: true, zones: []D{{"id": "0123456789abcdef0123456789abcdef", "name": "lab.example", "token": "zone-token-0123456789abcdef"}}}
	p.Config.CloudflareAPI = dns.serve(t).URL
	app := NewApp(p, nil)
	ctx, alice, admin := context.Background(), person("alice", false), person("root", true)
	assertOK(t, app.Call(ctx, "zone_add", D{"name": "lab.example", "token": "zone-token-0123456789abcdef"}, admin))
	if zones := dicts(app.Call(ctx, "zone_list", D{}, admin)["zones"]); len(zones) != 1 || zones[0]["name"] != "lab.example" {
		t.Fatal(encoded(zones))
	}
	assertOK(t, app.Call(ctx, "domain_request", D{"name": "video.lab.example", "reason": "a talk"}, alice))
	assertCode(t, app.Call(ctx, "domain_request", D{"name": "video.winlab.tw", "reason": "a talk"}, alice), "unsupported")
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
	p.Config.CloudflareZone = ""
	code, out := do(t, a, "POST", "/services/v1/deploy/alice/hook", "pr7", strings.NewReader(`{"image":"`+img+`"}`))
	if code != 409 || obj(out["error"])["feature"] != "site_names" {
		t.Fatalf("preview: %d %s", code, encoded(out))
	}
	if p.Store.Get("services", serviceID(1, "pr-7-hook")) != nil || len(p.Store.Objects("domains", 1)) != 0 {
		t.Fatal("a refused preview left a service or a domain")
	}
}
