package carrel

// A site with no gateway (#991): CT 101 is the tenant resolver alone. The sync
// carries the hosts file and nothing else, nothing that publishes a name is
// offered, and the service does not start while published names remain.

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

// gatewayRequests records what Reconcile sends to CT 101 and to the nodes.
func gatewayRequests(t *testing.T, p *Platform, b *fakeBackend) (syncs func() []D, states func() []string) {
	t.Helper()
	var mu sync.Mutex
	var sent []D
	var node []string
	b.call = func(r D, target string) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		if target == "carrel-gateway" {
			sent = append(sent, clone(r))
			return D{}, nil
		}
		if r["op"] == "reconcile" {
			node = append(node, string(encoded(r["state"])))
		}
		return D{}, nil
	}
	return func() []D { mu.Lock(); defer mu.Unlock(); return append([]D{}, sent...) },
		func() []string { mu.Lock(); defer mu.Unlock(); return append([]string{}, node...) }
}

func TestNoGatewaySyncsTheHostsAlone(t *testing.T) {
	p, b := fixture(t)
	seedMachine(p, "web", 1001)
	syncs, states := gatewayRequests(t, p, b)
	e := p.execution(context.Background())
	e.Reconcile()
	settleGateway(t, p)
	with := syncs()
	if len(with) != 1 || len(with[0]) != 4 || with[0]["caddy"] == nil || with[0]["certificates"] == nil {
		t.Fatalf("with a gateway: %s", encoded(with))
	}
	p.Config.NoGateway = true
	// A certificate nothing can serve does not stop the resolver's names.
	p.Store.Put("certificates", "1", 1, D{"id": "1", "tenant_n": 1, "slug": "alice"})
	e.Reconcile()
	settleGateway(t, p)
	all := syncs()
	if len(all) != 2 || len(all[1]) != 2 || all[1]["op"] != "sync" || all[1]["hosts"] != with[0]["hosts"] || !strings.Contains(str(all[1]["hosts"]), "10.200.1.10 web.alice.internal\n") {
		t.Fatalf("with no gateway: %s", encoded(all))
	}
	// The nodes get the same state either way, so their revision holds.
	if node := states(); len(node) != 2 || node[0] != node[1] {
		t.Fatalf("node state changed: %v", node)
	}
	if err := p.gateway.Status().Err; err != nil {
		t.Fatal(err)
	}
}

func TestNoGatewayOffersNoNames(t *testing.T) {
	p, _ := serviceFixture(t)
	p.Config.NoGateway = true
	p.Config.CloudflareToken = "test"
	seedMachine(p, "web", 1001)
	runQueue(p)
	app := NewApp(p, nil)
	ctx, alice, admin := context.Background(), person("alice", false), person("root", true)
	https := D{"publications": []any{D{"machine": "web", "protocol": "https", "port": 8080, "sub": "app"}}}
	assertOK(t, app.Call(ctx, "service_deploy", D{"name": "hook", "image": "ghcr.io/alice/hook:1"}, alice))
	for what, r := range map[string]D{
		"domain_add sub":   app.Call(ctx, "domain_add", D{"machine": "web", "sub": "app", "target_port": 8080}, alice),
		"domain_add name":  app.Call(ctx, "domain_add", D{"machine": "web", "name": "video.lab.example", "target_port": 8080, "dry_run": true}, alice),
		"domain_request":   app.Call(ctx, "domain_request", D{"name": "video.winlab.tw", "reason": "a talk"}, alice),
		"domain_proxy":     app.Call(ctx, "domain_proxy", D{"name": "video.winlab.tw", "proxied": true}, admin),
		"domain_transfer":  app.Call(ctx, "domain_transfer", D{"name": "video.winlab.tw", "tenant": "bob"}, admin),
		"zone_add":         app.Call(ctx, "zone_add", D{"name": "lab.example", "token": "zone-token-0123456789abcdef"}, admin),
		"deployment_plan":  app.Call(ctx, "deployment_plan", obj(copyValue(https)), alice),
		"deployment_apply": app.Call(ctx, "deployment_apply", obj(copyValue(https)), alice),
		"service_link":     app.Call(ctx, "service_link", D{"service": "hook", "repo": "alice/hook", "previews": true}, alice),
	} {
		failure := obj(r["error"])
		if queued := obj(obj(r["operation"])["error"]); len(queued) > 0 {
			failure = queued
		}
		if failure["code"] != "unsupported" || failure["feature"] != "domains" || !strings.Contains(str(failure["message"]), "no HTTPS gateway") {
			t.Fatalf("%s: %s", what, encoded(r))
		}
	}
	if d, r, z := p.Store.Objects("domains", 1), p.Store.Objects("requests", 1), p.Store.SiteRows("zone"); len(d)+len(r)+len(z) != 0 {
		t.Fatalf("left behind: domains %s, requests %s, zones %s", encoded(d), encoded(r), encoded(z))
	}
	// Reading and removing stay open, and a plain service link too.
	assertOK(t, app.Call(ctx, "domain_list", D{}, alice))
	assertOK(t, app.Call(ctx, "zone_list", D{}, admin))
	if r := app.Call(ctx, "domain_remove", D{"name": "app.alice.winlab.tw"}, alice); obj(obj(r["operation"])["error"])["code"] != "not_found" {
		t.Fatalf("domain_remove: %s", encoded(r))
	}
	assertOK(t, app.Call(ctx, "service_link", D{"service": "hook", "repo": "alice/hook"}, alice))
	feature := obj(obj(dicts(app.Call(ctx, "catalog_get", D{}, alice)["sites"])[0]["features"])["domains"])
	if feature["available"] != false || !strings.Contains(str(feature["reason"]), "no_gateway") {
		t.Fatalf("%s", encoded(feature))
	}
	// The member chose nothing wrong and nothing broke: no alert.
	refusal := attempt(func() { p.requireFeature("domain_add") })
	if failureLevel(refusal) != slog.LevelInfo {
		t.Fatalf("%v", refusal)
	}
	p.Config.NoGateway = false
	if attempt(func() { p.requireFeature("domain_add"); p.requireNamed("domains") }) != nil {
		t.Fatal("refused on a site with a gateway")
	}
}

func TestNoGatewayLeavesTheOriginAlone(t *testing.T) {
	p, b, dns := originFixture(t)
	p.Config.NoGateway = true
	p.Config.CloudflareToken = "test"
	// No pair yet: a site with a gateway would issue one now.
	p.Config.CertificateDir = t.TempDir()
	p.issue = func(context.Context, string) ([]byte, []byte, error) {
		t.Error("issued the origin certificate on a site with no gateway")
		return nil, nil, context.Canceled
	}
	syncs, _ := gatewayRequests(t, p, b)
	e := p.execution(context.Background())
	if err := attempt(func() { e.MaintainOrigin() }); err != nil || e.originAwaitsGateway() {
		t.Fatalf("error %v, awaits %v", err, e.originAwaitsGateway())
	}
	if len(syncs()) != 0 || len(dns.writes) != 0 {
		t.Fatalf("gateway %s, dns %s", encoded(syncs()), encoded(dns.writes))
	}
}

func TestNoGatewayRefusesToStartWithNames(t *testing.T) {
	p, _ := fixture(t)
	cfg := p.Config
	cfg.NoGateway = true
	if problem := GatewayConflict(p.Store, cfg); problem != "" {
		t.Fatal(problem)
	}
	p.Store.Put("domains", "d1", 1, D{"id": "d1", "tenant_n": 1, "name": "app.alice.winlab.tw", "state": "ready"})
	if problem := GatewayConflict(p.Store, cfg); !strings.Contains(problem, "1 published names remain") {
		t.Fatal(problem)
	}
	if problem := GatewayConflict(p.Store, p.Config); problem != "" {
		t.Fatalf("a site with a gateway: %s", problem)
	}
}
