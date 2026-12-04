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
	p.Config.CloudflareToken = "test"
	// A live pair the gateway does not hold: a site with a gateway
	// reconciles to send it, and with no gateway nothing waits for it.
	if !p.execution(context.Background()).originAwaitsGateway() {
		t.Fatal("a site with a gateway does not wait to send its origin pair")
	}
	p.Config.NoGateway = true
	if p.execution(context.Background()).originAwaitsGateway() {
		t.Fatal("waits for a gateway the site does not have")
	}
	// No pair at all: a site with a gateway would issue one now.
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
	// The backstop: no path reaches the certificate authority.
	err := attempt(func() { e.issueCertificate("stray", "stray.winlab.tw") })
	if failure := obj(failureResult(err)["error"]); failure["code"] != "unsupported" || failure["feature"] != "domains" {
		t.Fatalf("%v", err)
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

// A provider with no gateway: the zone's records are still read when a member
// registers, and a record the site wrote for a tenant is still removed.
func TestNoGatewayKeepsTheProviderForRegistration(t *testing.T) {
	p, _ := fixture(t)
	dns := &statefulDNS{records: map[string][]D{}, list: true}
	p.Config.CloudflareAPI, p.Config.CloudflareZone, p.Config.CloudflareToken = dns.serve(t).URL, "test", "test"
	p.Config.CertificateDir, p.Config.NoGateway = t.TempDir(), true
	p.issue = func(context.Context, string) ([]byte, []byte, error) {
		t.Error("issued a certificate on a site with no gateway")
		return nil, nil, context.Canceled
	}
	headers := map[string]string{"Authorization": "Bearer test", "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
	body := string(encoded(D{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": D{"name": "machine_list", "arguments": D{}}}))
	requestApp(NewApp(p, testVerifier{who: person("newbie", false)}), "POST", "/mcp", body, headers)
	if p.Store.Tenant("user:newbie") == nil {
		t.Fatal("a first call did not register a tenant")
	}
	// What a gateway left behind: the tenant's certificate row and record.
	name := "*.alice.winlab.tw"
	dns.records[name] = []D{{"id": "old", "type": "A", "name": name, "content": "140.113.194.229", "comment": "carrel:b09:tenant:1"}}
	p.Store.Put("certificates", "1", 1, D{"id": "1", "tenant_n": 1, "slug": "alice"})
	logs := captureLog(t)
	e := p.execution(context.Background())
	if err := attempt(func() { e.MaintainDomains(); e.MaintainGrants() }); err != nil || strings.Contains(logs.String(), "maintenance_failed") {
		t.Fatalf("maintenance: %v\n%s", err, logs.String())
	}
	dns.mu.Lock()
	defer dns.mu.Unlock()
	if dns.records[name] != nil {
		t.Fatalf("the tenant's record stayed: %v", dns.log)
	}
}

// Grants outlive the gateway until they lapse: nothing new is granted, and
// maintenance points no address record at a site that serves no name.
func TestNoGatewayGrantsNothingAndPublishesNothing(t *testing.T) {
	p, _ := fixture(t)
	zone := "0123456789abcdef0123456789abcdef"
	dns := &statefulDNS{records: map[string][]D{}, list: true, zones: []D{{"id": zone, "name": "lab.example", "token": "zone-token-0123456789abcdef"}}}
	p.Config.CloudflareAPI, p.Config.CertificateDir, p.Config.ZoneDir = dns.serve(t).URL, t.TempDir(), t.TempDir()
	app := NewApp(p, nil)
	ctx, alice, admin := context.Background(), person("alice", false), person("root", true)
	assertOK(t, app.Call(ctx, "zone_add", D{"name": "lab.example", "token": "zone-token-0123456789abcdef", "tenants": []any{"alice"}}, admin))
	request := app.Call(ctx, "domain_request", D{"name": "video.lab.example", "reason": "a talk"}, alice)
	assertOK(t, request)
	id := obj(request["request"])["id"]
	// A delegated grant from before, approved with adopt over someone's record.
	grant := domainGrant{ID: "g1", Kind: "delegated", Name: "*.apps.lab.example", Zone: "lab.example", RequestID: "r1", TenantN: 1, Adopt: true, GrantedAt: 1}
	p.Store.Put("domain_grants", grant.ID, 1, grant.D())
	p.Store.Put("delegated_names", "a.apps.lab.example", 1, D{"id": "a.apps.lab.example", "grant": "g1", "tenant_n": 1, "zone": "lab.example"})
	foreign := D{"id": "theirs", "type": "A", "name": grant.Name, "content": "192.0.2.7"}
	dns.records[grant.Name] = []D{foreign}
	writes := func() []string {
		dns.mu.Lock()
		defer dns.mu.Unlock()
		out := []string{}
		for _, line := range dns.log {
			if !strings.HasPrefix(line, "GET ") {
				out = append(out, line)
			}
		}
		dns.log = nil
		return out
	}
	writes()

	p.Config.NoGateway = true
	if problem := GatewayConflict(p.Store, p.Config); problem != "" {
		t.Fatalf("what no tool removes stopped the start: %s", problem)
	}
	refused := obj(app.Call(ctx, "request_approve", D{"id": id}, admin)["error"])
	if refused["code"] != "unsupported" || refused["feature"] != "domains" || len(p.Store.Objects("domain_grants")) != 1 {
		t.Fatalf("request_approve: %s", encoded(refused))
	}
	e := p.execution(ctx)
	if err := attempt(func() { e.MaintainGrants() }); err != nil {
		t.Fatal(err)
	}
	if w := writes(); len(w) != 0 || dns.records[grant.Name][0]["content"] != "192.0.2.7" {
		t.Fatalf("maintenance wrote with no gateway: %v", w)
	}
	if ok, why := e.AskDelegated("b.apps.lab.example"); ok || why != "no_gateway" {
		t.Fatalf("ask: %v %s", ok, why)
	}
	assertOK(t, app.Call(ctx, "request_reject", D{"id": id}, admin))

	// A record carrel wrote is removed once the site has no gateway (#1006).
	dns.records[grant.Name] = []D{{"id": "mine", "type": "A", "name": grant.Name, "content": "192.0.2.7", "comment": p.dnsOwner("grant", grant.ID)}}
	if err := attempt(func() { e.MaintainGrants() }); err != nil {
		t.Fatal(err)
	}
	dns.mu.Lock()
	left := len(dns.records[grant.Name])
	dns.mu.Unlock()
	if left != 0 {
		t.Fatalf("the grant's own record stayed with no gateway: %v", dns.log)
	}
	dns.records[grant.Name] = []D{foreign}
	writes()

	// With a gateway the same pass adopts the record: the guard is what held it.
	p.Config.NoGateway = false
	if err := attempt(func() { e.MaintainGrants() }); err != nil {
		t.Fatal(err)
	}
	if w := writes(); len(w) == 0 {
		t.Fatal("maintenance wrote nothing with a gateway")
	}
}

// An SRV name points at a public port the node forwards, so a site with no
// gateway serves it: request, approval and domain_add work, the record is
// written, and the start check does not count it (#1005). Every other kind
// is still refused.
func TestNoGatewayServesSRVNames(t *testing.T) {
	p, b, _ := originFixture(t)
	dns := &statefulDNS{records: map[string][]D{}, list: true}
	p.Config.CloudflareAPI = dns.serve(t).URL
	p.Config.CloudflareToken, p.Config.CloudflareZone = "test", "test"
	p.sshProbe = func(context.Context, D) bool { return true }
	rec := &recorder{fakeBackend: b, p: p}
	p.Backend = rec
	rec.startGuests(t)
	runQueue(p)
	p.Config.NoGateway = true
	// The SRV path publishes no certificate: nothing may reach the authority.
	p.issue = func(context.Context, string) ([]byte, []byte, error) {
		t.Error("issued a certificate on the SRV path of a site with no gateway")
		return nil, nil, context.Canceled
	}
	app := NewApp(p, nil)
	ctx, alice, admin := context.Background(), person("alice", false), person("root", true)
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoldenGoldenGoldenGoldenGoldenGoldenGold golden"
	assertOK(t, app.Call(ctx, "machine_create", D{"name": "web", "image": "debian-13", "size": "small", "ssh_keys": []any{key}}, alice))
	port := app.Call(ctx, "port_request", D{"public_port": 25565, "reason": "minecraft"}, alice)
	assertOK(t, port)
	assertOK(t, app.Call(ctx, "request_approve", D{"id": obj(port["request"])["id"]}, admin))
	assertOK(t, app.Call(ctx, "port_open", D{"machine": "web", "port": 25565, "proto": "tcp", "public_port": 25565}, alice))

	// Any other kind is the gateway's.
	for _, kind := range []string{"exact", "wildcard", "delegated"} {
		name := map[string]string{"exact": "mc.winlab.tw", "wildcard": "*.mc.winlab.tw", "delegated": "*.d.winlab.tw"}[kind]
		failure := obj(app.Call(ctx, "domain_request", D{"name": name, "kind": kind, "reason": "a name"}, alice)["error"])
		if failure["code"] != "unsupported" || failure["feature"] != "domains" {
			t.Fatalf("%s: %s", kind, encoded(failure))
		}
	}
	srv := app.Call(ctx, "domain_request", D{"name": "_minecraft._tcp.mc.winlab.tw", "kind": "srv", "reason": "minecraft"}, alice)
	assertOK(t, srv)
	assertOK(t, app.Call(ctx, "request_approve", D{"id": obj(srv["request"])["id"]}, admin))
	added := app.Call(ctx, "domain_add", D{"machine": "web", "name": "_minecraft._tcp.mc.winlab.tw", "target_port": 25565}, alice)
	if state := obj(added["operation"])["state"]; state != "succeeded" {
		t.Fatalf("domain_add: %s", encoded(added))
	}
	p.execution(ctx).MaintainGrants()
	dns.mu.Lock()
	records := encoded(dns.records["_minecraft._tcp.mc.winlab.tw"])
	dns.mu.Unlock()
	if !strings.Contains(string(records), `"SRV"`) || !strings.Contains(string(records), "25565") {
		t.Fatalf("SRV record: %s", records)
	}
	// Only the SRV record is written: no A record for the name.
	dns.mu.Lock()
	for name, list := range dns.records {
		for _, r := range list {
			if r["type"] == "A" {
				t.Errorf("A record written for %s: %s", name, encoded(r))
			}
		}
	}
	dns.mu.Unlock()
	if problem := GatewayConflict(p.Store, p.Config); problem != "" {
		t.Fatalf("an SRV name stopped the start: %s", problem)
	}
	// A sub name is still refused, and then it counts.
	if failure := obj(obj(app.Call(ctx, "domain_add", D{"machine": "web", "sub": "app", "target_port": 8080}, alice)["operation"])["error"]); failure["feature"] != "domains" {
		t.Fatalf("sub: %s", encoded(failure))
	}
	sites := dicts(app.Call(ctx, "catalog_get", D{}, alice)["sites"])
	features := obj(sites[0]["features"])
	if obj(features["srv_names"])["available"] != true || obj(features["domains"])["available"] != false {
		t.Fatalf("catalog: %s", encoded(features))
	}
}

// A grant the site holds from before the gateway went away (exact or
// wildcard) is not served: domain_add by name is refused with feature
// domains, writes no record and issues no certificate, and a domain on that
// grant still stops the start while one on an SRV grant does not. The grant
// is in an added zone, so the site zone's own check (requireSiteNamesFor)
// does not refuse it: only the kind guard in domainName does.
func TestNoGatewayRefusesNonSRVGrantByName(t *testing.T) {
	for _, kind := range []string{"exact", "wildcard"} {
		t.Run(kind, func(t *testing.T) {
			p, b, _ := originFixture(t)
			zone := "0123456789abcdef0123456789abcdef"
			dns := &statefulDNS{records: map[string][]D{}, list: true, zones: []D{{"id": zone, "name": "lab.example", "token": "zone-token-0123456789abcdef"}}}
			p.Config.CloudflareAPI, p.Config.ZoneDir = dns.serve(t).URL, t.TempDir()
			p.Config.CloudflareToken, p.Config.CloudflareZone = "test", "test"
			p.sshProbe = func(context.Context, D) bool { return true }
			rec := &recorder{fakeBackend: b, p: p}
			p.Backend = rec
			rec.startGuests(t)
			runQueue(p)
			app := NewApp(p, nil)
			ctx, alice, admin := context.Background(), person("alice", false), person("root", true)
			key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoldenGoldenGoldenGoldenGoldenGoldenGold golden"
			created := app.Call(ctx, "machine_create", D{"name": "web", "image": "debian-13", "size": "small", "ssh_keys": []any{key}}, alice)
			if state := obj(created["operation"])["state"]; state != "succeeded" {
				t.Fatalf("machine_create: %s", encoded(created))
			}
			assertOK(t, app.Call(ctx, "zone_add", D{"name": "lab.example", "token": "zone-token-0123456789abcdef", "tenants": []any{"alice"}}, admin))
			// The grant is approved while the site still has a gateway.
			name := map[string]string{"exact": "mc.lab.example", "wildcard": "*.mc.lab.example"}[kind]
			domain := map[string]string{"exact": "mc.lab.example", "wildcard": "app.mc.lab.example"}[kind]
			request := app.Call(ctx, "domain_request", D{"name": name, "kind": kind, "reason": "a name"}, alice)
			assertOK(t, request)
			assertOK(t, app.Call(ctx, "request_approve", D{"id": obj(request["request"])["id"]}, admin))
			if len(p.Store.Objects("domain_grants")) != 1 {
				t.Fatalf("grants: %s", encoded(p.Store.Objects("domain_grants")))
			}
			// With the gateway the name is accepted: the refusal below is the gateway's.
			planned := app.Call(ctx, "domain_add", D{"machine": "web", "name": domain, "target_port": 8080, "dry_run": true}, alice)
			if !boolean(planned["ok"]) {
				t.Fatalf("domain_add dry_run with a gateway: %s", encoded(planned))
			}

			// Then the site drops its gateway.
			p.Config.NoGateway = true
			p.issue = func(context.Context, string) ([]byte, []byte, error) {
				t.Error("issued a certificate on a site with no gateway")
				return nil, nil, context.Canceled
			}
			dns.mu.Lock()
			dns.log = nil
			dns.mu.Unlock()
			added := app.Call(ctx, "domain_add", D{"machine": "web", "name": domain, "target_port": 8080}, alice)
			failure := obj(added["error"])
			if failure["code"] == nil {
				failure = obj(obj(added["operation"])["error"])
			}
			if failure["code"] != "unsupported" || failure["feature"] != "domains" {
				t.Fatalf("domain_add: %s", encoded(added))
			}
			if n := len(p.Store.Objects("domains")); n != 0 {
				t.Fatalf("a domain was stored: %d", n)
			}
			dns.mu.Lock()
			for _, line := range dns.log {
				if !strings.HasPrefix(line, "GET ") {
					t.Errorf("DNS write: %s", line)
				}
			}
			dns.mu.Unlock()
			if problem := GatewayConflict(p.Store, p.Config); problem != "" {
				t.Fatal(problem)
			}

			// A non-SRV domain on the grant counts at start.
			grant := p.Store.Objects("domain_grants")[0]
			p.Store.Put("domains", "d1", 1, D{"id": "d1", "tenant_n": 1, "name": domain, "grant": grant["id"], "state": "ready"})
			if problem := GatewayConflict(p.Store, p.Config); !strings.Contains(problem, "1 published names remain") {
				t.Fatalf("a %s domain did not stop the start: %q", kind, problem)
			}
		})
	}
}
