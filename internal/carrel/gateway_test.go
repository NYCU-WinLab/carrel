package carrel

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func gatewayState(t *testing.T) (D, D) {
	crt, key := testPair(t, "*.zyx1121.winlab.tw")
	originCrt, originKey := testPair(t, "carrel.winlab.tw")
	state := D{
		"tenants":      []any{D{"n": 3, "slug": "zyx1121"}},
		"machines":     []any{D{"vmid": 10300, "tenant_n": 3, "name": "book", "ip": "10.200.3.10"}},
		"domains":      []any{D{"id": "7", "vmid": 10300, "sub": "book", "name": "book.zyx1121.winlab.tw", "target_port": 3000, "state": "ready"}},
		"certificates": []any{D{"slug": "zyx1121", "fullchain": string(crt), "privkey": string(key)}},
	}
	return state, D{"fullchain": string(originCrt), "privkey": string(originKey)}
}

func TestGatewayServesTheOriginAndTenantWildcardsOverTLS(t *testing.T) {
	state, origin := gatewayState(t)
	caddy, hosts, certificates := gatewayConfig(state, "carrel.winlab.tw", origin, dicts(state["certificates"]))
	if len(certificates) != 2 || certificates["_origin"] == nil || certificates["zyx1121"] == nil {
		t.Fatal("certificates", len(certificates))
	}
	if hosts != "10.200.3.10 book.zyx1121.internal\n" {
		t.Fatalf("hosts %q", hosts)
	}
	if !strings.Contains(caddy, "http:// {\n redir https://{host}{uri} 308\n}") {
		t.Fatal("no HTTPS redirect")
	}
	block := strings.SplitN(strings.SplitN(caddy, "https://carrel.winlab.tw {", 2)[1], "\n}\n", 2)[0]
	for _, want := range []string{
		"tls /etc/caddy/carrel-certs/_origin/fullchain.pem /etc/caddy/carrel-certs/_origin/privkey.pem",
		"@control path /mcp /mcp/* /oauth/* /.well-known/* /healthz /status /openapi.json /v1/* /apps/* /console/* /services/v1/env/* /services/v1/registry/* /services/v1/deploy/*",
		"reverse_proxy 10.200.0.3:8080", "flush_interval -1", "stream_close_delay 5m", "root * /srv/carrel-site", "hide .*",
	} {
		if !strings.Contains(block, want) {
			t.Fatalf("origin block lacks %q", want)
		}
	}
	tenant := strings.SplitN(caddy, "https://*.zyx1121.winlab.tw {", 2)[1]
	for _, want := range []string{"@d7 host book.zyx1121.winlab.tw", "reverse_proxy 10.200.3.10:3000", "respond 404"} {
		if !strings.Contains(tenant, want) {
			t.Fatalf("tenant block lacks %q", want)
		}
	}
}

func TestACatchAllDomainTakesEveryOtherNameOfItsTenant(t *testing.T) {
	state, origin := gatewayState(t)
	state["machines"] = append(arr(state["machines"]), D{"vmid": 10301, "tenant_n": 3, "name": "ingress", "ip": "10.200.3.11"})
	state["domains"] = append(arr(state["domains"]), D{"id": "8", "vmid": 10301, "sub": "*", "name": "*.zyx1121.winlab.tw", "target_port": 80, "state": "ready"})
	caddy, _, _ := gatewayConfig(state, "carrel.winlab.tw", origin, dicts(state["certificates"]))
	tenant := strings.SplitN(caddy, "https://*.zyx1121.winlab.tw {", 2)[1]
	// The block ends where the next site starts.
	tenant = strings.SplitN(tenant, "\nhttps://", 2)[0] + "\n"
	want := " @d7 host book.zyx1121.winlab.tw\n handle @d7 {\n  reverse_proxy 10.200.3.10:3000\n }\n handle {\n  reverse_proxy 10.200.3.11:80\n }\n}\n"
	if !strings.Contains(tenant, want) || strings.Contains(tenant, "respond 404") || strings.Contains(tenant, "@d8") {
		t.Fatalf("tenant block %q", tenant)
	}
}

func TestGatewayRefusesWrongCertificates(t *testing.T) {
	for name, change := range map[string]func(D, D){
		"another name": func(s, _ D) {
			crt, key := testPair(t, "*.bensonho.winlab.tw")
			s["certificates"] = []any{D{"slug": "zyx1121", "fullchain": string(crt), "privkey": string(key)}}
		},
		"another key": func(s, _ D) {
			_, key := testPair(t, "*.zyx1121.winlab.tw")
			obj(arr(s["certificates"])[0])["privkey"] = string(key)
		},
		"missing tenant pair": func(s, _ D) { s["certificates"] = []any{} },
		"origin for another name": func(_, origin D) {
			crt, key := testPair(t, "other.winlab.tw")
			origin["fullchain"], origin["privkey"] = string(crt), string(key)
		},
		"domain outside its tenant": func(s, _ D) { obj(arr(s["domains"])[0])["name"] = "book.bensonho.winlab.tw" },
		"wildcard below a label": func(s, _ D) {
			d := obj(arr(s["domains"])[0])
			d["sub"], d["name"] = "*.book", "*.book.zyx1121.winlab.tw"
		},
		"catch-all outside its tenant": func(s, _ D) {
			d := obj(arr(s["domains"])[0])
			d["sub"], d["name"] = "*", "*.bensonho.winlab.tw"
		},
	} {
		state, origin := gatewayState(t)
		change(state, origin)
		if attempt(func() { gatewayConfig(state, "carrel.winlab.tw", origin, dicts(state["certificates"])) }) == nil {
			t.Fatalf("accepted %s", name)
		}
	}
}

func TestGatewayWithoutAnOriginPairServesTenantsOnly(t *testing.T) {
	state, _ := gatewayState(t)
	caddy, _, certificates := gatewayConfig(state, "carrel.winlab.tw", nil, dicts(state["certificates"]))
	if strings.Contains(caddy, "carrel.winlab.tw {") || len(certificates) != 1 {
		t.Fatal(caddy)
	}
}

func TestATenantNamedOriginKeepsItsOwnCertificate(t *testing.T) {
	state, origin := gatewayState(t)
	crt, key := testPair(t, "*.origin.winlab.tw")
	state["tenants"] = []any{D{"n": 3, "slug": "origin"}}
	obj(arr(state["domains"])[0])["name"] = "book.origin.winlab.tw"
	state["certificates"] = []any{D{"slug": "origin", "fullchain": string(crt), "privkey": string(key)}}
	caddy, _, certificates := gatewayConfig(state, "carrel.winlab.tw", origin, dicts(state["certificates"]))
	if len(certificates) != 2 || certificates["_origin"]["fullchain"] == certificates["origin"]["fullchain"] {
		t.Fatal("the tenant took carrel's pair")
	}
	if !strings.Contains(caddy, "/etc/caddy/carrel-certs/origin/fullchain.pem") || !strings.Contains(caddy, "/etc/caddy/carrel-certs/_origin/fullchain.pem") {
		t.Fatal(caddy)
	}
}

func TestSyncGatewayReturnsTheFingerprintsItSent(t *testing.T) {
	p, b, _ := originFixture(t)
	var sent D
	b.call = func(r D, target string) (any, error) {
		if target == "carrel-gateway" {
			sent = r
		}
		return D{}, nil
	}
	state, _ := gatewayState(t)
	held := p.execution(context.Background()).SyncGateway(state)
	pair := obj(obj(sent["certificates"])["_origin"])
	if sent["op"] != "sync" || held["_origin"] != fingerprint(pair["fullchain"]) || held["zyx1121"] == nil {
		t.Fatal(held)
	}
}

func TestARejectedGatewayPairNamesNoTenantToTheCaller(t *testing.T) {
	p, b, _ := originFixture(t)
	b.call = func(r D, target string) (any, error) { return D{}, nil }
	state, _ := gatewayState(t)
	other, _ := testPair(t, "*.other.winlab.tw")
	obj(dicts(state["certificates"])[0])["fullchain"] = string(other)
	f, ok := attempt(func() { p.execution(context.Background()).SyncGateway(state) }).(Failure)
	e := obj(f.Result["error"])
	if !ok || e["code"] != "backend_unavailable" || strings.Contains(fmt.Sprint(f.Result), "zyx1121") {
		t.Fatal(f.Result)
	}
}

func TestAnAdapterReplyIsCapped(t *testing.T) {
	// Through a real process pipe, as SSHBackend reads it.
	b := cappedBuffer{max: 4}
	cmd := exec.Command("head", "-c", "1000000", "/dev/zero")
	cmd.Stdout = &b
	if err := cmd.Run(); err == nil || b.buf.Len() > 4 {
		t.Fatal("over the cap", b.buf.Len(), err)
	}
}

func TestTruncateKeepsWholeCharacters(t *testing.T) {
	if got := truncate("ab閘道", 4); got != "道" {
		t.Fatalf("%q", got)
	}
}

func TestGatewayRoutesAServiceToItsHostsRouter(t *testing.T) {
	state, origin := gatewayState(t)
	state["domains"] = append(arr(state["domains"]),
		D{"id": "9", "tenant_n": 3, "service": "3-hook", "sub": "hook", "name": "hook.zyx1121.winlab.tw", "state": "ready"},
		// A service with no route (removed, or its host unconfigured) answers 503.
		D{"id": "10", "tenant_n": 3, "service": "3-gone", "sub": "gone", "name": "gone.zyx1121.winlab.tw", "state": "ready"},
		// Another tenant's route never serves this tenant's name.
		D{"id": "11", "tenant_n": 3, "service": "4-other", "sub": "other", "name": "other.zyx1121.winlab.tw", "state": "ready"})
	state["service_routes"] = []any{
		D{"id": "3-hook", "tenant_n": 3, "router": "10.200.0.20:8090", "host_id": "t3-hook"},
		D{"id": "4-other", "tenant_n": 4, "router": "10.200.0.20:8090", "host_id": "t4-other"},
	}
	caddy, _, _ := gatewayConfig(state, "carrel.winlab.tw", origin, dicts(state["certificates"]))
	tenant := strings.SplitN(caddy, "https://*.zyx1121.winlab.tw {", 2)[1]
	want := " @d9 host hook.zyx1121.winlab.tw\n handle @d9 {\n  reverse_proxy 10.200.0.20:8090 {\n   header_up X-Carrel-Service t3-hook\n   flush_interval -1\n  }\n }"
	if !strings.Contains(tenant, want) {
		t.Fatalf("no service route in\n%s", tenant)
	}
	for _, id := range []string{"10", "11"} {
		if !strings.Contains(tenant, " handle @d"+id+" {\n  respond 503\n }") {
			t.Fatalf("route %s does not answer 503", id)
		}
	}
	if strings.Contains(tenant, "t4-other") {
		t.Fatal("another tenant's service is reachable")
	}
}

func TestAnExpiredCertificateLeavesOnlyItsOwnNameOut(t *testing.T) {
	state, origin := gatewayState(t)
	oldCrt, oldKey := testPairUntil(t, time.Now().Add(-time.Hour), "*.old.winlab.tw")
	state["tenants"] = []any{D{"n": 3, "slug": "zyx1121"}, D{"n": 4, "slug": "old"}}
	state["machines"] = append(arr(state["machines"]), D{"vmid": 10400, "tenant_n": 4, "name": "web", "ip": "10.200.4.10"})
	state["domains"] = append(arr(state["domains"]),
		D{"id": "8", "vmid": 10300, "sub": "blog", "name": "blog.zyx1121.winlab.tw", "target_port": 4000, "state": "ready"},
		D{"id": "9", "vmid": 10400, "sub": "web", "name": "web.old.winlab.tw", "target_port": 80, "state": "ready"})
	state["certificates"] = append(arr(state["certificates"]), D{"slug": "old", "fullchain": string(oldCrt), "privkey": string(oldKey)})
	build := func() (string, map[string]D) {
		caddy, _, certificates := gatewayConfig(state, "carrel.winlab.tw", origin, dicts(state["certificates"]))
		return caddy, certificates
	}
	caddy, certificates := build()
	if strings.Contains(caddy, "old.winlab.tw") || certificates["old"] != nil || certificates["zyx1121"] == nil || certificates["_origin"] == nil {
		t.Fatal(caddy)
	}
	if !strings.Contains(caddy, "@d7 host book.zyx1121.winlab.tw") || !strings.Contains(caddy, "@d8 host blog.zyx1121.winlab.tw") {
		t.Fatal("the other names are not served")
	}
	// Removing a route of another name takes effect while the pair is expired.
	state["domains"] = []any{arr(state["domains"])[0], arr(state["domains"])[2]}
	caddy, _ = build()
	if strings.Contains(caddy, "blog.zyx1121") || !strings.Contains(caddy, "@d7 host book.zyx1121.winlab.tw") {
		t.Fatal("the removed route is still served", caddy)
	}
}
