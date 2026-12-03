package carrel

import (
	"context"
	"strconv"
	"testing"
)

// entryFixture has alice's live private site with the machine home on it,
// and her lab machine lab.
func entryFixture(t *testing.T) (*Platform, *App, site, int) {
	t.Helper()
	p, _ := fixture(t)
	alice := int(num(find(p.Store.Tenants(), func(t D) bool { return t["slug"] == "alice" })["n"]))
	id, err := p.Store.PairedSiteAdd(siteKindPrivate, alice, "alice", privatePrefix(1), []NodeConfig{{Name: "pve1"}})
	must(err)
	must(p.Store.PairedSiteState(id, siteActive))
	st := p.privateSites(siteActive)[0]
	p.Store.SitePut(siteKeysKind, strconv.Itoa(st.ID), D{"key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	p.Store.Put("machines", 10190, alice, merge(seedMachine(p, "home", 10190), D{"tenant_n": alice, "node": st.first().Name, "ip": "10.1." + strconv.Itoa(alice) + ".90", "host": 90}))
	p.Store.Put("machines", 10191, alice, merge(seedMachine(p, "lab", 10191), D{"tenant_n": alice, "ip": "10.200." + strconv.Itoa(alice) + ".91", "host": 91}))
	p.Hub.Claim(context.Background(), st.first().Name, "s", 1, nil, 0)
	runQueue(p)
	return p, NewApp(p, nil), st, alice
}

func TestAPrivateMachineTakesALabPortOnlyAfterApproval(t *testing.T) {
	p, app, st, _ := entryFixture(t)
	ctx, alice, admin := context.Background(), person("alice", false), person("root", true)
	open := D{"machine": "home", "port": 22, "proto": "tcp"}
	if out := app.Call(ctx, "port_open", open, alice); failure(out)["code"] != "forbidden" {
		t.Fatal("opened without approval:", string(encoded(out)))
	}
	r := app.Call(ctx, "port_request", D{"machine": "home", "port": 22, "proto": "tcp", "reason": "ssh from outside"}, alice)
	req := obj(r["request"])
	if req["vmid"] == nil || req["site"] != st.Name || integer(req["public_port"]) != 0 {
		t.Fatal("request:", string(encoded(r)))
	}
	if out := app.Call(ctx, "request_approve", D{"id": req["id"]}, admin); out["ok"] == false {
		t.Fatal("approve:", string(encoded(out)))
	}
	e := &Execution{P: p, S: p.Store, Ctx: ctx}
	if peer := e.labPeer(st); peer != nil && contains(arr(peer["allowed_ips"]), siteEntryAddress+"/32") {
		t.Fatal("the entry address before any port")
	}
	// Another port of the same machine is not approved.
	if out := app.Call(ctx, "port_open", D{"machine": "home", "port": 80, "proto": "tcp"}, alice); failure(out)["code"] != "forbidden" {
		t.Fatal("another port opened:", string(encoded(out)))
	}
	out := app.Call(ctx, "port_open", open, alice)
	grant := opPort(out)
	if grant["public_port"] == nil {
		t.Fatal("open after approval:", string(encoded(out)))
	}
	ports := e.labPorts(dicts(p.Store.Desired()["ports"]))
	if len(ports) != 1 || ports[0]["site_entry"] != true {
		t.Fatal("lab state ports:", ports)
	}
	p.Store.SitePut("site_hub", "exit", D{"public_key": "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "port": sitePort})
	p.Config.PublicAddress = "140.113.60.184"
	if peer := e.labPeer(st); peer == nil || !contains(arr(peer["allowed_ips"]), siteEntryAddress+"/32") {
		t.Fatal("no entry address in the site's peer:", peer)
	}
	// Revoked, the site's port leaves the lab state.
	must(p.Store.PairedSiteState(st.ID, siteRevoked))
	if ports := e.labPorts(dicts(p.Store.Desired()["ports"])); len(ports) != 0 {
		t.Fatal("a revoked site's port stayed:", ports)
	}
}

func TestAnApprovedSpecialPortServesItsTargetOnly(t *testing.T) {
	_, app, _, _ := entryFixture(t)
	ctx, alice, admin := context.Background(), person("alice", false), person("root", true)
	r := app.Call(ctx, "port_request", D{"machine": "home", "port": 25565, "public_port": 25565, "reason": "minecraft at home"}, alice)
	if out := app.Call(ctx, "request_approve", D{"id": obj(r["request"])["id"]}, admin); out["ok"] == false {
		t.Fatal("approve:", string(encoded(out)))
	}
	// The lab machine cannot take the port approved for home.
	if out := app.Call(ctx, "port_open", D{"machine": "lab", "port": 25565, "proto": "tcp", "public_port": 25565}, alice); failure(out)["code"] != "conflict" {
		t.Fatal("moved to the lab machine:", string(encoded(out)))
	}
	if out := app.Call(ctx, "port_open", D{"machine": "home", "port": 25565, "proto": "tcp", "public_port": 25565}, alice); opPort(out)["public_port"] == nil {
		t.Fatal("the approved target:", string(encoded(out)))
	}
	// A lab machine cannot ask by machine.
	if out := app.Call(ctx, "port_request", D{"machine": "lab", "port": 22, "reason": "lab machine"}, alice); failure(out)["code"] != "invalid" {
		t.Fatal("lab machine request:", string(encoded(out)))
	}
}

// opPort is the port a finished port_open operation returned.
func opPort(out D) D { return obj(obj(obj(out["operation"])["result"])["port"]) }

func TestAnApprovalLeavesWithItsMachine(t *testing.T) {
	p, app, st, alice := entryFixture(t)
	ctx, member, admin := context.Background(), person("alice", false), person("root", true)
	r := app.Call(ctx, "port_request", D{"machine": "home", "port": 22, "reason": "ssh from outside"}, member)
	if out := app.Call(ctx, "request_approve", D{"id": obj(r["request"])["id"]}, admin); out["ok"] == false {
		t.Fatal("approve:", string(encoded(out)))
	}
	home := p.Store.Get("machines", "10190")
	p.execution(ctx).Transaction(func(tx *Execution) { tx.forgetMachine(alice, home); tx.S.Remove("machines", 10190) })
	if len(p.execution(ctx).specialPorts(alice)) != 0 {
		t.Fatal("the grant outlived its machine")
	}
	// A new machine at the same VMID on the site asks again.
	p.Store.Put("machines", 10190, alice, merge(seedMachine(p, "home2", 10190), D{"tenant_n": alice, "node": st.first().Name, "ip": "10.1." + strconv.Itoa(alice) + ".90", "host": 90}))
	if out := app.Call(ctx, "port_open", D{"machine": "home2", "port": 22, "proto": "tcp"}, member); failure(out)["code"] != "forbidden" {
		t.Fatal("inherited the approval:", string(encoded(out)))
	}
}

// nameFixture is entryFixture with a DNS provider for special domains.
func nameFixture(t *testing.T) (*Platform, *App, site, int) {
	p, app, st, alice := entryFixture(t)
	dns := &statefulDNS{records: map[string][]D{}, list: true, zones: []D{{"id": "0123456789abcdef0123456789abcdef", "name": "lab.example", "token": "zone-token-0123456789abcdef"}}}
	p.Config.CloudflareAPI = dns.serve(t).URL
	p.Config.CloudflareToken, p.Config.CloudflareZone = "test", "test"
	p.certificatePrepare = func(D) D { return D{"state": "ready"} }
	return p, app, st, alice
}

func TestAPrivateMachineTakesALabNameOnlyAfterApproval(t *testing.T) {
	p, app, st, alice := nameFixture(t)
	ctx, member, admin := context.Background(), person("alice", false), person("root", true)
	add := D{"name": "home.winlab.tw", "machine": "home", "target_port": 8080}
	if out := app.Call(ctx, "domain_add", D{"sub": "home", "machine": "home", "target_port": 8080}, member); failure(out)["code"] != "forbidden" {
		t.Fatal("a sub name without approval:", string(encoded(out)))
	}
	// Only an exact name, and only for a private site's machine.
	if out := app.Call(ctx, "domain_request", D{"name": "*.home.winlab.tw", "kind": "wildcard", "machine": "home", "target_port": 8080, "reason": "home pages"}, member); obj(out["error"])["code"] != "invalid" {
		t.Fatal("a wildcard for a private target:", string(encoded(out)))
	}
	if out := app.Call(ctx, "domain_request", D{"name": "lab.winlab.tw", "machine": "lab", "target_port": 8080, "reason": "lab pages"}, member); obj(out["error"])["code"] != "invalid" {
		t.Fatal("a target on a lab machine:", string(encoded(out)))
	}
	r := app.Call(ctx, "domain_request", D{"name": "home.winlab.tw", "machine": "home", "target_port": 8080, "reason": "my home page"}, member)
	req := obj(r["request"])
	if integer(req["vmid"]) != 10190 || req["target"] == nil {
		t.Fatal("request:", string(encoded(r)))
	}
	if out := app.Call(ctx, "request_approve", D{"id": req["id"]}, admin); out["ok"] == false {
		t.Fatal("approve:", string(encoded(out)))
	}
	// Another port, another machine and a transfer stay refused.
	if out := app.Call(ctx, "domain_add", merge(add, D{"target_port": 22}), member); failure(out)["code"] != "forbidden" {
		t.Fatal("another port:", string(encoded(out)))
	}
	if out := app.Call(ctx, "domain_add", merge(add, D{"machine": "lab"}), member); failure(out)["code"] != "conflict" {
		t.Fatal("moved to the lab machine:", string(encoded(out)))
	}
	if out := app.Call(ctx, "domain_transfer", D{"name": "home.winlab.tw", "tenant": "bob"}, admin); obj(out["error"])["code"] != "conflict" {
		t.Fatal("transferred:", string(encoded(out)))
	}
	// The fixture has no certificate: the add passes its checks, then waits.
	if out := app.Call(ctx, "domain_add", add, member); failure(out)["code"] != nil && failure(out)["code"] != "backend_unavailable" {
		t.Fatal("the approved target:", string(encoded(out)))
	}
	e := p.execution(ctx)
	domains := e.labDomains(dicts(p.Store.Desired()["domains"]))
	if len(domains) != 1 || domains[0]["site_entry"] != true || domains[0]["ip"] != "10.1."+strconv.Itoa(alice)+".90" {
		t.Fatal("lab state domains:", domains)
	}
	p.Store.SitePut("site_hub", "exit", D{"public_key": "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "port": sitePort})
	p.Config.PublicAddress = "140.113.60.184"
	peer := e.labPeer(st)
	if peer == nil || !contains(arr(peer["allowed_ips"]), siteGatewayAddress+"/32") || contains(arr(peer["allowed_ips"]), siteEntryAddress+"/32") {
		t.Fatal("the site's peer:", peer)
	}
	// The gateway proxies to the machine's address.
	state := D{"domains": []any{merge(domains[0], D{"state": "ready"})}, "domain_grants": p.Store.Objects("domain_grants"), "tenants": p.Store.Tenants()}
	slugs := tenantSlugs(state)
	grants, srv := grantIndex(state, slugs, "")
	_, routes := domainRoutes(state, slugs, map[int]D{}, map[string]D{}, grants, srv, map[int]int{}, map[string]D{})
	if r := routes[str(domains[0]["grant"])]; len(r) != 1 || r[0].address != "10.1."+strconv.Itoa(alice)+".90" || r[0].port != 8080 {
		t.Fatal("gateway routes:", routes)
	}
	// A new machine at the VMID is not the one approved.
	home := p.Store.Get("machines", "10190")
	p.Store.Put("machines", 10190, alice, merge(home, D{"allocation_id": "another"}))
	g := e.grants()[0]
	if code := failCode(func() { e.checkNameGrant(g, 10190, 8080, true) }); code != "forbidden" {
		t.Fatal("a new machine at the VMID took the name:", code)
	}
	must(p.Store.PairedSiteState(st.ID, siteRevoked))
	if domains := e.labDomains(dicts(p.Store.Desired()["domains"])); len(domains) != 0 {
		t.Fatal("a revoked site's domain stayed:", domains)
	}
}

// A name approved for a private machine goes back with the machine (#1213).
func TestANameApprovalLeavesWithItsMachine(t *testing.T) {
	p, app, _, alice := nameFixture(t)
	ctx, member, admin := context.Background(), person("alice", false), person("root", true)
	r := app.Call(ctx, "domain_request", D{"name": "home.winlab.tw", "machine": "home", "target_port": 8080, "reason": "my home page"}, member)
	req := obj(r["request"])
	if out := app.Call(ctx, "request_approve", D{"id": req["id"]}, admin); out["ok"] == false {
		t.Fatal("approve:", string(encoded(out)))
	}
	e := p.execution(ctx)
	if len(e.grants(alice)) != 1 {
		t.Fatal("no grant after approval")
	}
	home := p.Store.Get("machines", "10190")
	e.removeMachineRecord(alice, home)
	if len(e.grants(alice)) != 0 {
		t.Fatal("the name outlived its machine")
	}
	if got := p.Store.Get("requests", str(req["id"])); got == nil || got["status"] != "released" {
		t.Fatal("the request stayed:", got)
	}
}

// failCode is the code f fails with, or "" when it returns.
func failCode(f func()) (code any) {
	defer func() {
		if r := recover(); r != nil {
			code = obj(r.(Failure).Result["error"])["code"]
		}
	}()
	f()
	return ""
}

func TestOwnAddressRecordsAreBounded(t *testing.T) {
	p, app, _, alice := entryFixture(t)
	ctx, member := context.Background(), person("alice", false)
	for i := 0; i < ownEntryLimit; i++ {
		open := D{"machine": "home", "port": 22, "proto": "tcp", "public_port": 2000 + i, "address": "8.8.4.4"}
		if out := app.Call(ctx, "port_open", open, member); failure(out)["code"] != nil {
			t.Fatal(i, string(encoded(out)))
		}
	}
	if len(p.execution(ctx).ownEntries(alice)) != ownEntryLimit {
		t.Fatal("records:", len(p.execution(ctx).ownEntries(alice)))
	}
	over := D{"machine": "home", "port": 22, "proto": "tcp", "public_port": 3999, "address": "8.8.4.4"}
	if out := app.Call(ctx, "port_open", over, member); failure(out)["code"] != "quota_exceeded" {
		t.Fatal("over the cap:", string(encoded(out)))
	}
	again := D{"machine": "home", "port": 22, "proto": "tcp", "public_port": 2000, "address": "8.8.4.4"}
	if out := app.Call(ctx, "port_open", again, member); failure(out)["code"] != nil {
		t.Fatal("an existing record stays idempotent:", string(encoded(out)))
	}
}

func TestAnOwnAddressIsOnlyRecorded(t *testing.T) {
	p, app, _, alice := entryFixture(t)
	ctx, member := context.Background(), person("alice", false)
	p.Config.PublicAddress = "140.113.60.184"
	open := D{"machine": "home", "port": 22, "proto": "tcp", "public_port": 2222, "address": "8.8.4.4"}
	before := p.Store.Desired()
	out := app.Call(ctx, "port_open", open, member)
	port := opPort(out)
	if port["id"] != "own-10190-2222-tcp" || port["endpoint"] != "8.8.4.4:2222" || port["own_address"] != true {
		t.Fatal("record:", string(encoded(out)))
	}
	// Nothing for any node, and no lab quota.
	if string(encoded(p.Store.Desired()["ports"])) != string(encoded(before["ports"])) || num(obj(obj(p.execution(ctx).Quota(p.Store.TenantN(alice), ""))["used"])["public_ports"]) != 0 {
		t.Fatal("the record reached the lab state or the quota")
	}
	list := app.Call(ctx, "port_list", D{}, member)
	if len(arr(list["own_address_ports"])) != 1 || len(arr(list["ports"])) != 0 {
		t.Fatal("list:", string(encoded(list)))
	}
	p.Store.SitePut("public_pool", "netbox", D{"ranges": []any{D{"start": "9.9.9.10/24", "end": "9.9.9.20/24"}}})
	for _, bad := range []D{
		{"address": "9.9.9.10"},                    // the lab's public pool, first address
		{"address": "9.9.9.20"},                    // the lab's public pool, last address
		{"address": "::ffff:9.9.9.15"},             // the lab's public pool, IPv4-mapped
		{"address": "140.113.60.184"},              // the lab's address
		{"address": "10.0.0.1"},                    // private
		{"address": "home.winlab.tw"},              // the lab's zone
		{"address": "nope_name"},                   // no host name
		{"machine": "lab", "address": "8.8.4.4"},   // a lab machine
		{"address": "8.8.4.4", "public_port": nil}, // which port the router opens
	} {
		if out := app.Call(ctx, "port_open", merge(open, bad), member); failure(out)["code"] != "invalid" {
			t.Fatal(bad, string(encoded(out)))
		}
	}
	if out := app.Call(ctx, "port_open", merge(open, D{"address": "9.9.9.21", "public_port": 2224, "dry_run": true}), member); failure(out)["code"] != nil {
		t.Fatal("an address next to the pool:", string(encoded(out)))
	}
	if out := app.Call(ctx, "port_open", merge(open, D{"address": "8.8.8.8"}), member); failure(out)["code"] != "conflict" {
		t.Fatal("another address on the same port:", string(encoded(out)))
	}
	if out := app.Call(ctx, "port_open", merge(open, D{"address": "Home.Example.org.", "public_port": 2223}), member); opPort(out)["endpoint"] != "home.example.org:2223" {
		t.Fatal("a host name of the owner's:", string(encoded(out)))
	}
	if out := app.Call(ctx, "port_close", D{"id": "own-10190-2222-tcp"}, member); failure(out)["code"] != nil {
		t.Fatal("close:", string(encoded(out)))
	}
	if len(p.execution(ctx).ownEntries(alice)) != 1 {
		t.Fatal("close removed another record, or none")
	}
	// The machine's records leave with it.
	home := p.Store.Get("machines", "10190")
	p.execution(ctx).Transaction(func(tx *Execution) { tx.forgetMachine(alice, home) })
	if len(p.execution(ctx).ownEntries(alice)) != 0 {
		t.Fatal("a record outlived its machine")
	}
}

// Review of #568 step 4: an approval names the machine's allocation, a
// numeric string in a site's reply gets the number checks, a suspended
// owner's site keeps no tunnel peer and no entry, and a private site gets
// no lab public address.
func TestReviewFindingsOfPrivateSites(t *testing.T) {
	p, app, st, alice := entryFixture(t)
	ctx, member, admin := context.Background(), person("alice", false), person("root", true)
	e := p.execution(ctx)
	r := app.Call(ctx, "port_request", D{"machine": "home", "port": 22, "reason": "ssh from outside"}, member)
	home := p.Store.Get("machines", "10190")
	// Another machine at the same VMID and name before the approval.
	p.Store.Put("machines", 10190, alice, merge(home, D{"allocation_id": "another"}))
	if out := app.Call(ctx, "request_approve", D{"id": obj(r["request"])["id"]}, admin); obj(out["error"])["code"] != "conflict" {
		t.Fatal("approved for a replaced machine:", string(encoded(out)))
	}
	p.Store.Put("machines", 10190, alice, home)
	if out := app.Call(ctx, "request_approve", D{"id": obj(r["request"])["id"]}, admin); out["ok"] == false {
		t.Fatal("approve:", string(encoded(out)))
	}
	// After it, too.
	p.Store.Put("machines", 10190, alice, merge(home, D{"allocation_id": "another"}))
	if code := failCode(func() { e.entryGrant(alice, 10190, 22, "tcp", 0) }); code != "forbidden" {
		t.Fatal("a replaced machine took the approval:", code)
	}
	p.Store.Put("machines", 10190, alice, home)

	own := map[int]bool{10190: true}
	for _, bad := range []any{
		D{"status": D{"memory": D{"total": "NaN"}}},
		D{"storage": D{"used": "-50"}},
		D{"cpuinfo": D{"cpus": "Inf"}},
		D{"vmid": "10200"},
		D{"vmid": "abc"},
		D{"vmid": 10190.5},
		D{"snapshot_bytes": "1e999"},
		D{"thin_snapshots": []any{D{"bytes": "-1e999"}}},
	} {
		if badReport(bad, own, "") == "" {
			t.Fatal("accepted", bad)
		}
	}
	for _, name := range []string{"nan", "inf", "infinity", "NaN", "-Inf"} {
		if why := badReport(D{"machines": []any{D{"name": name, "snapshot": name, "storage": name}}}, own, ""); why != "" {
			t.Fatal("refused a name:", name, why)
		}
	}
	if why := badReport(D{"vmid": "10190", "status": D{"memory": D{"total": "1024"}}, "name": "home"}, own, ""); why != "" {
		t.Fatal("refused a good reply:", why)
	}

	p.Store.SitePut("site_hub", "exit", D{"public_key": "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "port": sitePort})
	if len(e.sitePeers()) != 1 || len(e.liveSiteMachines()) != 1 {
		t.Fatal("the live site before the suspension")
	}
	p.Store.Exec("UPDATE tenants SET status='suspended' WHERE n=?", alice)
	if len(e.sitePeers()) != 0 || len(e.liveSiteMachines()) != 0 {
		t.Fatal("a suspended owner's site kept its peer or entries")
	}
	p.Store.Exec("UPDATE tenants SET status='active' WHERE n=?", alice)

	p.Store.Put("public_ips", "203.0.113.10", alice, D{"address": "203.0.113.10", "tenant_n": alice, "vmid": 10191})
	if _, ok := e.siteState(D{}, st)["public_ips"]; ok {
		t.Fatal("a private site got the lab's public addresses")
	}
}

// Two sites that report one key: the second is refused, and the exit node
// never gets the key twice.
func TestASiteKeyIsHeldOnce(t *testing.T) {
	p, _, st, _ := entryFixture(t)
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	other, err := p.Store.PairedSiteAdd(siteKindPrivate, st.Owner, "alice-2", privatePrefix(2), []NodeConfig{{Name: "pve2"}})
	must(err)
	must(p.Store.PairedSiteState(other, siteActive))
	p.Store.SitePut(siteKeysKind, strconv.Itoa(other), D{"key": key})
	if len(p.execution(context.Background()).sitePeers()) != 1 {
		t.Fatal("a repeated key reached the exit node twice")
	}
	p.Store.SitePut(siteKeysKind, strconv.Itoa(other), D{})
	for _, s := range p.privateSites(siteActive) {
		if s.ID == other {
			p.recordSiteKey(s.first().Name, key)
		}
	}
	if str(p.Store.SiteGet(siteKeysKind, strconv.Itoa(other))["key"]) == key {
		t.Fatal("the second site took a key in use")
	}
}
