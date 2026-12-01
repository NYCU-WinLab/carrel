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
