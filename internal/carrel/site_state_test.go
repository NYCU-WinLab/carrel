package carrel

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// privateStateFixture has alice's private site (s1-pve1) beside the lab node
// pve1, and rows of both alice and bob of every kind a state carries.
func privateStateFixture(t *testing.T) (*Execution, site, int, int) {
	t.Helper()
	p, s, alice := pairedFixture(t)
	bob := int(num(s.Register("sub-bob", "bob")["n"]))
	id, err := s.PairedSiteAdd(siteKindPrivate, alice, "alice", privatePrefix(1), []NodeConfig{{Name: "pve1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	put := func(kind string, id any, n int, row D) { s.Put(kind, id, n, merge(row, D{"tenant_n": n})) }
	secret := D{"readiness_token": "TOKEN-alice", "ca_principals": []any{"x"}, "freeze_backup": "pbs:1", "disk_volume": "local:vm-1",
		"ssh_keys": []any{"k"}, "user_data": "u"}
	put("machines", 10110, alice, merge(secret, D{"vmid": 10110, "node": "s1-pve1", "ip": "10.1.1.10", "name": "home"}))
	put("machines", 10111, alice, D{"vmid": 10111, "node": "pve1", "ip": "10.200.1.11", "name": "lab-alice"})
	put("machines", 10210, bob, D{"vmid": 10210, "node": "pve1", "ip": "10.200.2.10", "name": "bob-vm", "readiness_token": "TOKEN-bob"})
	put("networks", "na", alice, D{"id": "na", "name": "alice-net"})
	put("networks", "nb", bob, D{"id": "nb", "name": "bob-net"})
	put("ports", "1-20010-tcp", alice, D{"id": "1-20010-tcp", "ip": "10.1.1.10", "public_port": 20010})
	put("ports", "2-20020-tcp", bob, D{"id": "2-20020-tcp", "ip": "10.200.2.10", "public_port": 20020})
	put("peers", "own", alice, D{"id": "own", "source": "10.1.1.12/32", "target": "10.1.1.10", "port": 22})
	put("peers", "cross", alice, D{"id": "cross", "source": "10.200.2.10/32", "target": "10.1.1.10", "port": 22})
	put("peers", "bobs", bob, D{"id": "bobs", "source": "10.200.2.11/32", "target": "10.200.2.10", "port": 22})
	put("vips", "vb", bob, D{"id": "vb", "ip": "10.200.2.251"})
	put("public_ips", "pb", bob, D{"id": "pb", "address": "140.113.60.170", "vmid": 10210})
	put("vpn_clients", "cb", bob, D{"id": "cb", "address": "10.201.2.2", "expires_at": now() + 3600})
	e := &Execution{P: p, S: s, Ctx: context.Background()}
	return e, p.privateSites(siteActive)[0], alice, bob
}

func TestAPrivateSiteGetsOnlyItsOwnersRows(t *testing.T) {
	e, st, alice, _ := privateStateFixture(t)
	lab := e.S.Desired()
	lab["domains"] = []D{{"id": "da", "tenant_n": alice, "name": "a.alice.winlab.tw"}, {"id": "db", "tenant_n": 2, "name": "b.bob.winlab.tw"}}
	lab["fetch"] = true
	got := e.siteState(lab, st)
	if want := encoded([]D{{"n": alice, "slug": "alice", "status": "active"}}); string(encoded(got["tenants"])) != string(want) {
		t.Fatal("tenants", got["tenants"])
	}
	machines := dicts(got["machines"])
	if len(machines) != 1 || integer(machines[0]["vmid"]) != 10110 {
		t.Fatal("only alice's machine on her site", machines)
	}
	for _, k := range privateMachineDrops {
		if _, ok := machines[0][k]; ok {
			t.Fatal("a private site got", k)
		}
	}
	ids := func(k string) []string {
		out := []string{}
		for _, r := range dicts(got[k]) {
			out = append(out, str(r["id"]))
		}
		return out
	}
	for k, want := range map[string][]string{"networks": {"na"}, "ports": {"1-20010-tcp"}, "peers": {"own"}, "domains": {"da"}} {
		if !reflect.DeepEqual(ids(k), want) {
			t.Fatal(k, ids(k))
		}
	}
	for _, k := range []string{"vips", "public_ips", "vpn_clients", "fetch", "certificates", "domain_grants", "delegated_names"} {
		if _, ok := got[k]; ok {
			t.Fatal("a private site got", k, got[k])
		}
	}
	text := string(encoded(got))
	for _, leak := range []string{"bob", "10.200.2.", "TOKEN", "10111", "pbs:1", "140.113.60.170"} {
		if strings.Contains(text, leak) {
			t.Fatal("the private state holds", leak)
		}
	}
}

func TestALabSiteKeepsTheLabState(t *testing.T) {
	e, _, _, _ := privateStateFixture(t)
	lab := e.withoutPrivateMachines(e.S.Desired())
	if got := e.siteState(lab, e.P.home()); !reflect.DeepEqual(got, lab) {
		t.Fatal("the lab state changed")
	}
	// Every row but the private machine (#1098).
	if len(dicts(lab["machines"])) != 2 || len(dicts(lab["tenants"])) != 2 || strings.Contains(string(encoded(lab)), "10110") {
		t.Fatal("the lab state's rows", lab["machines"])
	}
}

func TestOwnsSource(t *testing.T) {
	st := site{Prefix: privatePrefix(7)}
	for source, want := range map[string]bool{"10.200.3.10/32": true, "10.200.3.10": true, "10.7.3.12/32": true, "10.200.3.0/24": true,
		"10.200.4.10/32": false, "10.7.4.12/32": false, "10.200.0.0/16": false, "0.0.0.0/0": false, "bad": false, "": false} {
		if got := ownsSource(source, 3, st); got != want {
			t.Error(source, got)
		}
	}
	if ownsSource("10.7.3.12/32", 3, site{Prefix: "10.7"}) {
		t.Error("a bad prefix owns nothing")
	}
}
