package carrel

import "testing"

// A private network belongs to one site (#1408): create records it, a NIC
// attach refuses a machine on another site, and a network from before sites
// were recorded reads as the home site.
func TestNetworkBindsToOneSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	reportFreeze(p)
	twoSites(p)
	runQueue(p)

	r := member(p, "network_create", D{"name": "nogpu"})
	if f := failure(r); f["code"] != "invalid" || !equal(f["sites"], []any{"b09", "gpu"}) {
		t.Fatal(string(encoded(r)))
	}
	assertOK(t, member(p, "network_create", D{"name": "gpunet", "site": "gpu"}))
	assertOK(t, member(p, "network_create", D{"name": "homenet", "site": "b09"}))
	if n := find(p.Store.Objects("networks", 1), func(v D) bool { return v["name"] == "gpunet" }); n == nil || n["site"] != "gpu" {
		t.Fatal(n)
	}

	seedMachine(p, "web", 10200)
	gpu := seedMachine(p, "gpuvm", 10201)
	gpu["node"] = "carrel03"
	p.Store.Put("machines", 10201, 1, gpu)

	r = member(p, "machine_nic_attach", D{"machine": "web", "network": "gpunet"})
	if f := failure(r); f["code"] != "invalid" || f["site"] != "b09" {
		t.Fatal(string(encoded(r)))
	}
	if m := p.Store.Get("machines", "10200"); len(dicts(m["nics"])) != 0 {
		t.Fatal("a refused attach left a NIC")
	}
	assertOK(t, member(p, "machine_nic_attach", D{"machine": "gpuvm", "network": "gpunet"}))
	assertOK(t, member(p, "machine_nic_attach", D{"machine": "web", "network": "homenet"}))

	// An old network has no site: it reads as the home site.
	p.Store.Put("networks", "p00199", 1, D{"id": "p00199", "tenant_n": 1, "serial": 99, "name": "old", "mode": "raw_l2", "mtu": 1450})
	if f := failure(member(p, "machine_nic_attach", D{"machine": "gpuvm", "network": "old"})); f["code"] != "invalid" {
		t.Fatal(f)
	}
	assertOK(t, member(p, "machine_nic_attach", D{"machine": "web", "network": "old"}))
}
