package carrel

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// The acceptance of #568 with fakes, end to end (#1104): alice mints a
// code, her agent redeems it, an admin approves it, the agent fetches its
// certificate and claims work, alice creates a machine there, and then
// the isolation holds: bob cannot place on her site, her site's state is
// hers only, and a revoke shuts her agent out.
func TestPrivateSiteAcceptance(t *testing.T) {
	p, b := fixture(t)
	withPairing(t, p)
	withPrivateCA(t, p)
	srv, client := pairingServer(t, p, unlimited())
	ctx := context.Background()
	admin := person("root", true)

	// Mint, redeem, approve.
	token, key, node := pairedAgent(t, p, client, srv.URL)
	st := p.privateSites(siteActive)
	if len(st) != 1 || st[0].Nodes[0].Name != node || st[0].Prefix != "10.1.0.0/16" {
		t.Fatalf("approved site %v", st)
	}
	site := st[0]

	// The agent fetches its certificate and claims on the pairing listener only.
	code, got := fetchCert(t, client, srv.URL, token, key)
	if code != 200 || got["state"] != "active" {
		t.Fatalf("certificate: %d %v", code, got)
	}
	leaf := leafOf(t, str(got["certificate"]))
	pairing := p.pairingHandler(unlimited())
	if c := claimAs(pairing, node, leaf); c != 200 {
		t.Fatalf("claim: %d", c)
	}
	if c := claimAs(p.AgentHandler(), node, leaf); c != 403 {
		t.Fatalf("claim on the lab listener: %d", c)
	}

	// Create: alice's machine lands on her node with an address from her prefix.
	p.Hub.Claim(ctx, node, "s", 1, nil, 0)
	var mu sync.Mutex
	sent := map[string][]D{}
	b.call = func(r D, target string) (any, error) {
		mu.Lock()
		sent[target] = append(sent[target], clone(r))
		mu.Unlock()
		switch r["op"] {
		case "inventory":
			if target == site.first().Target {
				return merge(baseInventory(), D{"node": "pve"}), nil
			}
			return baseInventory(), nil
		case "storage_usage":
			return []D{}, nil
		}
		return D{"status": "running"}, nil
	}
	p.sshProbe = func(context.Context, D) bool { return true }
	runQueue(p)
	app := NewApp(p, nil)
	key1 := D{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoldenGoldenGoldenGoldenGoldenGoldenGold golden"}
	alice, bob := person("alice", false), person("bob", false)
	assertOK(t, app.Call(ctx, "ssh_key_add", key1, alice))
	assertOK(t, app.Call(ctx, "ssh_key_add", key1, bob))
	r := app.Call(ctx, "machine_create", D{"name": "home", "site": site.Name}, alice)
	assertOK(t, r)
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cur := p.Store.Get("operations", str(obj(r["operation"])["id"])); cur["state"] != "queued" && cur["state"] != "running" {
			break
		}
	}
	mu.Lock()
	created := find(sent[site.first().Target], func(r D) bool { return r["op"] == "create" })
	mu.Unlock()
	if created == nil || !strings.HasPrefix(str(obj(created["machine"])["ip"]), "10.1.") {
		t.Fatal("the create did not reach alice's node with a 10.1 address", created)
	}

	// Placement: bob cannot create on alice's site.
	out := app.Call(ctx, "machine_create", D{"name": "intruder", "site": site.Name}, bob)
	refusal := obj(out["error"])
	if refusal["code"] == nil {
		refusal = obj(obj(out["operation"])["error"])
	}
	if refusal["code"] != "invalid" || strings.Contains(string(encoded(refusal["sites"])), site.Name) {
		t.Fatal("bob placed a machine on alice's site, or saw it", string(encoded(out)))
	}

	// Network: the private site's state holds alice's rows only, and the
	// exit node's peer list admits only her site's prefix.
	bobN := integer(find(p.Store.Tenants(), func(t D) bool { return t["slug"] == "bob" })["n"])
	p.Store.Put("machines", 10290, bobN, merge(seedMachine(p, "bob-lab", 10290), D{"tenant_n": bobN, "node": "carrel01", "ip": fmt.Sprintf("10.200.%d.90", bobN)}))
	e := &Execution{P: p, S: p.Store, Ctx: ctx}
	lab := p.Store.Desired()
	if len(dicts(lab["machines"])) < 2 || len(dicts(lab["tenants"])) < 2 {
		t.Fatal("the lab state lacks bob's rows, so the checks below prove nothing", string(encoded(lab["machines"])))
	}
	state := e.siteState(lab, site)
	if tenants := dicts(state["tenants"]); len(tenants) != 1 || tenants[0]["slug"] != "alice" {
		t.Fatal("a private site's tenants", tenants)
	}
	machines := dicts(state["machines"])
	if len(machines) != 1 || !site.has(str(machines[0]["node"])) || !strings.HasPrefix(str(machines[0]["ip"]), "10.1.") {
		t.Fatal("a private site's machines", string(encoded(machines)))
	}
	if strings.Contains(string(encoded(state)), "bob") {
		t.Fatal("a private site's state names bob")
	}
	p.recordSiteKey(node, keyA)
	peers := e.sitePeers()
	// The exit node routes only her /24 of the site prefix to the site.
	if len(peers) != 1 || peers[0]["prefix"] != "10.1.1.0/24" || peers[0]["owner_lab_prefix"] != "10.200.1.0/24" || peers[0]["network_access"] != "tenant" {
		t.Fatal("site peers", string(encoded(peers)))
	}

	// Revoke: no sign-in, no peer, no new certificate.
	if out := p.Execute(ctx, "site_revoke", D{"site": site.Name, "confirm": site.Name}, admin); out["state"] != siteRevoked {
		t.Fatal("revoke", out)
	}
	if c := claimAs(pairing, node, leaf); c != 403 {
		t.Fatalf("claim after the revoke: %d", c)
	}
	if len(e.sitePeers()) != 0 {
		t.Fatal("a revoked site keeps its peer")
	}
	if code, _ := fetchCert(t, client, srv.URL, token, key); code != 403 {
		t.Fatalf("certificate after the revoke: %d", code)
	}
}
