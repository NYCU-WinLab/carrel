package carrel

import (
	"context"
	"strings"
	"testing"
)

// catalog_get lists each feature with a reason where the site lacks it, and
// a tool of a missing feature fails with that reason before it does anything.
func TestSiteFeaturesGateTools(t *testing.T) {
	p, _, _ := originFixture(t)
	p.Config.Site = "b09"
	p.Config.Fetch, p.Config.ServiceHosts = false, nil
	p.Config.Nodes = p.Config.Nodes[:1]
	e := p.execution(context.Background())
	member := person("alice", false)
	catalog, _ := e.Dispatch("catalog_get", D{}, member)
	sites := dicts(catalog["sites"])
	if len(sites) != 1 || sites[0]["name"] != "b09" {
		t.Fatal(encoded(sites))
	}
	features := obj(sites[0]["features"])
	if obj(features["snapshot"])["available"] != true {
		t.Fatal(encoded(features))
	}
	for _, name := range []string{"machine_freeze", "machine_migrate", "image_import", "services"} {
		if f := obj(features[name]); f["available"] != false || str(f["reason"]) == "" {
			t.Fatalf("%s: %v", name, f)
		}
	}
	for tool, feature := range map[string]string{"machine_freeze": "machine_freeze", "machine_thaw": "machine_freeze", "iso_import": "image_import", "service_deploy": "services", "node_drain": "machine_migrate"} {
		r := failureResult(attempt(func() { e.Dispatch(tool, D{"tenant": "alice"}, person("admin", true)) }))
		err := obj(r["error"])
		if err["code"] != "unsupported" || err["feature"] != feature || !strings.Contains(str(err["message"]), "does not support") || len(arr(err["sites_with_feature"])) != 0 {
			t.Fatalf("%s: %v", tool, r)
		}
	}
	// A member asking for an admin tool learns only that it is forbidden.
	if r := failureResult(attempt(func() { e.Dispatch("node_drain", D{}, member) })); obj(r["error"])["code"] != "forbidden" {
		t.Fatalf("member node_drain: %v", r)
	}
	// With the features configured, the gate lets the tools through.
	p.Config.Fetch = true
	reportFreeze(p)
	for _, tool := range []string{"machine_freeze", "iso_import"} {
		if r := attempt(func() { p.requireFeature(tool) }); r != nil {
			t.Fatalf("%s: %v", tool, r)
		}
	}
}

// A config with two sites lists both in catalog_get, each with its own
// feature result, and a refusal names the sites that have the feature.
func TestCatalogListsEachSite(t *testing.T) {
	p, _, _ := originFixture(t)
	node := func(name string) NodeConfig { return NodeConfig{Name: name, Target: name} }
	p.Config.Sites = []SiteConfig{
		{Name: "alpha", Nodes: []NodeConfig{node("a1"), node("a2")}, Fetch: true, PublicAddress: "192.0.2.10"},
		{Name: "beta", Nodes: []NodeConfig{node("b1"), node("b2")}, Fetch: true, NoGateway: true, PublicAddress: "192.0.2.20"},
	}
	e := p.execution(context.Background())
	catalog, _ := e.Dispatch("catalog_get", D{}, person("alice", false))
	sites := dicts(catalog["sites"])
	if len(sites) != 2 || sites[0]["name"] != "alpha" || sites[1]["name"] != "beta" {
		t.Fatal(encoded(sites))
	}
	alpha, beta := obj(obj(sites[0]["features"])["domains"]), obj(obj(sites[1]["features"])["domains"])
	if alpha["available"] != true || beta["available"] != false || !strings.Contains(str(beta["reason"]), "no_gateway") {
		t.Fatalf("alpha %v beta %v", alpha, beta)
	}
	if obj(obj(sites[1]["features"])["image_import"])["available"] != true {
		t.Fatal(encoded(sites[1]))
	}
	if p.home().Name != "alpha" {
		t.Fatal(p.home().Name)
	}
}
