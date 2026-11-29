package carrel

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// A config may name its one site in a sites list instead of the flat keys
// (#1036); both describe the same site.
func TestSitesListAndFlatKeysDescribeTheSameSite(t *testing.T) {
	p, _, _ := originFixture(t)
	flat := p.Config
	flat.Site, flat.Database = "b09", "carrel.db"
	if err := flat.Validate(); err != nil {
		t.Fatal(err)
	}
	listed := flat
	listed.Sites = []SiteConfig{{Name: "b09", PublicAddress: flat.PublicAddress, Nodes: flat.Nodes, Fetch: flat.Fetch,
		NoGateway: flat.NoGateway, ServiceHosts: flat.ServiceHosts, IPv6Prefix: flat.IPv6Prefix}}
	listed.Site, listed.PublicAddress, listed.Nodes, listed.Fetch, listed.NoGateway, listed.ServiceHosts, listed.IPv6Prefix = "", "", nil, false, false, nil, ""
	if err := listed.Validate(); err != nil {
		t.Fatal(err)
	}
	a, b := &Platform{Config: flat}, &Platform{Config: listed}
	if !reflect.DeepEqual(a.Sites(), b.Sites()) {
		t.Fatalf("%+v != %+v", a.Sites(), b.Sites())
	}
	// A config without a site name is B09, as its DNS tags always said.
	flat.Site = ""
	if name := (&Platform{Config: flat}).home().Name; name != "b09" {
		t.Fatal(name)
	}
	for name, change := range map[string]func(*Config){
		"mixed with a flat key":      func(c *Config) { c.Fetch = true },
		"a second site":              func(c *Config) { c.Sites = append(c.Sites, SiteConfig{Name: "gpu", PublicAddress: "140.113.1.1"}) },
		"no name":                    func(c *Config) { c.Sites[0].Name = "" },
		"a name that is not a label": func(c *Config) { c.Sites[0].Name = "B09" },
		"no nodes":                   func(c *Config) { c.Sites[0].Nodes = nil },
	} {
		c := listed
		c.Sites = append([]SiteConfig(nil), listed.Sites...)
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// Each site reports its own features and plugin nodes, and a node belongs
// to the site that lists it.
func TestCatalogNamesEachSite(t *testing.T) {
	p, _ := fixture(t)
	p.Config.Nodes = nil
	p.Config.Sites = []SiteConfig{
		{Name: "b09", PublicAddress: "140.113.60.184", Nodes: []NodeConfig{{Name: "carrel01", Target: "carrel-node"}, {Name: "carrel02", Target: "carrel-node-2"}}},
		{Name: "gpu", PublicAddress: "140.113.1.1", Nodes: []NodeConfig{{Name: "gpu01", Target: "gpu-node"}}, Fetch: true},
	}
	sites := p.sites()
	if len(sites) != 2 || sites[0]["name"] != "b09" || sites[1]["name"] != "gpu" {
		t.Fatal(sites)
	}
	feature := func(s D, name string) bool { return obj(obj(s["features"])[name])["available"] == true }
	if !feature(sites[0], "machine_migrate") || feature(sites[1], "machine_migrate") {
		t.Error("migrate follows each site's node count")
	}
	if feature(sites[0], "image_import") || !feature(sites[1], "image_import") {
		t.Error("image import follows each site's fetcher")
	}
	if p.siteOf("gpu01").Name != "gpu" || p.siteOf("carrel02").Name != "b09" || p.siteOf("unknown").Name != "b09" {
		t.Error("siteOf")
	}
	if len(p.nodeConfigs()) != 3 || len(p.Nodes()) != 3 {
		t.Error("every node of every site")
	}
}

// twoSites splits the node fixture's 3 nodes into 2 sites: carrel01 and
// carrel02 are b09, carrel03 is gpu.
func twoSites(p *Platform) {
	nodes := p.Config.Nodes
	p.Config.Nodes = nil
	p.Config.Sites = []SiteConfig{
		{Name: "b09", PublicAddress: "140.113.60.184", Nodes: nodes[:2]},
		{Name: "gpu", PublicAddress: "140.113.1.1", Nodes: nodes[2:]},
	}
}

// A tenant's storage sample is added across the nodes of one site, one row
// per tenant and site: the home site under the tenant number, another under
// "<tenant>:<site>" (#1048).
func TestStorageSampleIsKeptPerSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	for i, node := range []string{"carrel01", "carrel02", "carrel03"} {
		p.Store.Put("machines", 10100+i, 1, D{"vmid": 10100 + i, "tenant_n": 1, "name": "m", "node": node})
	}
	e := p.execution(context.Background())
	e.RefreshStorage()
	home, ok1 := rowOf[storageUsage](p.Store, "storage_usage", "1")
	gpu, ok2 := rowOf[storageUsage](p.Store, "storage_usage", "1:gpu")
	if !ok1 || !ok2 || home.UniqueTotalBytes != 20 || home.Site != "b09" || gpu.UniqueTotalBytes != 10 || gpu.Site != "gpu" {
		t.Fatalf("%+v %+v", home, gpu)
	}
	// A snapshot quota check reads only its own site's sample.
	p.Store.Put("storage_usage", "1:gpu", 1, D{"tenant_n": 1, "site": "gpu", "available": true, "retained_snapshot_bytes": 3 * GiB, "sampled_at": now()})
	p.Store.Put("storage_usage", "1", 1, D{"tenant_n": 1, "available": true, "retained_snapshot_bytes": 5 * GiB, "sampled_at": now()})
	if h, _ := e.heldSample(1, "gpu"); h != 3 {
		t.Errorf("gpu %v", h)
	}
	// A row from before sites had a site reads as the home site's.
	if h, ok := e.heldSample(1, "b09"); !ok || h != 5 {
		t.Errorf("home %v %v", h, ok)
	}
	if _, ok := e.heldSample(2, "gpu"); ok {
		t.Error("another tenant has no sample")
	}
}

// A plugin record belongs to its machine's site, or to the site recorded
// with it once the machine has left; a record from before sites had names
// is the first site's. Its disk hold stays on its own site.
func TestLedgerRecordsBelongToTheirSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	e := p.execution(context.Background())
	p.Store.Put("machines", 10100, 1, D{"vmid": 10100, "tenant_n": 1, "name": "m", "node": "carrel03"})
	for _, c := range []struct {
		o    pluginObject
		want string
	}{
		{pluginObject{VMID: 10100}, "gpu"},
		{pluginObject{VMID: 10199, Site: "gpu"}, "gpu"},
		{pluginObject{VMID: 10199}, "b09"},
	} {
		if got := e.objectSite(c.o).Name; got != c.want {
			t.Errorf("%+v: %s", c.o, got)
		}
	}
	held := pluginObject{ID: "x/y/10199/s", Plugin: "x", Kind: "y", Name: "s", VMID: 10199, State: "ready", DiskGB: 7, Site: "gpu"}
	p.Store.Put(pluginObjectRows, held.ID, 1, decode(string(encoded(held))))
	for node, want := range map[string]int{"carrel01": 0, "carrel03": 1} {
		_, holds := e.nodeLoad(nodeRef{node, map[string]string{"carrel01": "node-01", "carrel03": "node-03"}[node]}, nil)
		if len(holds) != want {
			t.Errorf("%s holds %d", node, len(holds))
		}
	}
}

// A slot is free only when no machine of the tenant has it on any site, so
// a VMID never stands for 2 machines (#1037, gap C3).
func TestSlotsAreFreeAcrossEverySite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	p.Store.Put("machines", 10100, 1, D{"vmid": 10100, "tenant_n": 1, "name": "a", "node": "carrel01"})
	p.Store.Put("machines", 10101, 1, D{"vmid": 10101, "tenant_n": 1, "name": "b", "node": "carrel03"})
	if slot := p.execution(context.Background()).freeSlot(p.Store.TenantN(1)); slot != 2 {
		t.Fatal(slot)
	}
}

// Each site's catalog entry lists the plugins its own nodes report, and a
// plugin tool resolves from either site (#1052).
func TestPluginCatalogIsPerSite(t *testing.T) {
	p, b, _ := nodeFixture(t)
	withPlugin(t, p, b)
	twoSites(p)
	p.Hub.Hello("carrel03", "s", AgentProtocol, "test", []PluginInfo{{Name: "gpu", Contract: 1, Supported: true, Operations: []PluginOperation{
		{Name: "list", ReadOnly: true, Params: json.RawMessage(`{"type":"object"}`)}}}})
	p.Hub.Heartbeat("carrel03", "s", uint64(time.Now().UnixNano()), nil)
	names := map[string][]string{}
	for _, s := range p.sites() {
		for _, tool := range dicts(obj(s["plugins"])["tools"]) {
			names[str(s["name"])] = append(names[str(s["name"])], str(tool["tool"]))
		}
	}
	if fmt.Sprint(names["b09"]) != "[backup_prune backup_take]" || fmt.Sprint(names["gpu"]) != "[gpu_list]" {
		t.Fatalf("%v", names)
	}
	tools := p.pluginTools()
	if tools["backup_take"] == nil || tools["gpu_list"] == nil {
		t.Fatalf("one registry serves both sites: %v", tools)
	}
}

// Every error result names its site (#1053): a plain failure gets the key
// where it becomes a result, and one that already carries it keeps it.
func TestErrorResultNamesTheSite(t *testing.T) {
	p, _, _ := originFixture(t)
	r := p.failureResult(attempt(func() { fail("not_found", "Tenant not found") }))
	if got := obj(r["error"])["site"]; got != p.home().Name {
		t.Fatalf("site = %v", got)
	}
	r = p.failureResult(attempt(func() { fail("unsupported", "no", D{"site": "other"}) }))
	if got := obj(r["error"])["site"]; got != "other" {
		t.Fatalf("site = %v", got)
	}
}

// LoadConfig folds a one-entry sites list into the flat fields, accepts 2
// sites, and refuses a duplicate site, a node twice across sites and both
// forms together (#1050).
func TestLoadConfigFoldsAndChecksSites(t *testing.T) {
	p, _, _ := originFixture(t)
	flat := p.Config
	flat.Site, flat.Database = "b09", "carrel.db"
	flat.Nodes = []NodeConfig{{Name: "carrel01", Target: "carrel01"}, {Name: "carrel02", Target: "carrel02"}}
	load := func(c Config) (Config, error) {
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return LoadConfig(raw)
	}
	want, err := load(flat)
	if err != nil {
		t.Fatal(err)
	}
	listed := flat
	listed.Sites = []SiteConfig{{Name: "b09", PublicAddress: flat.PublicAddress, Nodes: flat.Nodes, Fetch: flat.Fetch,
		NoGateway: flat.NoGateway, ServiceHosts: flat.ServiceHosts, IPv6Prefix: flat.IPv6Prefix}}
	listed.Site, listed.PublicAddress, listed.Nodes, listed.Fetch, listed.NoGateway, listed.ServiceHosts, listed.IPv6Prefix = "", "", nil, false, false, nil, ""
	got, err := load(listed)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v != %+v", got, want)
	}
	if len(flat.Nodes) < 2 {
		t.Fatal("fixture needs 2 nodes")
	}
	two := listed
	two.Sites = []SiteConfig{
		{Name: "b09", PublicAddress: flat.PublicAddress, Nodes: flat.Nodes[:1]},
		{Name: "gpu", PublicAddress: flat.PublicAddress, Nodes: flat.Nodes[1:]},
	}
	if c, err := load(two); err != nil || len(c.Sites) != 2 {
		t.Fatalf("%v %+v", err, c.Sites)
	}
	for name, change := range map[string]func(*Config){
		"a duplicate site":            func(c *Config) { c.Sites[1].Name = "b09" },
		"a node in two sites":         func(c *Config) { c.Sites[1].Nodes = c.Sites[0].Nodes },
		"sites with the flat nodes":   func(c *Config) { c.Nodes = flat.Nodes },
		"sites with the flat site":    func(c *Config) { c.Site = "b09" },
		"a site name not a label":     func(c *Config) { c.Sites[1].Name = "GPU" },
		"a second site with no nodes": func(c *Config) { c.Sites[1].Nodes = nil },
	} {
		c := two
		c.Sites = append([]SiteConfig(nil), two.Sites...)
		change(&c)
		if _, err := load(c); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
