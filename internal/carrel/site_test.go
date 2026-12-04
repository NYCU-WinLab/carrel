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
	if p.siteOfNode("gpu01").Name != "gpu" || p.siteOfNode("carrel02").Name != "b09" || p.siteOfNode("unknown").Name != "b09" {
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
		_, holds := e.nodeLoad(nodeRef{Name: node, Target: map[string]string{"carrel01": "node-01", "carrel03": "node-03"}[node]}, nil)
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

// A call that places machines names its site, or uses the only one the
// tenant can use; with 2 it must name one. An operation keeps its choice.
func TestPlacingCallsChooseASite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	tenant := p.Store.TenantN(1)
	e := p.execution(context.Background())
	if got := e.siteFor(tenant, D{}).Name; got != "b09" {
		t.Fatalf("one site: %s", got)
	}
	twoSites(p)
	refusal := func(a D) D {
		err := attempt(func() { e.siteFor(tenant, a) })
		if err == nil {
			t.Fatalf("%v was accepted", a)
		}
		return obj(failureResult(err)["error"])
	}
	for _, a := range []D{{}, {"site": "nowhere"}} {
		if r := refusal(a); r["code"] != "invalid" || !equal(r["sites"], []any{"b09", "gpu"}) {
			t.Fatal(r)
		}
	}
	if got := e.siteFor(tenant, D{"site": "gpu"}).Name; got != "gpu" {
		t.Fatal(got)
	}
	e.Op = D{"id": "op"}
	e.siteFor(tenant, D{"site": "gpu"})
	if e.Op["site"] != "gpu" || e.siteFor(tenant, D{}).Name != "gpu" {
		t.Fatal("a retry places on the site its operation chose", e.Op)
	}
}

// Placement, a move, a thaw and the capacity of one site stay on that site.
func TestMachinesStayOnTheirSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	e := p.execution(context.Background())
	for i := 0; i < 3; i++ {
		if node, _ := e.Place(mustSite(p, "gpu"), 1, 1024, 10); node.Name != "carrel03" {
			t.Fatalf("gpu placed on %s", node.Name)
		}
		if node, _ := e.Place(mustSite(p, "b09"), 1, 1024, 10); node.Name == "carrel03" {
			t.Fatal("b09 placed on a gpu node")
		}
	}
	if attempt(func() { e.Place(mustSite(p, "gpu"), 1, 1024, 10, "carrel03") }) == nil {
		t.Fatal("a site with no node left placed elsewhere")
	}
	// A frozen row names its site; one from before names only its node.
	if p.frozenSite(D{"site": "gpu", "node": "carrel01"}).Name != "gpu" || p.frozenSite(D{"node": "carrel03"}).Name != "gpu" {
		t.Fatal("frozenSite")
	}
	if c := e.Capacity(nil, true, mustSite(p, "gpu")); num(obj(obj(c["allocatable"])["vcpu"])["limit"]) != 128 {
		t.Fatal(string(encoded(c)))
	}
	seedMachine(p, "web", 10100)
	runQueue(p)
	r := p.Execute(context.Background(), "machine_migrate", D{"tenant": "alice", "machine": "web", "node": "carrel03"}, person("root", true))
	if err := obj(obj(r["operation"])["error"]); r["ok"] == true && err["code"] != "conflict" || err["site"] != "b09" {
		t.Fatal("moved to another site", string(encoded(r)))
	}
	if m := p.Store.Get("machines", "10100"); m["node"] != "carrel01" {
		t.Fatal(m)
	}
}

func TestASavedSiteThatIsGoneIsRefused(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	e := &Execution{P: p, S: p.Store, Op: D{"site": "lab3"}}
	r := failureResult(recoverValue(func() { e.siteFor(nil, D{}) }))
	if str(obj(r["error"])["code"]) != "conflict" {
		t.Fatalf("saved site lab3 should be refused, got %v", r)
	}
	r = failureResult(recoverValue(func() { p.frozenSite(D{"site": "lab3", "node": "carrel01"}) }))
	if str(obj(r["error"])["code"]) != "conflict" {
		t.Fatalf("frozen row on lab3 should be refused, got %v", r)
	}
	if got := p.frozenSite(D{"node": "carrel03"}).Name; got != "gpu" {
		t.Fatalf("a row without a site should follow its node, got %s", got)
	}
	r = failureResult(recoverValue(func() { p.frozenSite(D{"node": "carrel99"}) }))
	if str(obj(r["error"])["code"]) != "conflict" {
		t.Fatalf("a row whose node is gone should be refused with two sites, got %v", r)
	}
	r = failureResult(recoverValue(func() { p.frozenSite(D{}) }))
	if str(obj(r["error"])["code"]) != "conflict" {
		t.Fatalf("a row with no site or node should be refused with two sites, got %v", r)
	}
}

// recoverValue runs f and returns what it panicked with.
func recoverValue(f func()) (v any) {
	defer func() { v = recover() }()
	f()
	return nil
}

func TestDrainKeepsANodeOnEachSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	e := &Execution{P: p, S: p.Store, Ctx: context.Background()}
	r := failureResult(recoverValue(func() { e.DrainNode("node_drain", D{"node": "carrel03", "dry_run": true}, D{}) }))
	if str(obj(r["error"])["code"]) != "conflict" || str(obj(r["error"])["site"]) != "gpu" {
		t.Fatalf("draining the only gpu node should be refused, got %v", r)
	}
}

func TestFrozenDeleteSkipsADrainedNode(t *testing.T) {
	p, _, _ := nodeFixture(t)
	reportFreeze(p)
	e := &Execution{P: p, S: p.Store, Ctx: context.Background()}
	e.S.SitePut("node", "carrel01", D{"drained": true})
	if got := e.siteFreezeNode(p.home()); got != "carrel02" {
		t.Fatalf("frozen delete should skip drained carrel01, got %s", got)
	}
}

// mustSite is the configured site with this name.
func mustSite(p *Platform, name string) site {
	s, ok := p.siteNamed(name)
	if !ok {
		panic("no site " + name)
	}
	return s
}

// A feature used on a machine's site is checked on that site (#1089): the
// gate before the handler only needs some site to have it, and a call that
// names a node is checked on that node's site.
func TestFeaturesAreCheckedOnTheTargetSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	pluginPoll = time.Millisecond
	for _, n := range []string{"carrel01", "carrel02"} {
		p.Hub.Hello(n, "s", AgentProtocol, "test", []PluginInfo{freezePluginInfo()})
		p.Hub.Heartbeat(n, "s", uint64(time.Now().UnixNano()), nil)
	}
	gpu := mustSite(p, "gpu")
	if r := attempt(func() { p.requireFeature("machine_freeze") }); r != nil {
		t.Fatalf("b09 freezes, so the gate passes: %v", r)
	}
	r := attempt(func() { p.requireAt("machine_freeze", gpu) })
	if err := obj(failureResult(r)["error"]); err["code"] != "unsupported" || err["site"] != "gpu" {
		t.Fatalf("gpu reports no freeze plugin: %v", failureResult(r))
	}
	if attempt(func() { p.requireAt("machine_freeze", p.home()) }) != nil {
		t.Fatal("b09 freezes")
	}
	e := &Execution{P: p, S: p.Store, Ctx: context.Background()}
	r = attempt(func() { p.requireFeature("node_drain", e.namedSite("node_drain", D{"node": "carrel03"})...) })
	if err := obj(failureResult(r)["error"]); err["code"] != "unsupported" || err["site"] != "gpu" {
		t.Fatalf("gpu has 1 node, so nothing can move off it: %v", failureResult(r))
	}
	if attempt(func() { p.requireFeature("node_drain", e.namedSite("node_drain", D{"node": "carrel01"})...) }) != nil {
		t.Fatal("b09 has 2 nodes")
	}
}

// A plugin object that outlived its machine keeps its VMID, so a new machine
// does not inherit its record and holds (#680.2).
func TestASlotWithAnOrphanPluginRecordIsNotFree(t *testing.T) {
	p, _ := fixture(t)
	putSnapshotRecord(p, 1, 10100, "s1", 20, "", nil)
	if slot := p.execution(context.Background()).freeSlot(p.Store.TenantN(1)); slot != 1 {
		t.Fatal(slot)
	}
}

// A move inside a second site admits on that site, not the home site
// (#1405): carrel02 and carrel03 are gpu, carrel01 is b09.
func TestMigrateAdmitsOnTheMachinesOwnSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	nodes := p.Config.Nodes
	p.Config.Nodes = nil
	p.Config.Sites = []SiteConfig{
		{Name: "b09", PublicAddress: "140.113.60.184", Nodes: nodes[:1]},
		{Name: "gpu", PublicAddress: "140.113.1.1", Nodes: nodes[1:]},
	}
	m := seedMachine(p, "web", 10100)
	m["node"], m["kind"] = "carrel02", "ct" // a CT: no cloud-init files to read
	p.Store.Put("machines", 10100, 1, m)
	runQueue(p)
	r := p.Execute(context.Background(), "machine_migrate", D{"tenant": "alice", "machine": "web", "node": "carrel03", "dry_run": true}, person("root", true))
	if r["ok"] != true || r["to"] != "carrel03" {
		t.Fatal("a move inside the gpu site was refused", string(encoded(r)))
	}
}

// machine_get shows IPv6 from the machine's own site (#1405): a site
// without a prefix gives no address.
func TestMachineIPv6FollowsTheMachinesSite(t *testing.T) {
	p, _, _ := nodeFixture(t)
	twoSites(p)
	p.Config.Sites[0].IPv6Prefix = "2a14:7581:880::/48"
	e := &Execution{P: p}
	m := D{"ipv6": true, "tenant_n": 17, "ip": "10.200.17.11", "node": "carrel01"}
	if got := e.machineIPv6(m); got == nil || got["address"] != "2a14:7581:880:170::11" {
		t.Fatal("b09 machine", got)
	}
	m["node"] = "carrel03"
	if got := e.machineIPv6(m); got != nil {
		t.Fatal("a machine on a site without IPv6 got an address", got)
	}
}
