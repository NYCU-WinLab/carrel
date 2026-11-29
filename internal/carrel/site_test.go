package carrel

import (
	"reflect"
	"testing"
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
