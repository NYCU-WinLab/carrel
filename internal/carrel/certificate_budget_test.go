package carrel

import (
	"context"
	"testing"
	"time"
)

func TestCertificateBudgetUsesTheConfiguredCap(t *testing.T) {
	p, _ := fixture(t)
	p.Config.CertificateBudget = 2
	issued := time.Now().Unix() - 86400
	n := [4]int{}
	for i := range n {
		n[i] = integer(p.Store.Register("user:budget"+string(rune('a'+i)), "budget"+string(rune('a'+i)))["n"])
	}
	p.Store.Put("certificates", str(n[0]), n[0], D{"id": str(n[0]), "tenant_n": n[0], "slug": "x91", "issued_at": issued - 100})
	if _, full := certificateBudgetFull(p.Store, p.Config, "x91."+p.Config.Domain); full {
		t.Fatal("one of two is not full")
	}
	p.Store.Put("certificates", str(n[1]), n[1], D{"id": str(n[1]), "tenant_n": n[1], "slug": "x92", "issued_at": issued})
	readyAt, full := certificateBudgetFull(p.Store, p.Config, "x91."+p.Config.Domain)
	if !full || readyAt != float64(issued-100)+7*86400 {
		t.Fatal("budget not full or wrong ready_at", full, readyAt)
	}
	// An old issuance is outside the window.
	p.Store.Put("certificates", str(n[2]), n[2], D{"id": str(n[2]), "tenant_n": n[2], "slug": "x93", "issued_at": 1})
	if r, _ := certificateBudgetFull(p.Store, Config{Domain: p.Config.Domain, CertificateBudget: 3}, "x91."+p.Config.Domain); r != 0 {
		t.Fatal("old issuance counted", r)
	}
	e := p.execution(context.Background())
	got := e.EnsureCertificate(p.Store.TenantN(1))
	if got["state"] != "queued" || got["ready_at"] != float64(issued-100)+7*86400 {
		t.Fatal("not queued at the cap", got)
	}
}

func TestCertificateBudgetConfig(t *testing.T) {
	if (Config{}).WithDefaults().CertificateBudget != 30 || (Config{}).certificateCap() != 30 {
		t.Fatal("default is not 30")
	}
	base := Config{PublicAddress: "140.113.60.184", Origin: "https://carrel.winlab.tw", Domain: "winlab.tw", Database: "x", Nodes: []NodeConfig{{Name: "n1"}}}
	for _, n := range []int{-1, 51} {
		c := base
		c.CertificateBudget = n
		if c.Validate() == nil {
			t.Fatal("accepted", n)
		}
	}
	for _, n := range []int{0, 1, 50} {
		c := base
		c.CertificateBudget = n
		if err := c.Validate(); err != nil && err.Error() == "certificate_budget must be 1 to 50" {
			t.Fatal("rejected", n)
		}
	}
}

func TestCertificateBudgetPerRegisteredDomain(t *testing.T) {
	c := Config{Domain: "base.example", CertificateBudget: 30}
	if c.registeredDomain("a.afc.base.example") != "base.example" || c.registeredDomain("*.afc.base.example") != "base.example" {
		t.Fatal("without the flag the registered domain is domain")
	}
	c.DomainIsPublicSuffix = true
	for name, want := range map[string]string{
		"a.afc.base.example":  "afc.base.example",
		"*.afc.base.example":  "afc.base.example",
		"afc.base.example":    "afc.base.example",
		"base.example":        "base.example",
		"carrel.other.sample": "base.example",
	} {
		if got := c.registeredDomain(name); got != want {
			t.Fatal(name, got, want)
		}
	}
}

func TestCertificateBudgetIsPerTenantOnAPublicSuffix(t *testing.T) {
	p, _ := fixture(t)
	issued := time.Now().Unix() - 86400
	for i := 0; i < 30; i++ {
		id := "grant" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		p.Store.Put("domain_grants", id, 1, D{"id": id, "tenant_n": 1, "kind": "exact", "name": "h" + id + ".afc." + p.Config.Domain, "issued_at": issued})
	}
	cfg := Config{Domain: p.Config.Domain, CertificateBudget: 30}
	if _, full := certificateBudgetFull(p.Store, cfg, "x.afc."+cfg.Domain); !full {
		t.Fatal("without the flag everything shares one budget")
	}
	if _, full := certificateBudgetFull(p.Store, cfg, "x.bob."+cfg.Domain); !full {
		t.Fatal("without the flag tenant B shares the budget")
	}
	cfg.DomainIsPublicSuffix = true
	if _, full := certificateBudgetFull(p.Store, cfg, "x.afc."+cfg.Domain); !full {
		t.Fatal("tenant A used its 30")
	}
	if _, full := certificateBudgetFull(p.Store, cfg, "x.bob."+cfg.Domain); full {
		t.Fatal("tenant B must not be queued by tenant A")
	}
}
