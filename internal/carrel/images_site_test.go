package carrel

import (
	"strings"
	"testing"
)

// A tenant image is bound to the site it was imported into (#1407).
func TestTenantImageIsBoundToItsSite(t *testing.T) {
	p, b, _ := nodeFixture(t)
	twoSites(p)
	for i := range p.Config.Sites {
		p.Config.Sites[i].Fetch = true
	}
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		switch r["op"] {
		case "fetch_start", "fetch_clean":
			return D{"state": "running"}, nil
		case "fetch_status":
			return D{"state": "done", "received": 3000, "result": D{"virtual_size": float64(2 << 30)}}, nil
		case "fetch_store":
			return D{"state": "stored", "volume": "s:" + str(r["volume"]), "size": 3000}, nil
		}
		return inner(r, target)
	}
	runQueue(p)
	sum := strings.Repeat("ab", 32)

	// With 2 sites the import must name one.
	r := member(p, "image_import", D{"name": "gpuimg", "url": "https://example.com/a.qcow2", "sha256": sum})
	if f := failure(r); f["code"] != "invalid" {
		t.Fatal(string(encoded(r)))
	}
	r = member(p, "image_import", D{"name": "gpuimg", "url": "https://example.com/a.qcow2", "sha256": sum, "site": "gpu"})
	awaitStateWithinMs(t, p, str(obj(r["operation"])["id"]), "succeeded")
	recs := rowsOf[imageRecord](p.Store, "images", 1)
	if len(recs) != 1 || recs[0].Site != "gpu" {
		t.Fatalf("%+v", recs)
	}

	keys := []any{"ssh-ed25519 AAAA test"}
	r = member(p, "machine_create", D{"name": "wrong", "image": "tenant:image:gpuimg", "site": "b09", "ssh_keys": keys, "dry_run": true})
	f := failure(r)
	if f["code"] != "invalid" || !strings.Contains(str(f["message"])+str(f["error"]), "gpu") {
		t.Fatal(string(encoded(r)))
	}
	r = member(p, "machine_create", D{"name": "right", "image": "tenant:image:gpuimg", "site": "gpu", "ssh_keys": keys, "dry_run": true})
	if failure(r)["code"] != nil {
		t.Fatal(string(encoded(r)))
	}

	// A record from before sites has no site and reads as the home site.
	rec := recs[0]
	rec.Site, rec.Name = "", "oldimg"
	p.execution(t.Context()).Put("images", "old", 1, rec)
	e := p.execution(t.Context())
	if got := e.imageSite(rec).Name; got != "b09" {
		t.Fatal(got)
	}
	r = member(p, "machine_create", D{"name": "old", "image": "tenant:image:oldimg", "site": "gpu", "ssh_keys": keys, "dry_run": true})
	if failure(r)["code"] != "invalid" {
		t.Fatal(string(encoded(r)))
	}
}
