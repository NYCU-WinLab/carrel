package carrel

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The acceptance of #1038 on a fixture with 2 sites, b09 (carrel01, carrel02)
// and gpu (carrel03): a create names its site, a machine stays on it.
func TestSitesAcceptance(t *testing.T) {
	p, b, _ := nodeFixture(t)
	reportFreeze(p)
	twoSites(p)
	inner := b.call
	var thawNodes []string
	b.call = func(r D, target string) (any, error) {
		switch r["op"] {
		case "status":
			return D{"status": "stopped"}, nil
		case "freeze":
			return D{"volid": "pbs:backup/vm/10100/2026-10-26T00:00:00Z", "size": 1 << 30, "verification": "ok", "note": "carrel-freeze test"}, nil
		case "thaw":
			thawNodes = append(thawNodes, target)
			return D{"state": "done"}, nil
		}
		return inner(r, target)
	}
	runQueue(p)
	keys := []any{"ssh-ed25519 AAAA test"}

	t.Run("a create with no site is refused and lists both sites", func(t *testing.T) {
		r := member(p, "machine_create", D{"name": "nosite", "ssh_keys": keys})
		f := obj(r["error"])
		if f["code"] == nil {
			f = failure(r)
		}
		if f["code"] != "invalid" || !equal(f["sites"], []any{"b09", "gpu"}) {
			t.Fatal(string(encoded(f)))
		}
		if len(p.Store.Objects("machines", 1)) != 0 {
			t.Fatal("a refused create left a machine")
		}
	})

	t.Run("a create with a site lands only on that site's nodes", func(t *testing.T) {
		for site, nodes := range map[string]string{"gpu": "carrel03", "b09": "carrel01,carrel02"} {
			name := "on-" + site
			assertOK(t, member(p, "machine_create", D{"name": name, "site": site, "ssh_keys": keys, "wait_seconds": 0}))
			var got D
			for end := time.Now().Add(3 * time.Second); got == nil && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				p.writer.Lock()
				for _, m := range p.Store.Objects("machines", 1) {
					if m["name"] == name && m["node"] != nil {
						got = m
					}
				}
				p.writer.Unlock()
			}
			if got == nil || !strings.Contains(nodes, str(got["node"])) {
				t.Fatalf("%s created on %v", site, got["node"])
			}
		}
	})

	t.Run("a migrate across sites is refused", func(t *testing.T) {
		seedMachine(p, "web", 10200)
		r := p.Execute(context.Background(), "machine_migrate", D{"tenant": "alice", "machine": "web", "node": "carrel03"}, person("root", true))
		if f := failure(r); f["code"] != "conflict" || f["site"] != "b09" {
			t.Fatal(string(encoded(r)))
		}
		if m := p.Store.Get("machines", "10200"); m["node"] != "carrel01" {
			t.Fatal(m)
		}
	})

	t.Run("a thaw stays on its site", func(t *testing.T) {
		m := seedMachine(p, "frozen", 10300)
		m["node"] = "carrel03"
		p.Store.Put("machines", 10300, 1, m)
		assertOK(t, member(p, "machine_freeze", D{"machine": "frozen", "confirm": "frozen"}))
		assertOK(t, member(p, "machine_thaw", D{"machine": "frozen"}))
		got := p.Store.Get("machines", "10300")
		if got == nil || got["node"] != "carrel03" || len(thawNodes) != 1 || thawNodes[0] != "node-03" {
			t.Fatal(got, thawNodes)
		}
	})
}
