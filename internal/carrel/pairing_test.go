package carrel

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

// site_pair mints a code for the caller's personal tenant: the token is
// shown once, only its digest is stored, minting again replaces it, and
// site_pair_cancel removes it (#1091).
func TestSitePairMintsASingleUseCode(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	ctx := context.Background()
	r := p.Execute(ctx, "site_pair", D{}, person("alice", false))
	token := str(r["token"])
	if r["ok"] != true || !strings.HasPrefix(token, pairingTokenPrefix) || len(token) < 40 {
		t.Fatalf("mint %v", r)
	}
	dump := func() string {
		out := ""
		for _, row := range p.Store.Rows("SELECT kind, id, data FROM site UNION ALL SELECT kind, id, data FROM objects") {
			out += string(encoded(row))
		}
		for _, row := range p.Store.Rows("SELECT args FROM audit") {
			out += str(row["args"])
		}
		return out
	}
	if d := dump(); strings.Contains(d, token) || !strings.Contains(d, pairingDigest(token)) {
		t.Fatal("the store must hold the digest and never the token")
	}
	again := p.Execute(ctx, "site_pair", D{}, person("alice", false))
	if num(again["replaced_codes"]) != 1 || len(p.Store.pairingCodes()) != 1 {
		t.Fatalf("minting again replaces the code: %v", again)
	}
	if _, ok := p.Store.takePairingCode(token); ok {
		t.Fatal("a replaced token no longer pairs")
	}
	c := p.Execute(ctx, "site_pair_cancel", D{}, person("alice", false))
	if num(c["cancelled"]) != 1 || len(p.Store.pairingCodes()) != 0 {
		t.Fatalf("cancel %v", c)
	}
	// A dry run of cancel keeps the code; an expired code is not counted.
	p.Execute(ctx, "site_pair", D{}, person("alice", false))
	if c := p.Execute(ctx, "site_pair_cancel", D{"dry_run": true}, person("alice", false)); num(c["cancelled"]) != 1 || len(p.Store.pairingCodes()) != 1 {
		t.Fatalf("a dry run of cancel removed the code: %v", c)
	}
	code := p.Store.pairingCodes()[0]
	code.ExpiresAt = now() - 1
	var row D
	must(json.Unmarshal(encoded(code), &row))
	p.Store.SitePut(pairingCodeKind, code.SHA256, row)
	if c := p.Execute(ctx, "site_pair_cancel", D{}, person("alice", false)); num(c["cancelled"]) != 0 || len(p.Store.pairingCodes()) != 0 {
		t.Fatalf("an expired code was counted or kept: %v", c)
	}
	if dry := p.Execute(ctx, "site_pair", D{"dry_run": true}, person("alice", false)); dry["token"] != nil || len(p.Store.pairingCodes()) != 0 {
		t.Fatalf("a dry run mints nothing: %v", dry)
	}
}

// Only a personal tenant pairs, and a member with a pending or active
// private site cannot mint another; a revoked one does not count.
func TestSitePairRefusals(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	e := &Execution{P: p, S: p.Store, Ctx: context.Background()}
	project := D{"n": 90, "subject": projectSubject + "shared", "slug": "shared"}
	if code := failure(failureResult(attempt(func() { e.SitePair("site_pair", D{}, D{"sub": "carol"}, project) })))["code"]; code != "forbidden" {
		t.Fatalf("project tenant: %v", code)
	}
	carol := p.Store.Register("user:carol", "carol")
	n := int(num(carol["n"]))
	id, err := p.Store.PairedSiteAdd(siteKindPrivate, n, "carol", "", []NodeConfig{{Name: "pve"}})
	if err != nil {
		t.Fatal(err)
	}
	if code := failure(failureResult(attempt(func() { e.SitePair("site_pair", D{}, D{"sub": "carol"}, carol) })))["code"]; code != "quota_exceeded" {
		t.Fatalf("second site: %v", code)
	}
	if len(p.Store.pairingCodes()) != 0 {
		t.Fatal("no code after a refusal")
	}
	if err := p.Store.PairedSiteState(id, siteRevoked); err != nil {
		t.Fatal(err)
	}
	if r := e.SitePair("site_pair", D{}, D{"sub": "carol"}, carol); r["token"] == nil {
		t.Fatalf("a revoked site still counts: %v", r)
	}
}

// A token redeems once: of 2 redeems at the same time, 1 wins; an expired
// or unknown token is refused the same way.
func TestPairingCodeRedeemsOnce(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	e := &Execution{P: p, S: p.Store, Ctx: context.Background()}
	r := e.SitePair("site_pair", D{}, D{"sub": "alice"}, D{"n": 1, "subject": "user:alice"})
	token := str(r["token"])
	var wins sync.WaitGroup
	won := make(chan bool, 2)
	for range 2 {
		wins.Add(1)
		go func() {
			defer wins.Done()
			e.Transaction(func(tx *Execution) {
				_, ok := tx.S.takePairingCode(token)
				won <- ok
			})
		}()
	}
	wins.Wait()
	close(won)
	count := 0
	for ok := range won {
		if ok {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("%d redeems won", count)
	}
	// Outside a transaction too: only the delete that removes the row wins.
	for range 50 {
		token := str(e.SitePair("site_pair", D{}, D{"sub": "alice"}, D{"n": 1, "subject": "user:alice"})["token"])
		var outside sync.WaitGroup
		wins := make(chan bool, 2)
		for range 2 {
			outside.Add(1)
			go func() {
				defer outside.Done()
				_, ok := p.Store.takePairingCode(token)
				wins <- ok
			}()
		}
		outside.Wait()
		close(wins)
		won := 0
		for ok := range wins {
			if ok {
				won++
			}
		}
		if won != 1 {
			t.Fatalf("%d redeems won outside a transaction", won)
		}
	}
	r = e.SitePair("site_pair", D{}, D{"sub": "alice"}, D{"n": 1, "subject": "user:alice"})
	expired := str(r["token"])
	p.Store.SitePut(pairingCodeKind, pairingDigest(expired), D{"by": "alice", "created_at": 0, "expires_at": now() - 1, "sha256": pairingDigest(expired), "tenant_n": 1})
	for _, bad := range []string{expired, "cpt_unknown", "", "not-a-token"} {
		if _, ok := p.Store.takePairingCode(bad); ok {
			t.Fatalf("%q redeemed", bad)
		}
	}
}
