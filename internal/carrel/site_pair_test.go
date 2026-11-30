package carrel

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPairingTokenIsHashedAndSingleUse(t *testing.T) {
	s, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	n := int(num(s.Register("sub", "alice")["n"]))
	token, exp, err := s.PairingMint(n, time.Hour)
	if err != nil || len(token) < 43 || !exp.After(time.Now()) {
		t.Fatal(token, exp, err)
	}
	for _, r := range s.Rows(`SELECT * FROM pairing_tokens`) {
		for _, v := range r {
			if strings.Contains(str(v), token) {
				t.Fatal("the store holds the plaintext token")
			}
		}
	}
	if got, err := s.PairingRedeem(token); err != nil || got != n {
		t.Fatal(got, err)
	}
	if _, err := s.PairingRedeem(token); err == nil {
		t.Fatal("a token was redeemed twice")
	}
}

func TestPairingOnePendingAndCancel(t *testing.T) {
	s, _ := OpenStore(":memory:")
	n := int(num(s.Register("sub", "alice")["n"]))
	first, _, _ := s.PairingMint(n, time.Hour)
	second, _, err := s.PairingMint(n, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PairingRedeem(first); err == nil {
		t.Fatal("the replaced code still works")
	}
	if ok, err := s.PairingCancel(n); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := s.PairingRedeem(second); err == nil {
		t.Fatal("a cancelled code works")
	}
}

func TestPairingExpiredAndOneSitePerMember(t *testing.T) {
	s, _ := OpenStore(":memory:")
	n := int(num(s.Register("sub", "alice")["n"]))
	token, _, _ := s.PairingMint(n, -time.Second)
	if _, err := s.PairingRedeem(token); err == nil {
		t.Fatal("an expired code was redeemed")
	}
	id, err := s.PairedSiteAdd(siteKindPrivate, n, "alice", "10.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PairingMint(n, time.Hour); err == nil {
		t.Fatal("a second private site was allowed")
	}
	if err := s.PairedSiteState(id, siteRevoked); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PairingMint(n, time.Hour); err != nil {
		t.Fatal("a revoked site still counts", err)
	}
}

func TestPairingConcurrentRedeemHasOneWinner(t *testing.T) {
	s, _ := OpenStore(":memory:")
	s.DB.SetMaxOpenConns(8)
	n := int(num(s.Register("sub", "alice")["n"]))
	token, _, _ := s.PairingMint(n, time.Hour)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.PairingRedeem(token); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatal("winners:", wins)
	}
}

func TestSitePairRefusesProjectTenant(t *testing.T) {
	s, _ := OpenStore(":memory:")
	s.Register("user:sub", "alice")
	p := &Platform{Store: s, Config: Config{Origin: "https://carrel.example"}}
	e := p.execution(nil)
	proj := D{"n": 2, "subject": "project:lab"}
	if err := attempt(func() { e.SitePair("site_pair", D{}, proj) }); err == nil {
		t.Fatal("a project tenant minted a code")
	}
	personal := s.Tenant("user:sub")
	r := e.SitePair("site_pair", D{}, personal)
	code := obj(r["pairing"])
	if str(code["token"]) == "" || code["control_plane_url"] != "https://carrel.example" {
		t.Fatal(r)
	}
}
