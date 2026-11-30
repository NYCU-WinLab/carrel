package carrel

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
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

func TestPairingCAFingerprintOnlyForACA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent ca"}, NotBefore: now, NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "agent"}, NotBefore: now, NotAfter: now.Add(time.Hour), BasicConstraintsValid: true}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }
	if fp := chainCAFingerprint(enc(leafDER)); fp != "" {
		t.Fatal("a leaf-only chain gave a CA fingerprint:", fp)
	}
	sum := sha256.Sum256(caDER)
	fp := chainCAFingerprint(append(enc(leafDER), enc(caDER)...))
	if fp == "" || !strings.HasPrefix(fp, strings.ToUpper(hex.EncodeToString(sum[:1]))+":") || len(fp) != 95 {
		t.Fatal("a leaf and CA chain gave", fp)
	}
	path := filepath.Join(t.TempDir(), "server.pem")
	if err := os.WriteFile(path, enc(leafDER), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _ := OpenStore(":memory:")
	s.Register("user:sub", "alice")
	p := &Platform{Store: s, Config: Config{Origin: "https://carrel.example", AgentCertFile: path}}
	r := p.execution(nil).SitePair("site_pair", D{}, s.Tenant("user:sub"))
	if _, ok := obj(r["pairing"])["ca_fingerprint"]; ok {
		t.Fatal("a leaf-only agent_cert_file put a ca_fingerprint in the code:", r)
	}
}
