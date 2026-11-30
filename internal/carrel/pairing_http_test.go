package carrel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// pairingCA makes a CA and a listener certificate it signs for host, and
// writes them to dir. It returns the config fields and the CA's DER.
func pairingFiles(t *testing.T, dir, host string) (Config, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "carrel agent CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	must(err)
	ca, err := x509.ParseCertificate(caDER)
	must(err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	if ip, err := netip.ParseAddr(host); err == nil {
		leafTmpl.IPAddresses = append(leafTmpl.IPAddresses, ip.AsSlice())
	} else {
		leafTmpl.DNSNames = []string{host}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, caKey)
	must(err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	write := func(name, kind string, der []byte) string {
		path := filepath.Join(dir, name)
		must(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600))
		return path
	}
	return Config{PairingListen: "127.0.0.1:8444", PairingURL: "https://" + host + ":8444",
		PairingCertFile: write("pair.pem", "CERTIFICATE", leafDER), PairingKeyFile: write("pair.key", "PRIVATE KEY", keyDER),
		PairingCAFile: write("ca.pem", "CERTIFICATE", caDER)}, caDER
}

// withPairing turns pairing on for p, with a listener certificate for
// 127.0.0.1.
func withPairing(t *testing.T, p *Platform) []byte {
	t.Helper()
	c, ca := pairingFiles(t, t.TempDir(), "127.0.0.1")
	p.Config.PairingListen, p.Config.PairingURL, p.Config.PairingCertFile, p.Config.PairingKeyFile, p.Config.PairingCAFile =
		c.PairingListen, c.PairingURL, c.PairingCertFile, c.PairingKeyFile, c.PairingCAFile
	return ca
}

func testCSR(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "asked-for-name"}, DNSNames: []string{"carrel.winlab.tw"}}, key)
	must(err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func p256CSR(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	return testCSR(t, key)
}

// pairingServer serves p's pairing handler over real TLS with the
// configured certificate; the client trusts only the pinned CA.
func pairingServer(t *testing.T, p *Platform, limit *ipLimiter) (*httptest.Server, *http.Client) {
	t.Helper()
	srv := httptest.NewUnstartedServer(p.pairingHandler(limit))
	pair, err := tls.LoadX509KeyPair(p.Config.PairingCertFile, p.Config.PairingKeyFile)
	must(err)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca, _, err := PairingCA(p.Config)
	must(err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return srv, &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
}

func redeem(t *testing.T, c *http.Client, url string, body any) (int, []byte) {
	t.Helper()
	raw, ok := body.([]byte)
	if !ok {
		raw = encoded(body)
	}
	res, err := c.Post(url+"/sites/v1/pair", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

func unlimited() *ipLimiter {
	return newIPLimiter(time.Now, 1000, time.Millisecond, pairingAddresses)
}

func TestPairingConfig(t *testing.T) {
	dir := t.TempDir()
	good, _ := pairingFiles(t, dir, "140.113.60.184")
	good.PairingURL = "https://140.113.60.184:8444"
	if err := good.validatePairing(); err != nil {
		t.Fatal(err)
	}
	if err := (Config{}).validatePairing(); err != nil {
		t.Fatalf("pairing is optional: %v", err)
	}
	other, _ := pairingFiles(t, t.TempDir(), "140.113.60.184")
	for name, c := range map[string]Config{
		"partial":         {PairingListen: good.PairingListen},
		"bad listen":      merged(good, func(c *Config) { c.PairingListen = "pair" }),
		"agent listener":  merged(good, func(c *Config) { c.AgentListen = c.PairingListen }),
		"http":            merged(good, func(c *Config) { c.PairingURL = "http://140.113.60.184:8444" }),
		"path":            merged(good, func(c *Config) { c.PairingURL = "https://140.113.60.184:8444/x" }),
		"user":            merged(good, func(c *Config) { c.PairingURL = "https://u@140.113.60.184:8444" }),
		"other host":      merged(good, func(c *Config) { c.PairingURL = "https://140.113.60.185:8444" }),
		"other CA":        merged(good, func(c *Config) { c.PairingCAFile = other.PairingCAFile }),
		"leaf as CA":      merged(good, func(c *Config) { c.PairingCAFile = good.PairingCertFile }),
		"missing CA file": merged(good, func(c *Config) { c.PairingCAFile = filepath.Join(dir, "nope.pem") }),
	} {
		if err := c.validatePairing(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func merged(c Config, f func(*Config)) Config {
	f(&c)
	return c
}

// site_pair names the URL and pins the CA by the SHA-256 of its DER; with
// pairing off it mints nothing.
func TestSitePairShowsTheURLAndTheCA(t *testing.T) {
	p, _ := fixture(t)
	ctx := context.Background()
	if r := p.Execute(ctx, "site_pair", D{}, person("alice", false)); failure(r)["code"] != "unavailable" || len(p.Store.pairingCodes()) != 0 {
		t.Fatalf("pairing off: %v", r)
	}
	ca := withPairing(t, p)
	r := p.Execute(ctx, "site_pair", D{}, person("alice", false))
	sum := sha256.Sum256(ca)
	if r["pairing_url"] != "https://127.0.0.1:8444" || r["ca_sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("code %v", r)
	}
}

// A redeem over TLS files 1 private site request and spends the token; every
// token that does not pair gets the same answer, and a bad body never spends
// one.
func TestPairingRedeem(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	srv, client := pairingServer(t, p, unlimited())
	mint := func() string {
		return str(p.Execute(context.Background(), "site_pair", D{}, person("alice", false))["token"])
	}
	token := mint()
	csr := p256CSR(t)
	// A bad body, a bad CSR or a bad node leaves the token.
	for name, c := range map[string]struct {
		body any
		want int
	}{
		"not json":     {[]byte("{"), 400},
		"unknown key":  {D{"token": token, "csr": csr, "node": "pve", "site": "x"}, 400},
		"no csr":       {D{"token": token, "node": "pve"}, 400},
		"rsa csr":      {D{"token": token, "csr": rsaCSR(t), "node": "pve"}, 400},
		"p384 csr":     {D{"token": token, "csr": p384CSR(t), "node": "pve"}, 400},
		"forged csr":   {D{"token": token, "csr": forgedCSR(t), "node": "pve"}, 400},
		"bad node":     {D{"token": token, "csr": csr, "node": "PVE!"}, 400},
		"long node":    {D{"token": token, "csr": csr, "node": strings.Repeat("a", 37)}, 400},
		"oversize":     {D{"token": token, "csr": csr + strings.Repeat(" ", maxPairingBody), "node": "pve"}, 413},
		"other prefix": {D{"token": "cat_" + token[4:], "csr": csr, "node": "pve"}, 403},
	} {
		if code, out := redeem(t, client, srv.URL, c.body); code != c.want {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	if len(p.Store.pairingCodes()) != 1 {
		t.Fatal("a refused body spent the token")
	}
	code, out := redeem(t, client, srv.URL, D{"token": token, "csr": csr, "node": "pve"})
	if code != 202 {
		t.Fatalf("redeem: %d %s", code, out)
	}
	var got D
	must(json.Unmarshal(out, &got))
	reqs := p.Store.Objects("requests", 1)
	if got["state"] != "pending_approval" || len(reqs) != 1 || reqs[0]["kind"] != privateSiteRequest || reqs[0]["id"] != got["request"] ||
		reqs[0]["node"] != "pve" || reqs[0]["csr"] != csr || len(str(reqs[0]["key_sha256"])) != 64 || reqs[0]["actor"] != "alice" {
		t.Fatalf("request %v %v", got, reqs)
	}
	if len(p.Store.pairingCodes()) != 0 {
		t.Fatal("the token was not spent")
	}
	// Replayed, unknown and expired tokens: 1 answer, byte for byte.
	_, replay := redeem(t, client, srv.URL, D{"token": token, "csr": csr, "node": "pve"})
	_, unknown := redeem(t, client, srv.URL, D{"token": newPairingToken(), "csr": csr, "node": "pve"})
	expired := newPairingToken()
	p.Store.SitePut(pairingCodeKind, pairingDigest(expired), D{"by": "alice", "created_at": 0, "expires_at": now() - 1, "sha256": pairingDigest(expired), "tenant_n": 1})
	_, late := redeem(t, client, srv.URL, D{"token": expired, "csr": csr, "node": "pve"})
	if !bytes.Equal(replay, unknown) || !bytes.Equal(unknown, late) || !strings.Contains(string(replay), `"forbidden"`) {
		t.Fatalf("answers differ:\n%s\n%s\n%s", replay, unknown, late)
	}
	// 1 per member: the pending request blocks a mint and a redeem.
	if r := p.Execute(context.Background(), "site_pair", D{}, person("alice", false)); failure(r)["code"] != "quota_exceeded" {
		t.Fatalf("mint with a pending site: %v", r)
	}
	if strings.Contains(logs.String(), token) || strings.Contains(logs.String(), expired) {
		t.Fatal("a token reached the log")
	}
	for _, row := range p.Store.Rows("SELECT args FROM audit") {
		if strings.Contains(str(row["args"]), token) {
			t.Fatal("a token reached the audit log")
		}
	}
}

// A code minted before another pairing was redeemed is refused at redeem,
// and stays unspent: the allowance is checked again in the redeem's
// transaction.
func TestPairingRedeemChecksTheAllowanceAgain(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	first := str(p.Execute(context.Background(), "site_pair", D{}, person("alice", false))["token"])
	// A second code for the same tenant, written as if minted earlier.
	second := newPairingToken()
	p.Store.SitePut(pairingCodeKind, pairingDigest(second), D{"by": "alice", "created_at": now(), "expires_at": now() + 600, "sha256": pairingDigest(second), "tenant_n": 1})
	if code, out := redeem(t, client, srv.URL, D{"token": first, "csr": p256CSR(t), "node": "pve"}); code != 202 {
		t.Fatalf("first: %d %s", code, out)
	}
	code, out := redeem(t, client, srv.URL, D{"token": second, "csr": p256CSR(t), "node": "pve"})
	if code != 409 || !strings.Contains(string(out), "quota_exceeded") {
		t.Fatalf("second: %d %s", code, out)
	}
	if p.Store.SiteGet(pairingCodeKind, pairingDigest(second)) == nil {
		t.Fatal("a refused redeem spent its token")
	}
	if n := len(p.Store.Objects("requests", 1)); n != 1 {
		t.Fatalf("%d requests", n)
	}
	// A suspended tenant does not pair either, and keeps the token.
	p.Store.Exec("UPDATE tenants SET status='suspended' WHERE n=1")
	p.Store.Exec("DELETE FROM objects WHERE kind='requests'")
	if code, _ := redeem(t, client, srv.URL, D{"token": second, "csr": p256CSR(t), "node": "pve"}); code != 403 {
		t.Fatalf("suspended: %d", code)
	}
	if p.Store.SiteGet(pairingCodeKind, pairingDigest(second)) == nil {
		t.Fatal("a suspended tenant spent its token")
	}
}

// 2 redeems of 1 token over TLS at once: 1 request, 1 refusal.
func TestPairingRedeemsOnceOverTLS(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	for range 10 {
		p.Store.Exec("DELETE FROM objects WHERE kind='requests'")
		token := str(p.Execute(context.Background(), "site_pair", D{}, person("alice", false))["token"])
		codes := make(chan int, 2)
		var wg sync.WaitGroup
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				code, _ := redeem(t, client, srv.URL, D{"token": token, "csr": p256CSR(t), "node": "pve"})
				codes <- code
			}()
		}
		wg.Wait()
		close(codes)
		got := map[int]int{}
		for c := range codes {
			got[c]++
		}
		if got[202] != 1 || got[403] != 1 || len(p.Store.Objects("requests", 1)) != 1 {
			t.Fatalf("codes %v", got)
		}
	}
}

// The limiter allows a burst per address, an IPv6 /64 counting as 1, then
// 1 per interval; a full table refuses new addresses.
func TestPairingRateLimit(t *testing.T) {
	at := time.Unix(1000, 0)
	l := newIPLimiter(func() time.Time { return at }, 5, 12*time.Second, 3)
	a := netip.MustParseAddr("140.113.1.1")
	for i := range 5 {
		if !l.allow(a) {
			t.Fatalf("burst %d", i)
		}
	}
	if l.allow(a) || l.allow(netip.MustParseAddr("::ffff:140.113.1.1")) {
		t.Fatal("past the burst")
	}
	at = at.Add(12 * time.Second)
	if !l.allow(a) || l.allow(a) {
		t.Fatal("1 per interval")
	}
	v6 := netip.MustParseAddr("2001:db8:1:2::1")
	for range 5 {
		l.allow(v6)
	}
	if l.allow(netip.MustParseAddr("2001:db8:1:2:ffff::9")) {
		t.Fatal("a /64 is 1 address")
	}
	if !l.allow(netip.MustParseAddr("140.113.1.2")) {
		t.Fatal("a third address fits")
	}
	if l.allow(netip.MustParseAddr("140.113.1.3")) {
		t.Fatal("a full table took a new address")
	}
	at = at.Add(time.Hour)
	if !l.allow(netip.MustParseAddr("140.113.1.3")) {
		t.Fatal("refilled buckets make room")
	}
	// Over the listener: the 6th request from 1 address is refused before
	// its body is read.
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, newIPLimiter(time.Now, 5, time.Hour, 10))
	for i := range 6 {
		code, _ := redeem(t, client, srv.URL, []byte("{"))
		if (i < 5 && code != 400) || (i == 5 && code != 429) {
			t.Fatalf("request %d: %d", i, code)
		}
	}
}

// The pairing listener admits no lab node, and the agent listener admits no
// stored private site.
func TestListenersKeepLabAndPrivateNodesApart(t *testing.T) {
	p, _, _ := originFixture(t)
	withPairing(t, p)
	p.Config.Nodes = []NodeConfig{
		{Name: "pve1", Target: "carrel-node", Transport: "agent", AgentTokenSHA256: digest("cat_good"), AgentSource: "10.200.0.1"},
	}
	carol := p.Store.Register("user:carol", "carol")
	id, err := p.Store.PairedSiteAdd(siteKindPrivate, int(num(carol["n"])), "carol", "", []NodeConfig{{Name: "pve"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Store.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	body := `{"protocol":"v1","session":"s","seq":1,"held":[],"drain":true}`
	ask := func(h http.Handler, node string) int {
		req := httptest.NewRequest("POST", "https://10.200.0.3:8443/sites/v1/agent/claim?node="+node, strings.NewReader(body))
		req.RemoteAddr = "10.200.0.1:40000"
		req.Header.Set("Authorization", "Bearer cat_good")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	if code := ask(p.AgentHandler(), "pve1"); code != 200 {
		t.Fatalf("lab node on the agent listener: %d", code)
	}
	if code := ask(p.pairingHandler(unlimited()), "pve1"); code != 403 {
		t.Fatalf("lab node on the pairing listener: %d", code)
	}
	private := pairedNodeName(id, "pve")
	for name, h := range map[string]http.Handler{"agent": p.AgentHandler(), "pairing": p.pairingHandler(unlimited())} {
		if code := ask(h, private); code != 403 {
			t.Fatalf("private node on the %s listener: %d", name, code)
		}
	}
	// No redeem route on the agent listener.
	req := httptest.NewRequest("POST", "https://10.200.0.3:8443/sites/v1/pair", strings.NewReader("{}"))
	req.RemoteAddr = "10.200.0.1:40000"
	w := httptest.NewRecorder()
	p.AgentHandler().ServeHTTP(w, req)
	if w.Code != 404 && w.Code != 405 {
		t.Fatalf("redeem on the agent listener: %d", w.Code)
	}
}

// An admin can reject a private site request but not approve one yet
// (#1093); the request list hides the CSR.
func TestPrivateSiteRequestDecisions(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	token := str(p.Execute(context.Background(), "site_pair", D{}, person("alice", false))["token"])
	_, out := redeem(t, client, srv.URL, D{"token": token, "csr": p256CSR(t), "node": "pve"})
	var got D
	must(json.Unmarshal(out, &got))
	admin := person("root", true)
	all := p.Execute(context.Background(), "request_list_all", D{}, admin)
	for _, r := range dicts(all["requests"]) {
		if r["csr"] != nil {
			t.Fatal("the list shows the CSR")
		}
	}
	if r := p.Execute(context.Background(), "request_approve", D{"id": got["request"]}, admin); failure(r)["code"] != "unavailable" {
		t.Fatalf("approve: %v", r)
	}
	if r := p.Execute(context.Background(), "request_reject", D{"id": got["request"]}, admin); r["ok"] != true || obj(r["request"])["status"] != "rejected" {
		t.Fatalf("reject: %v", r)
	}
	if r := p.Execute(context.Background(), "site_pair", D{}, person("alice", false)); r["token"] == nil {
		t.Fatalf("a rejected site still counts: %v", r)
	}
}

func rsaCSR(t *testing.T) string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	return testCSR(t, key)
}

func p384CSR(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(err)
	return testCSR(t, key)
}

// forgedCSR is an Ed25519 request whose signature no longer matches.
func forgedCSR(t *testing.T) string {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	block, _ := pem.Decode([]byte(testCSR(t, key)))
	block.Bytes[len(block.Bytes)-1] ^= 0xff
	return string(pem.EncodeToMemory(block))
}
