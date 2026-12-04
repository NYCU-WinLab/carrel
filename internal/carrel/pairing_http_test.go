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
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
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
	return pairingFilesAt(t, dir, host, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}

func pairingFilesAt(t *testing.T, dir, host string, notBefore, notAfter time.Time) (Config, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "carrel agent CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-72 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	must(err)
	ca, err := x509.ParseCertificate(caDER)
	must(err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: notBefore, NotAfter: notAfter,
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
	p.PairingListening()
	p.Config.SiteMarksFile = filepath.Join(t.TempDir(), "site-marks.json")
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

// pairingServer serves p's pairing handler over real TLS with the listener's
// own configuration. The client starts with only the URL and the pin
// site_pair shows, as an agent does.
func pairingServer(t *testing.T, p *Platform, limit *ipLimiter) (*httptest.Server, *http.Client) {
	t.Helper()
	srv := httptest.NewUnstartedServer(p.pairingHandler(limit))
	cfg, err := p.PairingTLS()
	must(err)
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, pin, err := p.pairing()
	must(err)
	return srv, pinnedClient(pin, "127.0.0.1")
}

// pinnedClient trusts a server whose chain holds the CA with this pin and
// whose leaf chains to that CA for host.
func pinnedClient(pin, host string) *http.Client {
	verify := func(raw [][]byte, _ [][]*x509.Certificate) error {
		for _, der := range raw[1:] {
			if pairingPin(der) != pin {
				continue
			}
			ca, err := x509.ParseCertificate(der)
			if err != nil {
				return err
			}
			return verifyPairingChain(raw, ca, host, time.Now())
		}
		return errors.New("no certificate in the chain matches the pin")
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: verify, MinVersion: tls.VersionTLS13}}}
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
		"overlap":         merged(good, func(c *Config) { c.AgentListen = "0.0.0.0:8444" }),
		"http":            merged(good, func(c *Config) { c.PairingURL = "http://140.113.60.184:8444" }),
		"path":            merged(good, func(c *Config) { c.PairingURL = "https://140.113.60.184:8444/x" }),
		"slash":           merged(good, func(c *Config) { c.PairingURL = "https://140.113.60.184:8444/" }),
		"query":           merged(good, func(c *Config) { c.PairingURL = "https://140.113.60.184:8444?" }),
		"fragment":        merged(good, func(c *Config) { c.PairingURL = "https://140.113.60.184:8444#" }),
		"port":            merged(good, func(c *Config) { c.PairingURL = "https://140.113.60.184:99999" }),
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
	// Replayed (with another key: the same key gets its answer again),
	// unknown and expired tokens: 1 answer, byte for byte.
	csr = p256CSR(t)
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

// The limiter allows a burst per address, an IPv6 /56 counting as 1, then
// 1 per interval; a full table refuses new addresses of its family.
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
	v6 := netip.MustParseAddr("2001:db8:1:200::1")
	for range 5 {
		l.allow(v6)
	}
	if l.allow(netip.MustParseAddr("2001:db8:1:2ff:ffff::9")) {
		t.Fatal("a /56 is 1 address")
	}
	if !l.allow(netip.MustParseAddr("140.113.1.2")) || !l.allow(netip.MustParseAddr("140.113.1.3")) {
		t.Fatal("IPv4 addresses fit")
	}
	if l.allow(netip.MustParseAddr("140.113.1.4")) {
		t.Fatal("a full table took a new address")
	}
	// IPv6 has a table of its own: a full IPv4 table does not refuse it.
	if !l.allow(netip.MustParseAddr("2001:db8:2::1")) || !l.allow(netip.MustParseAddr("2001:db8:3::1")) {
		t.Fatal("IPv6 shares the IPv4 budget")
	}
	if l.allow(netip.MustParseAddr("2001:db8:4::1")) {
		t.Fatal("a full IPv6 table took a new address")
	}
	if !l.allow(netip.MustParseAddr("140.113.1.2")) {
		t.Fatal("a full IPv6 table refused a known IPv4 address")
	}
	at = at.Add(time.Hour)
	if !l.allow(netip.MustParseAddr("140.113.1.4")) {
		t.Fatal("refilled buckets make room")
	}
	// A sweep runs at most once per interval: the one above made room, so a
	// table full again of refilled buckets waits for the next.
	for _, s := range []string{"140.113.1.5", "140.113.1.6"} {
		if !l.allow(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	for k, v := range l.seen {
		if family(k) == 0 {
			v.tokens = 5
		}
	}
	at = at.Add(time.Second)
	if l.allow(netip.MustParseAddr("140.113.1.7")) {
		t.Fatal("a second sweep ran within the interval")
	}
	at = at.Add(12 * time.Second)
	if !l.allow(netip.MustParseAddr("140.113.1.7")) {
		t.Fatal("the next sweep made no room")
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

// An admin can reject a private site request; the request list hides the
// CSR.
func TestPrivateSiteRequestDecisions(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	id := fileSite(t, p, client, srv.URL)
	admin := person("root", true)
	all := p.Execute(context.Background(), "request_list_all", D{}, admin)
	for _, r := range dicts(all["requests"]) {
		if r["csr"] != nil {
			t.Fatal("the list shows the CSR")
		}
	}
	if r := p.Execute(context.Background(), "request_reject", D{"id": id}, admin); r["ok"] != true || obj(r["request"])["status"] != "rejected" {
		t.Fatalf("reject: %v", r)
	}
	if len(p.Store.pairedSites()) != 0 {
		t.Fatal("a rejected request made a site")
	}
	if r := p.Execute(context.Background(), "site_pair", D{}, person("alice", false)); r["token"] == nil {
		t.Fatalf("a rejected site still counts: %v", r)
	}
}

// fileSite mints alice a code and redeems it: the id of the request.
func fileSite(t *testing.T, p *Platform, client *http.Client, url string) string {
	t.Helper()
	token := str(p.Execute(context.Background(), "site_pair", D{}, person("alice", false))["token"])
	code, out := redeem(t, client, url, D{"token": token, "csr": p256CSR(t), "node": "pve"})
	if code != 202 {
		t.Fatalf("redeem: %d %s", code, out)
	}
	var got D
	must(json.Unmarshal(out, &got))
	return str(got["request"])
}

// Approval issues the site id, the octet and the name in 1 step; ids and
// octets are never handed out twice, 10.10 is skipped and an empty pool
// refuses with its own code.
func TestPrivateSiteApproval(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	admin := person("root", true)
	approve := func(id string, dry bool) D {
		return p.Execute(context.Background(), "request_approve", D{"id": id, "dry_run": dry}, admin)
	}
	id := fileSite(t, p, client, srv.URL)
	if r := approve(id, true); r["dry_run"] != true || obj(r["site"])["name"] != "alice" || len(p.Store.pairedSites()) != 0 ||
		p.Store.SiteGet(privatePoolKind, privatePoolID) != nil || obj(r["request"])["csr"] != nil {
		t.Fatalf("dry run: %v", r)
	}
	r := approve(id, false)
	site := obj(r["site"])
	first := integer(site["id"])
	if r["ok"] != true || site["name"] != "alice" || site["prefix"] != "10.1.0.0/16" || site["state"] != siteActive ||
		site["node"] != pairedNodeName(first, "pve") || obj(r["request"])["status"] != "approved" || obj(r["request"])["csr"] != nil {
		t.Fatalf("approve: %v", r)
	}
	if got := p.privateSites(siteActive); len(got) != 1 || got[0].ID != first || got[0].Nodes[0].Name != pairedNodeName(first, "pve") {
		t.Fatalf("private sites %v", got)
	}
	if r := approve(id, false); failure(r)["code"] != "conflict" {
		t.Fatalf("approved twice: %v", r)
	}
	if r := p.Execute(context.Background(), "site_pair", D{}, person("alice", false)); failure(r)["code"] != "quota_exceeded" {
		t.Fatalf("a second site: %v", r)
	}
	// Revoked, removed by hand: the next site takes a new name, a new id
	// and a new octet, never the removed ones.
	must(p.Store.PairedSiteState(first, siteRevoked))
	id = fileSite(t, p, client, srv.URL)
	second := obj(approve(id, false)["site"])
	if second["name"] != "alice-2" || second["prefix"] != "10.2.0.0/16" || integer(second["id"]) <= first {
		t.Fatalf("second site %v", second)
	}
	must(p.Store.PairedSiteState(integer(second["id"]), siteRevoked))
	p.Store.Exec(`DELETE FROM paired_sites WHERE id=?`, integer(second["id"]))
	p.Store.reloadPairedSites()
	id = fileSite(t, p, client, srv.URL)
	third := obj(approve(id, false)["site"])
	if third["name"] != "alice-2" || third["prefix"] != "10.3.0.0/16" || integer(third["id"]) <= integer(second["id"]) {
		t.Fatalf("after a removal %v", third)
	}
	// 10.10 is skipped.
	must(p.Store.PairedSiteState(integer(third["id"]), siteRevoked))
	p.Store.SitePut(privatePoolKind, privatePoolID, D{"next": skippedOctet})
	id = fileSite(t, p, client, srv.URL)
	if got := obj(approve(id, false)["site"]); got["prefix"] != "10.11.0.0/16" {
		t.Fatalf("10.10: %v", got)
	}
	// An empty pool refuses, writes nothing and leaves the request pending.
	for _, v := range p.Store.pairedSites() {
		if v.State == siteActive {
			must(p.Store.PairedSiteState(v.ID, siteRevoked))
		}
	}
	p.Store.SitePut(privatePoolKind, privatePoolID, D{"next": lastPrivateOctet + 1})
	id = fileSite(t, p, client, srv.URL)
	before := len(p.Store.pairedSites())
	if r := approve(id, true); failure(r)["code"] != "capacity_exhausted" {
		t.Fatalf("dry run on an empty pool: %v", r)
	}
	if r := approve(id, false); failure(r)["code"] != "capacity_exhausted" || obj(failure(r)["details"])["pool"] != "private_site_octets" && failure(r)["pool"] != "private_site_octets" {
		t.Fatalf("empty pool: %v", r)
	}
	if len(p.Store.pairedSites()) != before || p.Store.Get("requests", id)["status"] != "pending" {
		t.Fatal("a refused approval wrote")
	}
}

// A stored lab site's prefix never moves the private pool, and its node
// target blocks the carrel name it equals.
func TestPrivateSiteApprovalAndLabRows(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	tn := integer(p.Store.Tenants()[0]["n"])
	lab, err := p.Store.PairedSiteAdd(siteKindLab, tn, "gpu", "10.200.0.0/16", []NodeConfig{{Name: "pve1", Target: "s2-pve"}})
	must(err)
	must(p.Store.PairedSiteState(lab, siteActive))
	admin := person("root", true)
	id := fileSite(t, p, client, srv.URL)
	if r := p.Execute(context.Background(), "request_approve", D{"id": id}, admin); failure(r)["code"] != "conflict" {
		t.Fatalf("a lab target: %v", r)
	}
	// A revoked lab row does not block: an active row takes precedence,
	// and its 10.200 prefix never moves the pool.
	must(p.Store.PairedSiteState(lab, siteRevoked))
	r := p.Execute(context.Background(), "request_approve", D{"id": id}, admin)
	if got := obj(r["site"]); got["prefix"] != "10.1.0.0/16" || got["node"] != "s2-pve" {
		t.Fatalf("a revoked lab target: %v", r)
	}
	if len(p.privateSites(siteActive)) != 1 {
		t.Fatal("the approved site is not usable")
	}
}

// A restored older store hands out neither the id nor the octet of a site
// approved after its backup: the marks file is outside the store (#1155).
func TestPrivateSiteApprovalAfterARestore(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	admin := person("root", true)
	first := obj(p.Execute(context.Background(), "request_approve", D{"id": fileSite(t, p, client, srv.URL)}, admin)["site"])
	// The restore: the row, the sequence and the store's mark are gone.
	p.Store.Exec(`DELETE FROM paired_sites`)
	p.Store.Exec(`DELETE FROM sqlite_sequence WHERE name='paired_sites'`)
	p.Store.SiteRemove(privatePoolKind, privatePoolID)
	p.Store.reloadPairedSites()
	second := obj(p.Execute(context.Background(), "request_approve", D{"id": fileSite(t, p, client, srv.URL)}, admin)["site"])
	if integer(second["id"]) <= integer(first["id"]) || second["prefix"] != "10.2.0.0/16" {
		t.Fatalf("after a restore: %v then %v", first, second)
	}
	// Without the file, approval refuses rather than guess.
	must(p.Store.PairedSiteState(integer(second["id"]), siteRevoked))
	id := fileSite(t, p, client, srv.URL)
	p.Config.SiteMarksFile = ""
	if r := p.Execute(context.Background(), "request_approve", D{"id": id}, admin); failure(r)["code"] != "unavailable" {
		t.Fatalf("no marks file: %v", r)
	}
}

// Approval checks the tenant and the key again: the redeem may be days old.
func TestPrivateSiteApprovalChecksAgain(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	admin := person("root", true)
	id := fileSite(t, p, client, srv.URL)
	r := p.Store.Get("requests", id)
	r["key_sha256"] = strings.Repeat("0", 64)
	p.Store.Put("requests", id, integer(r["tenant_n"]), r)
	if r := p.Execute(context.Background(), "request_approve", D{"id": id}, admin); failure(r)["code"] != "conflict" {
		t.Fatalf("another key: %v", r)
	}
	p.Store.Exec(`UPDATE tenants SET status='suspended' WHERE n=?`, integer(r["tenant_n"]))
	if r := p.Execute(context.Background(), "request_approve", D{"id": id}, admin); failure(r)["code"] != "conflict" {
		t.Fatalf("a suspended tenant: %v", r)
	}
	if len(p.Store.pairedSites()) != 0 {
		t.Fatal("a refused approval made a site")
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

// A lost answer can be fetched again with the same token and key; a body
// with trailing data or a CSR with text around it spends nothing; a redeem
// whose caller left while the writer was busy spends nothing.
func TestPairingRedeemEdges(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	token := str(p.Execute(context.Background(), "site_pair", D{}, person("alice", false))["token"])
	csr := p256CSR(t)
	body := encoded(D{"token": token, "csr": csr, "node": "pve"})
	for name, raw := range map[string][]byte{
		"trailing object": append(append([]byte{}, body...), []byte(`{"x":1}`)...),
		"trailing text":   append(append([]byte{}, body...), []byte(`garbage`)...),
		"leading text":    encoded(D{"token": token, "csr": "note " + csr, "node": "pve"}),
		"pem headers":     encoded(D{"token": token, "csr": strings.Replace(csr, "-----\n", "-----\nProc-Type: 4,ENCRYPTED\n\n", 1), "node": "pve"}),
	} {
		if code, out := redeem(t, client, srv.URL, raw); code != 400 {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	if len(p.Store.pairingCodes()) != 1 {
		t.Fatal("a refused body spent the token")
	}
	// The caller is gone by the time the writer is free.
	p.writer.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan any)
	go func() {
		done <- attempt(func() { p.redeemPairing(ctx, token, csr, "k", "pve", netip.MustParseAddr("192.0.2.1")) })
	}()
	cancel()
	time.Sleep(20 * time.Millisecond)
	p.writer.Unlock()
	if <-done == nil || len(p.Store.pairingCodes()) != 1 {
		t.Fatal("a cancelled redeem spent the token")
	}
	code, first := redeem(t, client, srv.URL, D{"token": token, "csr": "\n " + csr + " \n", "node": "pve"})
	if code != 202 {
		t.Fatalf("redeem: %d %s", code, first)
	}
	reqs := p.Store.Objects("requests", 1)
	if len(reqs) != 1 || reqs[0]["csr"] != csr {
		t.Fatalf("the stored CSR is not the canonical one: %q", reqs[0]["csr"])
	}
	code, again := redeem(t, client, srv.URL, D{"token": token, "csr": csr, "node": "pve"})
	var a, b D
	must(json.Unmarshal(first, &a))
	must(json.Unmarshal(again, &b))
	if code != 202 || a["request"] != b["request"] || len(p.Store.Objects("requests", 1)) != 1 {
		t.Fatalf("retry: %d %s", code, again)
	}
	if code, out := redeem(t, client, srv.URL, D{"token": token, "csr": p256CSR(t), "node": "pve"}); code != 403 {
		t.Fatalf("the same token with another key: %d %s", code, out)
	}
	if n := len(p.Store.Rows("SELECT 1 FROM audit WHERE tool='site_pair_redeem'")); n != 1 {
		t.Fatalf("%d audit rows", n)
	}
}

// A client that knows only the URL and a different pin refuses the
// listener.
func TestPairingPinIsChecked(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, _ := pairingServer(t, p, unlimited())
	other, _ := pairingFiles(t, t.TempDir(), "127.0.0.1")
	_, otherPin, err := loadPairing(other, time.Now())
	must(err)
	if _, err := pinnedClient(otherPin, "127.0.0.1").Post(srv.URL+"/sites/v1/pair", "application/json", strings.NewReader("{}")); err == nil {
		t.Fatal("a client with another pin connected")
	}
	_, pin, _ := p.pairing()
	if _, err := pinnedClient(pin, "127.0.0.2").Post(srv.URL+"/sites/v1/pair", "application/json", strings.NewReader("{}")); err == nil {
		t.Fatal("a client expecting another host connected")
	}
}

func TestListenersOverlap(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"10.200.0.3:8444", "10.200.0.3:8443", false},
		{"10.200.0.3:8443", "10.200.0.3:8443", true},
		{"0.0.0.0:8443", "10.200.0.3:8443", true},
		{"[::]:8443", "10.200.0.3:8443", true},
		{"10.200.0.4:8443", "10.200.0.3:8443", false},
	} {
		if got := listenersOverlap(c.a, c.b); got != c.want {
			t.Errorf("%s %s: %v", c.a, c.b, got)
		}
	}
}

// LimitListener holds the next Accept until a connection closes.
func TestLimitListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	l := LimitListener(inner, 1, 1)
	defer l.Close()
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for range 2 {
		c, err := net.Dial("tcp", inner.Addr().String())
		must(err)
		defer c.Close()
	}
	first := <-accepted
	select {
	case <-accepted:
		t.Fatal("a second connection was accepted past the cap")
	case <-time.After(100 * time.Millisecond):
	}
	first.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("closing a connection did not free its slot")
	}
}

// An expired listener certificate passes Validate, so carrel and its
// offline modes start, and turns pairing off.
func TestExpiredPairingCertificateTurnsPairingOff(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	// Reissue the leaf with a past validity, signed by the same CA.
	c, _ := pairingFilesAt(t, t.TempDir(), "127.0.0.1", time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	if err := c.validatePairing(); err != nil {
		t.Fatalf("an expired certificate stopped Validate: %v", err)
	}
	p.Config.PairingCertFile, p.Config.PairingKeyFile, p.Config.PairingCAFile = c.PairingCertFile, c.PairingKeyFile, c.PairingCAFile
	if _, err := p.PairingTLS(); err == nil {
		t.Fatal("an expired certificate was served")
	}
	if r := p.Execute(context.Background(), "site_pair", D{}, person("alice", false)); failure(r)["code"] != "unavailable" {
		t.Fatalf("site_pair with an expired certificate: %v", r)
	}
}

// A token the store does not know is refused without the writer, so a
// stranger never waits behind a long operation.
func TestUnknownTokenSkipsTheWriter(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	p.writer.Lock()
	defer p.writer.Unlock()
	client.Timeout = 3 * time.Second
	if code, out := redeem(t, client, srv.URL, D{"token": newPairingToken(), "csr": p256CSR(t), "node": "pve"}); code != 403 {
		t.Fatalf("%d %s", code, out)
	}
}

// 1 source holds at most its share of the slots: past it, its new
// connections are closed and another source still gets in.
func TestLimitListenerPerSource(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	l := LimitListener(inner, 8, 2)
	defer l.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	conns := []net.Conn{}
	for range 3 {
		c, err := net.Dial("tcp", inner.Addr().String())
		must(err)
		defer c.Close()
		conns = append(conns, c)
	}
	for range 2 {
		<-accepted
	}
	select {
	case <-accepted:
		t.Fatal("a third connection from 1 source was accepted")
	case <-time.After(100 * time.Millisecond):
	}
	conns[2].SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conns[2].Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection past the share stayed open")
	}
	// Another source: 127.0.0.2 is a different address on loopback.
	other, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}).Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Skip("no second loopback address:", err)
	}
	defer other.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("another source was refused")
	}
}

// With the listener not serving (a failed bind), site_pair mints nothing.
func TestSitePairNeedsTheListener(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	p.pairingOn.Store(false)
	if r := p.Execute(context.Background(), "site_pair", D{}, person("alice", false)); failure(r)["code"] != "unavailable" || len(p.Store.pairingCodes()) != 0 {
		t.Fatalf("%v", r)
	}
}

// The marks go to the backup host on every pass, a failed copy is sent
// again, and an approval wakes the sync (#1236).
func TestSiteMarksSyncToTheBackupHost(t *testing.T) {
	p, b := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	host := "no backup host"
	saved := siteMarksHostProblem
	siteMarksHostProblem = func(*Platform) string { return host }
	t.Cleanup(func() { siteMarksHostProblem = saved })
	var sent []D
	down := false
	inner := b.call
	b.call = func(r D, target string) (any, error) {
		if r["op"] == "site_marks" && target == "carrel-backup" {
			if down {
				return nil, errors.New("unreachable")
			}
			sent = append(sent, r)
			return D{}, nil
		}
		return inner(r, target)
	}
	p.siteMarksWake = make(chan struct{}, 1)
	approved := p.Execute(context.Background(), "request_approve", D{"id": fileSite(t, p, client, srv.URL)}, person("root", true))
	site := obj(approved["site"])
	if o := obj(approved["site_marks_offsite"]); o["status"] != "pending" {
		t.Fatalf("approval result lacks the copy state: %v", approved)
	}
	select {
	case <-p.siteMarksWake:
	default:
		t.Fatal("an approval did not wake the sync")
	}
	if st := obj(p.siteMarksOffsite())["status"]; st != "pending" {
		t.Fatalf("before any copy: %v", st)
	}
	// No backup host yet: nothing goes, and one added later is used.
	if p.syncSiteMarks() || len(sent) != 0 {
		t.Fatal("marks went with no backup host")
	}
	host = ""
	down = true
	if p.syncSiteMarks() || len(sent) != 0 {
		t.Fatal("a failed copy counted as sent")
	}
	if f := obj(p.siteMarksOffsite()); f["status"] != "failed" || str(f["error"]) == "" {
		t.Fatalf("failed copy not shown: %v", f)
	}
	down = false
	if !p.syncSiteMarks() || len(sent) != 1 || integer(sent[0]["next_site_id"]) != integer(site["id"])+1 {
		t.Fatalf("copy: %v", sent)
	}
	if o := obj(p.siteMarksOffsite()); o["status"] != "ok" || integer(o["next_site_id"]) != integer(site["id"])+1 || integer(o["sent_at"]) == 0 {
		t.Fatalf("copy not shown: %v", o)
	}
	// Sent again each pass, for a backup host replaced meanwhile.
	if !p.syncSiteMarks() || len(sent) != 2 {
		t.Fatal("the marks were not sent again")
	}
}
