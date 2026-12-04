package carrel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// withPrivateCA gives p a private site CA of its own.
func withPrivateCA(t *testing.T, p *Platform) {
	t.Helper()
	p.Config.PrivateSiteCACertFile, p.Config.PrivateSiteCAKeyFile = privateCAFiles(t, t.TempDir())
}

func privateCAFiles(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "carrel private site CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-30 * 24 * time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	cert, keyFile := filepath.Join(dir, "private-ca.pem"), filepath.Join(dir, "private-ca.key")
	must(os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	must(os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600))
	return cert, keyFile
}

// pairedAgent mints alice a code, redeems it with its own key and has an
// admin approve it: the token, the key and the site's carrel node name.
func pairedAgent(t *testing.T, p *Platform, client *http.Client, url string) (string, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	token := str(p.Execute(context.Background(), "site_pair", D{}, person("alice", false))["token"])
	code, out := redeem(t, client, url, D{"token": token, "csr": testCSR(t, key), "node": "pve"})
	if code != 202 {
		t.Fatalf("redeem: %d %s", code, out)
	}
	var got D
	must(json.Unmarshal(out, &got))
	r := p.Execute(context.Background(), "request_approve", D{"id": got["request"]}, person("root", true))
	if r["ok"] != true {
		t.Fatalf("approve: %v", r)
	}
	return token, key, str(obj(r["site"])["node"])
}

func fetchCert(t *testing.T, client *http.Client, url, token string, key *ecdsa.PrivateKey) (int, D) {
	t.Helper()
	code, out := redeem(t, client, url, D{"token": token, "csr": testCSR(t, key), "node": "pve"})
	var got D
	must(json.Unmarshal(out, &got))
	return code, got
}

func leafOf(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("no certificate")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	must(err)
	return c
}

// claimAs asks h to claim jobs for node with the given client certificate.
func claimAs(h http.Handler, node string, leaf *x509.Certificate) int {
	body := `{"protocol":"v1","session":"s","seq":1,"held":[],"drain":true}`
	req := httptest.NewRequest("POST", "https://140.113.60.184:8444/sites/v1/agent/claim?node="+node, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.9:40000"
	if leaf != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code
}

// After approval the agent sends its redeem again and gets a client
// certificate: client use only, its site and node in the URI SAN, nothing
// from the request. It signs in with it on the pairing listener only.
func TestPrivateSiteCertificate(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	withPrivateCA(t, p)
	srv, client := pairingServer(t, p, unlimited())
	token, key, node := pairedAgent(t, p, client, srv.URL)

	code, got := fetchCert(t, client, srv.URL, token, key)
	if code != 200 || got["state"] != "active" || got["node"] != node {
		t.Fatalf("fetch: %d %v", code, got)
	}
	leaf := leafOf(t, str(got["certificate"]))
	if leaf.Subject.CommonName != node || len(leaf.DNSNames) != 0 || len(leaf.URIs) != 1 || leaf.IsCA ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || leaf.NotAfter.Sub(time.Now()) > privateCertLifetime {
		t.Fatalf("certificate: cn %q dns %v uris %v eku %v", leaf.Subject.CommonName, leaf.DNSNames, leaf.URIs, leaf.ExtKeyUsage)
	}
	if id, raw, ok := privateCertSite(leaf.URIs[0]); !ok || pairedNodeName(id, raw) != node {
		t.Fatalf("uri %v", leaf.URIs[0])
	}
	// Sending it again renews it.
	if code, again := fetchCert(t, client, srv.URL, token, key); code != 200 || leafOf(t, str(again["certificate"])).SerialNumber.Cmp(leaf.SerialNumber) == 0 {
		t.Fatalf("renew: %d", code)
	}

	pairing := p.pairingHandler(unlimited())
	if c := claimAs(pairing, node, leaf); c != 200 {
		t.Fatalf("signed in: %d", c)
	}
	if c := claimAs(p.AgentHandler(), node, leaf); c != 403 {
		t.Fatalf("on the agent listener: %d", c)
	}
	if c := claimAs(pairing, node, nil); c != 403 {
		t.Fatalf("no certificate: %d", c)
	}
	if c := claimAs(pairing, "s99-pve", leaf); c != 403 {
		t.Fatalf("another node's name: %d", c)
	}

	// The same token with another key gets nothing.
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	if code, _ := fetchCert(t, client, srv.URL, token, other); code != 403 {
		t.Fatalf("another key: %d", code)
	}
	// A certificate the private CA signs for another key is refused.
	ca := p.privateSiteCA()
	id, _, _ := privateCertSite(leaf.URIs[0])
	forged, _, err := ca.issue(testCSR(t, other), id, "pve", time.Now())
	must(err)
	if c := claimAs(pairing, node, leafOf(t, forged)); c != 403 {
		t.Fatalf("another key's certificate: %d", c)
	}
	// An expired certificate is refused.
	old, _, err := ca.issue(testCSR(t, key), id, "pve", time.Now().Add(-2*privateCertLifetime))
	must(err)
	if c := claimAs(pairing, node, leafOf(t, old)); c != 403 {
		t.Fatalf("expired: %d", c)
	}

	// Held by a restore (#1237): no sign-in and no new certificate, until released.
	p.privateSitesHeld.Store(true)
	if c := claimAs(pairing, node, leaf); c != 403 {
		t.Fatalf("held sign-in: %d", c)
	}
	if code, _ := fetchCert(t, client, srv.URL, token, key); code != 403 {
		t.Fatalf("held fetch: %d", code)
	}
	// A release in progress (#1246): the agent signs in, but no certificate
	// until the release is confirmed and its row goes.
	p.Store.SitePut(restoreHoldKind, restoreHoldID, D{"at": now()})
	p.releaseRestoreHold()
	if c := claimAs(pairing, node, leaf); c != 200 {
		t.Fatalf("released sign-in: %d", c)
	}
	if code, _ := fetchCert(t, client, srv.URL, token, key); code != 403 {
		t.Fatalf("fetch while the release is unconfirmed: %d", code)
	}
	p.commitRestoreRelease()
	if code, _ := fetchCert(t, client, srv.URL, token, key); code != 200 {
		t.Fatalf("fetch after the release: %d", code)
	}

	// Revoked: no sign-in and no new certificate.
	must(p.Store.PairedSiteState(id, siteRevoked))
	if c := claimAs(pairing, node, leaf); c != 403 {
		t.Fatalf("revoked sign-in: %d", c)
	}
	if code, got := fetchCert(t, client, srv.URL, token, key); code != 403 || obj(got["error"])["code"] != "forbidden" {
		t.Fatalf("revoked fetch: %d %v", code, got)
	}
}

// A certificate from a CA other than the private site CA, such as the
// pairing CA, never signs in.
func TestPrivateSiteCertificateFromAnotherCA(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	withPrivateCA(t, p)
	srv, client := pairingServer(t, p, unlimited())
	_, key, node := pairedAgent(t, p, client, srv.URL)
	stranger := &Platform{Config: Config{}}
	stranger.Config.PrivateSiteCACertFile, stranger.Config.PrivateSiteCAKeyFile = privateCAFiles(t, t.TempDir())
	var n int
	var raw string
	if _, err := fmt.Sscanf(strings.Replace(node, "-", " ", 1), "s%d %s", &n, &raw); err != nil {
		t.Fatal(err)
	}
	cert, _, err := stranger.privateSiteCA().issue(testCSR(t, key), n, raw, time.Now())
	must(err)
	if c := claimAs(p.pairingHandler(unlimited()), node, leafOf(t, cert)); c != 403 {
		t.Fatalf("another CA: %d", c)
	}
}

// Without a private site CA an approved agent is told to retry, and
// nothing signs in.
func TestPrivateSiteCertificateWithoutTheCA(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	srv, client := pairingServer(t, p, unlimited())
	token, key, _ := pairedAgent(t, p, client, srv.URL)
	if code, got := fetchCert(t, client, srv.URL, token, key); code != 503 || obj(got["error"])["code"] != "backend_unavailable" {
		t.Fatalf("no CA: %d %v", code, got)
	}
}

// The agent signs in over real TLS: the pairing listener asks for a client
// certificate without requiring one.
func TestPrivateSiteSignsInOverTLS(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	withPrivateCA(t, p)
	srv, client := pairingServer(t, p, unlimited())
	token, key, node := pairedAgent(t, p, client, srv.URL)
	_, got := fetchCert(t, client, srv.URL, token, key)
	leaf := leafOf(t, str(got["certificate"]))
	signed := pinnedClient(func() string { _, pin, _ := p.pairing(); return pin }(), "127.0.0.1")
	signed.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}
	body := `{"protocol":"v1","session":"s","seq":1,"held":[],"drain":true}`
	res, err := signed.Post(srv.URL+"/sites/v1/agent/claim?node="+node, "application/json", strings.NewReader(body))
	must(err)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("signed in over TLS: %d", res.StatusCode)
	}
	res, err = client.Post(srv.URL+"/sites/v1/agent/claim?node="+node, "application/json", strings.NewReader(body))
	must(err)
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("without a certificate: %d", res.StatusCode)
	}
}

func TestPrivateSiteCAConfig(t *testing.T) {
	dir := t.TempDir()
	cert, key := privateCAFiles(t, dir)
	pairing, _ := pairingFiles(t, dir, "127.0.0.1")
	cases := map[string]struct {
		c  Config
		ok bool
	}{
		"none":         {Config{}, true},
		"both":         {Config{PrivateSiteCACertFile: cert, PrivateSiteCAKeyFile: key}, true},
		"cert only":    {Config{PrivateSiteCACertFile: cert}, false},
		"key only":     {Config{PrivateSiteCAKeyFile: key}, false},
		"pairing CA":   {Config{PrivateSiteCACertFile: pairing.PairingCertFile, PrivateSiteCAKeyFile: pairing.PairingKeyFile}, false},
		"same as lab":  {Config{PrivateSiteCACertFile: cert, PrivateSiteCAKeyFile: key, AgentClientCAFile: cert}, false},
		"same as pair": {Config{PrivateSiteCACertFile: cert, PrivateSiteCAKeyFile: key, PairingCAFile: cert}, false},
	}
	for name, tc := range cases {
		if err := tc.c.validatePrivateSiteCA(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A private site whose carrel node name a lab node took later is dropped
// from the usable sites, and its agent no longer signs in: the hub knows
// agents by name, so it would take the lab node's jobs.
func TestPrivateSiteClashingWithALabNodeDoesNotSignIn(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	withPrivateCA(t, p)
	srv, client := pairingServer(t, p, unlimited())
	token, key, node := pairedAgent(t, p, client, srv.URL)
	_, got := fetchCert(t, client, srv.URL, token, key)
	leaf := leafOf(t, str(got["certificate"]))
	pairing := p.pairingHandler(unlimited())
	if c := claimAs(pairing, node, leaf); c != 200 {
		t.Fatalf("before the clash: %d", c)
	}
	p.Config.Nodes = append(p.Config.Nodes, NodeConfig{Name: node, Target: "carrel-node", Transport: "agent", AgentTokenSHA256: digest("cat_lab"), AgentSource: "10.200.0.1"})
	if c := claimAs(pairing, node, leaf); c != 403 {
		t.Fatalf("a lab node holds the name: %d", c)
	}
}

// An expired private CA signs nothing: the fetch is told to retry.
func TestPrivateSiteCertificateFromAnExpiredCA(t *testing.T) {
	p, _ := fixture(t)
	withPairing(t, p)
	withPrivateCA(t, p)
	srv, client := pairingServer(t, p, unlimited())
	token, key, _ := pairedAgent(t, p, client, srv.URL)
	ca := p.privateSiteCA()
	if _, _, err := ca.issue(testCSR(t, key), 1, "pve", ca.cert.NotAfter.Add(time.Minute)); err == nil {
		t.Fatal("an expired CA signed")
	}
	if code, _ := fetchCert(t, client, srv.URL, token, key); code != 200 {
		t.Fatalf("a valid CA: %d", code)
	}
}

// A CA reissued for the pairing CA's key is refused as the private CA.
func TestPrivateSiteCASharingAKey(t *testing.T) {
	dir := t.TempDir()
	cert, key := privateCAFiles(t, dir)
	pair, err := tls.LoadX509KeyPair(cert, key)
	must(err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "reissued"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	signer := pair.PrivateKey.(*ecdsa.PrivateKey)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &signer.PublicKey, signer)
	must(err)
	other := filepath.Join(dir, "reissued.pem")
	must(os.WriteFile(other, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	if err := (Config{PrivateSiteCACertFile: cert, PrivateSiteCAKeyFile: key, PairingCAFile: other}).validatePrivateSiteCA(); err == nil {
		t.Fatal("a CA sharing the pairing CA's key was accepted")
	}
}

// A claim's session id is bounded, and so are the sessions a node
// remembers as replaced.
func TestAgentSessionsAreBounded(t *testing.T) {
	h := NewAgentHub()
	for i := range maxRetiredSessions * 3 {
		h.accept("n", fmt.Sprintf("session-%d", i), 1, nil)
	}
	h.mu.Lock()
	retired := len(h.node("n").retired)
	h.mu.Unlock()
	if retired > maxRetiredSessions {
		t.Fatalf("%d retired sessions", retired)
	}
	// The one replaced last is still refused after the cap is reached.
	last := maxRetiredSessions*3 - 2
	if h.accept("n", fmt.Sprintf("session-%d", last), 99, nil) {
		t.Fatal("a session replaced just now came back")
	}
	p, _ := fixture(t)
	withPairing(t, p)
	withPrivateCA(t, p)
	srv, client := pairingServer(t, p, unlimited())
	token, key, node := pairedAgent(t, p, client, srv.URL)
	_, got := fetchCert(t, client, srv.URL, token, key)
	body := `{"protocol":"v1","session":"` + strings.Repeat("x", maxAgentSession+1) + `","seq":1,"held":[],"drain":true}`
	req := httptest.NewRequest("POST", "https://140.113.60.184:8444/sites/v1/agent/claim?node="+node, strings.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leafOf(t, str(got["certificate"]))}}
	w := httptest.NewRecorder()
	p.pairingHandler(unlimited()).ServeHTTP(w, req)
	if w.Code != 400 {
		t.Fatalf("a long session: %d", w.Code)
	}
}
