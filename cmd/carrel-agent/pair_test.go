package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/NYCU-WinLab/carrel/internal/carrel"
)

// pemFile writes 1 PEM block.
func pemFile(t *testing.T, dir, name, kind string, der []byte) string {
	t.Helper()
	return writeFile(t, dir, name, string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})))
}

// testCAFiles makes a CA and writes it and its key: the paths and the CA.
func testCAFiles(t *testing.T, dir, name string) (string, string, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	return pemFile(t, dir, name+".pem", "CERTIFICATE", der), pemFile(t, dir, name+".key", "PRIVATE KEY", keyDER), ca, key
}

// pairingControl is a control plane with pairing and a private site CA on,
// serving its pairing listener over TLS.
func pairingControl(t *testing.T) (*carrel.Platform, *httptest.Server) {
	t.Helper()
	dir := ownDir(t)
	store, err := carrel.OpenStore(filepath.Join(dir, "carrel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.DB.Close() })
	store.Register("user:alice", "alice")
	caFile, _, ca, caKey := testCAFiles(t, dir, "pairing-ca")
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	privCert, privKey, _, _ := testCAFiles(t, dir, "private-ca")
	cfg := carrel.Config{PairingListen: "127.0.0.1:8444", PairingURL: "https://127.0.0.1:8444",
		PairingCertFile: pemFile(t, dir, "pair.pem", "CERTIFICATE", leafDER), PairingKeyFile: pemFile(t, dir, "pair.key", "PRIVATE KEY", leafKeyDER),
		PairingCAFile: caFile, PrivateSiteCACertFile: privCert, PrivateSiteCAKeyFile: privKey, SiteMarksFile: filepath.Join(dir, "site-marks.json")}
	p := carrel.NewPlatform(store, sshOnly{}, cfg)
	p.PairingListening()
	tlsConfig, err := p.PairingTLS()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(p.PairingHandler())
	server.TLS = tlsConfig
	server.StartTLS()
	t.Cleanup(server.Close)
	return p, server
}

func member(name string, admin bool) carrel.D {
	return carrel.D{"sub": name, "username": name, "admin": admin, "projects": []string{}}
}

// An agent pairs with only the token, URL and pin site_pair shows: it waits
// while the site is pending, writes agent.json once approved, signs in with
// its certificate and renews it by sending its redeem again.
func TestPairWaitsForApprovalAndSignsIn(t *testing.T) {
	pairPoll = 20 * time.Millisecond
	p, server := pairingControl(t)
	minted := p.Execute(context.Background(), "site_pair", carrel.D{}, member("alice", false))
	token, pin := minted["token"].(string), minted["ca_sha256"].(string)
	if token == "" || pin == "" {
		t.Fatalf("site_pair: %v", minted)
	}
	dir := ownDir(t)
	conf := filepath.Join(dir, "agent.json")
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go func() {
		done <- pair(ctx, pairing{Config: conf, URL: server.URL, Pin: pin, Node: "pve", Token: token})
	}()
	// The admin approves once the request is filed.
	var approved carrel.D
	for approved == nil && ctx.Err() == nil {
		all := p.Execute(context.Background(), "request_list_all", carrel.D{}, member("root", true))
		raw, _ := json.Marshal(all["requests"])
		var list []carrel.D
		_ = json.Unmarshal(raw, &list)
		for _, r := range list {
			if r["kind"] == "private_site" && r["status"] == "pending" {
				approved = p.Execute(context.Background(), "request_approve", carrel.D{"id": r["id"]}, member("root", true))
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if approved["ok"] != true {
		t.Fatalf("approve: %v", approved)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	node := approved["site"].(carrel.D)["node"].(string)
	info, err := os.Stat(conf)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("agent.json: %v %v", info, err)
	}
	a, err := load(conf)
	if err != nil {
		t.Fatal(err)
	}
	if a.cfg.Node != node || a.cert.Load() == nil || a.cert.Load().Leaf.Subject.CommonName != node || a.token != "" {
		t.Fatalf("config %+v", a.cfg)
	}
	claim := func() int {
		body := `{"protocol":"v1","session":"s","seq":1,"held":[],"drain":true}`
		res, err := a.client.Post(a.cfg.Control+"/sites/v1/agent/claim?node="+node, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if code := claim(); code != 200 {
		t.Fatalf("sign in: %d", code)
	}
	before := a.cert.Load().Leaf.SerialNumber
	if err := a.renewPrivate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.cert.Load().Leaf.SerialNumber.Cmp(before) == 0 {
		t.Fatal("renewal kept the old certificate")
	}
	if code := claim(); code != 200 {
		t.Fatalf("sign in after renewal: %d", code)
	}
	// Run again on a paired host, -pair finishes at once with the same key.
	if err := pair(ctx, pairing{Config: conf, URL: server.URL, Pin: pin, Node: "pve", Token: token}); err != nil {
		t.Fatalf("pair again: %v", err)
	}
}

// A listener the pin does not match is refused at once, and nothing is
// written but the key.
func TestPairRefusesAnotherListener(t *testing.T) {
	_, server := pairingControl(t)
	dir := ownDir(t)
	conf := filepath.Join(dir, "agent.json")
	err := pair(context.Background(), pairing{Config: conf, URL: server.URL, Pin: strings.Repeat("ab", 32), Node: "pve", Token: "cpt_x"})
	if !errors.Is(err, errPin) {
		t.Fatalf("wrong pin: %v", err)
	}
	if _, err := os.Stat(conf); !os.IsNotExist(err) {
		t.Fatal("agent.json was written")
	}
}

// -pair never replaces a lab node's configuration.
func TestPairKeepsALabConfiguration(t *testing.T) {
	dir := ownDir(t)
	conf := writeFile(t, dir, "agent.json", `{"control":"https://10.200.0.3:8443","node":"pve1"}`)
	err := pair(context.Background(), pairing{Config: conf, URL: "https://127.0.0.1:1", Pin: strings.Repeat("ab", 32), Node: "pve", Token: "cpt_x"})
	if err == nil || !strings.Contains(err.Error(), "not a private site") {
		t.Fatalf("lab config: %v", err)
	}
}

// A refused token stops -pair with the listener's message.
func TestPairStopsOnARefusedToken(t *testing.T) {
	p, server := pairingControl(t)
	pin := p.Execute(context.Background(), "site_pair", carrel.D{}, member("alice", false))["ca_sha256"].(string)
	err := pair(context.Background(), pairing{Config: filepath.Join(ownDir(t), "agent.json"), URL: server.URL, Pin: pin, Node: "pve", Token: "cpt_unknown"})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("refused token: %v", err)
	}
}

// A key other users can read is refused, not bound to the site.
func TestPairRefusesAnExposedKey(t *testing.T) {
	dir := ownDir(t)
	key := filepath.Join(dir, "private-site.key")
	if _, err := pairKey(key); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := pairKey(key); err == nil {
		t.Fatal("a 0644 key was used")
	}
}

// A key that is a link is refused, and the directory must be the user's own
// and closed to writes by others (#1164).
func TestPairTrustsOnlyItsOwnDirectoryAndKey(t *testing.T) {
	dir := ownDir(t)
	if _, err := trustedDir(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := trustedDir(filepath.Join(dir, "made")); err != nil {
		t.Fatalf("a missing directory is made: %v", err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := trustedDir(dir); err == nil {
		t.Fatal("a directory others can write was trusted")
	}
	// A directory above that others can write, and that is not sticky,
	// could be renamed away under the configuration directory.
	if _, err := trustedDir(filepath.Join(dir, "made")); err == nil {
		t.Fatal("a directory under one others can write was trusted")
	}
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := trustedDir(filepath.Join(dir, "made")); err != nil {
		t.Fatalf("a sticky directory above was refused: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A link is followed once, and the real directory is checked and used.
	other := ownDir(t)
	link := filepath.Join(dir, "linked")
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if got, err := trustedDir(link); err != nil || got != mustReal(t, other) {
		t.Fatalf("a link to a trusted directory: %q %v", got, err)
	}
	if err := os.Chmod(other, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := trustedDir(link); err == nil {
		t.Fatal("a link to a directory others can write was trusted")
	}
	key := filepath.Join(dir, "private-site.key")
	if _, err := pairKey(key); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(dir, "elsewhere.key")
	if err := os.Rename(key, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, key); err != nil {
		t.Fatal(err)
	}
	if _, err := pairKey(key); err == nil {
		t.Fatal("a key behind a link was used")
	}
}

// A .. in the path is refused, since it would resolve lexically before the
// links are followed.
func TestTrustedDirRefusesDotDot(t *testing.T) {
	dir := ownDir(t)
	if _, err := trustedDir(dir + "/a/../b"); err == nil {
		t.Fatal("a path with .. was trusted")
	}
	if _, err := trustedDir(dir + "/../" + filepath.Base(dir)); err == nil {
		t.Fatal("a path with .. was trusted")
	}
}

// An ancestor of another non-root user is refused; root's and the user's own
// are kept. The owner is set in a fake FileInfo, so every case runs as any
// user and needs no chown.
func TestCheckDirAncestorOwners(t *testing.T) {
	const me = 1000
	for _, c := range []struct {
		owner uint32
		ok    bool
	}{{me, true}, {0, true}, {me + 1, false}} {
		info := fakeDir{st: syscall.Stat_t{Uid: c.owner}, mode: os.ModeDir | 0o755}
		if err := checkDir("/x", info, false, me); (err == nil) != c.ok {
			t.Fatalf("ancestor owned by %d: got %v, want ok=%v", c.owner, err, c.ok)
		}
	}
}

type fakeDir struct {
	st   syscall.Stat_t
	mode os.FileMode
}

func (f fakeDir) Name() string       { return "x" }
func (f fakeDir) Size() int64        { return 0 }
func (f fakeDir) Mode() os.FileMode  { return f.mode }
func (f fakeDir) ModTime() time.Time { return time.Time{} }
func (f fakeDir) IsDir() bool        { return f.mode.IsDir() }
func (f fakeDir) Sys() any           { return &f.st }

// pair refuses a -config with link/.. before filepath.Dir cleans it away.
func TestPairRefusesDotDotInConfig(t *testing.T) {
	dir := ownDir(t)
	if err := os.Mkdir(filepath.Join(dir, "link"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Bounded: without the refusal pair would retry the dead URL forever.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := pair(ctx, pairing{Config: dir + "/link/../agent.json", URL: "https://127.0.0.1:1", Pin: strings.Repeat("ab", 32), Node: "pve", Token: "cpt_x"})
	if err == nil || !strings.Contains(err.Error(), "must not contain ..") {
		t.Fatalf("a -config with .. was not refused: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("pair wrote files: %v", entries)
	}
}

// If the directory resolves elsewhere while pairing waited, finish writes
// nothing.
func TestPairFinishRefusesAMovedDirectory(t *testing.T) {
	base := ownDir(t)
	real := filepath.Join(base, "real")
	other := filepath.Join(base, "other")
	for _, d := range []string{real, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	p := pairing{Config: filepath.Join(mustReal(t, link), "agent.json"), Token: "cpt_x"}
	// Pairing saved real as the directory; real is now moved away and
	// replaced by a link to other.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(real, real+".gone"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, real); err != nil {
		t.Fatal(err)
	}
	err := p.finish(pairAnswer{Node: "n", Certificate: "c"}, []byte("ca"))
	if err == nil || !strings.Contains(err.Error(), "moved while pairing waited") {
		t.Fatalf("a moved directory was written to: %v", err)
	}
	if entries, _ := os.ReadDir(other); len(entries) != 0 {
		t.Fatalf("files were written to the new target: %v", entries)
	}
}

func mustReal(t *testing.T, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// ownDir is a test directory that pair trusts: a umask of 002 leaves a new
// one group-writable.
func ownDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
