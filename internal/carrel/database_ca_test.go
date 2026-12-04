package carrel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// withDatabaseCA gives p a database CA of its own.
func withDatabaseCA(t *testing.T, p *Platform) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "db")
	must(os.MkdirAll(dir, 0o700))
	p.Config.DatabaseCACertFile, p.Config.DatabaseCAKeyFile = privateCAFiles(t, dir)
}

func parseCert(t *testing.T, text string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		t.Fatalf("no certificate: %q", text)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	must(err)
	return c
}

// databaseFixture: a database machine "db" (10.200.1.20) and a client VM
// "app" (10.200.1.10) in tenant 1, and a database CA.
func databaseFixture(t *testing.T) (*Platform, *Execution) {
	p, _ := fixture(t)
	withDatabaseCA(t, p)
	seedMachine(p, "app", 10100)
	db := seedMachine(p, "db", 10101)
	db["ip"], db["database"] = "10.200.1.20", D{"engine": "postgresql", "name": "shop", "user": "shop", "port": 5432, "credentials": databaseCredentials, "certificates": true}
	p.Store.Put("machines", 10101, 1, db)
	return p, p.execution(context.Background())
}

// A grant lets the client VM in as the role: the database learns the rule,
// the client gets a 24-hour client certificate for the key it sent, and the
// database a server certificate for its address, both from the CA.
func TestADatabaseGrantIssuesCertificates(t *testing.T) {
	p, e := databaseFixture(t)
	r := member(p, "database_access", D{"machine": "db", "grant": []any{D{"machine": "app"}}})
	if r["ok"] != true || len(arr(r["access"])) != 1 || obj(arr(r["access"])[0])["role"] != "shop" {
		t.Fatalf("grant: %s", encoded(r))
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	db, app := p.Store.Get("machines", "10101"), p.Store.Get("machines", "10100")
	server := e.databaseReport(db, D{"database_csrs": D{"server": testCSR(t, key)}})
	rules := arr(obj(server["database"])["rules"])
	if len(rules) != 1 || obj(rules[0])["ip"] != "10.200.1.10" || obj(rules[0])["role"] != "shop" || server["database_ca"] == nil {
		t.Fatalf("server: %s", encoded(server))
	}
	pool := x509.NewCertPool()
	pool.AddCert(parseCert(t, str(server["database_ca"])))
	sc := parseCert(t, str(obj(server["database"])["cert"]))
	if _, err := sc.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil || len(sc.IPAddresses) != 1 || !sc.IPAddresses[0].Equal(net.ParseIP("10.200.1.20")) {
		t.Fatalf("server certificate: %v %v", err, sc.IPAddresses)
	}
	client := e.databaseReport(app, D{"database_csrs": D{"clients": D{"db/shop": testCSR(t, key)}}})
	entries := arr(client["database_clients"])
	if len(entries) != 1 || obj(entries[0])["host"] != "10.200.1.20" || obj(entries[0])["database"] != "shop" {
		t.Fatalf("client: %s", encoded(client))
	}
	cc := parseCert(t, str(obj(entries[0])["cert"]))
	if _, err := cc.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil || cc.Subject.CommonName != "shop" {
		t.Fatalf("client certificate: %v %s", err, cc.Subject)
	}
	if life := cc.NotAfter.Sub(time.Now()); life > databaseClientLifetime || life < databaseClientLifetime-time.Minute {
		t.Fatalf("lifetime %v", life)
	}
	// Without a request, nothing is signed.
	if c := obj(arr(e.databaseReport(app, D{})["database_clients"])[0]); c["cert"] != nil {
		t.Fatalf("signed unasked: %s", encoded(c))
	}
	// Another machine of the tenant gets nothing.
	other := seedMachine(p, "other", 10102)
	if out := e.databaseReport(other, D{"database_csrs": D{"clients": D{"db/shop": testCSR(t, key)}}}); out["database_clients"] != nil {
		t.Fatalf("other: %s", encoded(out))
	}
	// A revoke drops the rule and the client's entry.
	member(p, "database_access", D{"machine": "db", "revoke": []any{D{"machine": "app"}}})
	db, app = p.Store.Get("machines", "10101"), p.Store.Get("machines", "10100")
	if rules := arr(obj(e.databaseReport(db, D{})["database"])["rules"]); len(rules) != 0 {
		t.Fatalf("revoked rule: %v", rules)
	}
	if out := e.databaseReport(app, D{}); out["database_clients"] != nil {
		t.Fatalf("revoked client: %s", encoded(out))
	}
}

// A grant names the machine by its allocation: a later machine on the VMID
// is not let in, and a suspended tenant gets nothing signed.
func TestADatabaseGrantFollowsTheMachine(t *testing.T) {
	p, e := databaseFixture(t)
	member(p, "database_access", D{"machine": "db", "grant": []any{D{"machine": "app", "role": "reader"}}})
	app := p.Store.Get("machines", "10100")
	app["allocation_id"] = "a-later-machine"
	p.Store.Put("machines", 10100, 1, app)
	db := p.Store.Get("machines", "10101")
	if rules := arr(obj(e.databaseReport(db, D{})["database"])["rules"]); len(rules) != 0 {
		t.Fatalf("reused VMID: %v", rules)
	}
	if out := e.databaseReport(app, D{}); out["database_clients"] != nil {
		t.Fatalf("reused VMID client: %s", encoded(out))
	}
	p.Store.Exec("UPDATE tenants SET status='suspended' WHERE n=1")
	if out := e.databaseReport(db, D{}); out != nil {
		t.Fatalf("suspended: %s", encoded(out))
	}
}

// Refusals: not a database, a bad or reserved role, a CT, no CA.
func TestDatabaseAccessRefusals(t *testing.T) {
	p, _ := databaseFixture(t)
	for _, a := range []D{
		{"machine": "app"},
		{"machine": "db", "grant": []any{D{"machine": "app", "role": "postgres"}}},
		{"machine": "db", "grant": []any{D{"machine": "app", "role": "Bad"}}},
		{"machine": "db", "grant": []any{D{"machine": "app", "role": "all"}}},
		{"machine": "db", "grant": []any{D{"machine": "app", "role": "pg_monitor"}}},
	} {
		if f := failure(member(p, "database_access", a)); f["code"] != "invalid" {
			t.Fatalf("%v: %v", a, f)
		}
	}
	q, _ := fixture(t)
	db := seedMachine(q, "db", 10101)
	db["database"] = D{"name": "shop", "user": "shop", "port": 5432, "certificates": true}
	q.Store.Put("machines", 10101, 1, db)
	if f := failure(member(q, "database_access", D{"machine": "db"})); f["code"] != "unsupported" {
		t.Fatalf("no CA: %v", f)
	}
}

// The CA signs only a request whose signature checks, and only the key.
func TestTheDatabaseCASignsOnlyAValidRequest(t *testing.T) {
	p, _ := databaseFixture(t)
	ca := p.databaseCA()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr := testCSR(t, key)
	block, _ := pem.Decode([]byte(csr))
	block.Bytes[len(block.Bytes)-3] ^= 0xff
	if _, err := ca.databaseCert(string(pem.EncodeToMemory(block)), "shop", nil, time.Now()); err == nil {
		t.Fatal("a tampered request was signed")
	}
	if _, err := ca.databaseCert("junk", "shop", nil, time.Now()); err == nil {
		t.Fatal("junk was signed")
	}
	if _, err := ca.databaseCert(csr, "Shop; drop", nil, time.Now()); err == nil || !strings.Contains(err.Error(), "role") {
		t.Fatalf("bad role: %v", err)
	}
}

// The database CA must be a CA of its own.
func TestTheDatabaseCAIsItsOwn(t *testing.T) {
	dir := t.TempDir()
	cert, key := privateCAFiles(t, dir)
	c := Config{DatabaseCACertFile: cert, DatabaseCAKeyFile: key, PrivateSiteCACertFile: cert, PrivateSiteCAKeyFile: key}
	if err := c.validateDatabaseCA(); err == nil {
		t.Fatal("the private site CA was taken as the database CA")
	}
	if err := (Config{DatabaseCACertFile: cert}).validateDatabaseCA(); err == nil {
		t.Fatal("a certificate without its key")
	}
}

// A database from before certificates has no rules file to write: refused.
func TestAnOlderDatabaseIsRefused(t *testing.T) {
	p, _ := databaseFixture(t)
	db := p.Store.Get("machines", "10101")
	delete(obj(db["database"]), "certificates")
	p.Store.Put("machines", 10101, 1, db)
	if f := failure(member(p, "database_access", D{"machine": "db", "grant": []any{D{"machine": "app"}}})); f["code"] != "invalid" || !strings.Contains(str(f["message"]), "password") {
		t.Fatalf("older database: %v", f)
	}
}

// Answers stay under what the guest reads: a machine holds at most 40
// grants over every database, and 1 answer signs at most 8 certificates.
func TestDatabaseAnswersStaySmall(t *testing.T) {
	p, e := databaseFixture(t)
	db2 := seedMachine(p, "db2", 10102)
	db2["ip"], db2["database"] = "10.200.1.21", D{"name": "shop", "user": "shop", "port": 5432, "certificates": true}
	p.Store.Put("machines", 10102, 1, db2)
	grants := func(from, to int) []any {
		out := []any{}
		for i := from; i < to; i++ {
			out = append(out, D{"machine": "app", "role": "r" + strconv.Itoa(i)})
		}
		return out
	}
	for i := 0; i < 40; i += 20 {
		target := "db"
		if i >= 20 {
			target = "db2"
		}
		if r := member(p, "database_access", D{"machine": target, "grant": grants(i, i+20)}); r["ok"] != true {
			t.Fatalf("grant %d: %s", i, encoded(r))
		}
	}
	if f := failure(member(p, "database_access", D{"machine": "db", "grant": grants(40, 41)})); f["code"] != "invalid" {
		t.Fatalf("41st grant: %v", f)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrs := D{}
	for _, d := range []string{"db", "db2"} {
		for i := 0; i < 40; i++ {
			csrs[d+"/r"+strconv.Itoa(i)] = testCSR(t, key)
		}
	}
	app := p.Store.Get("machines", "10100")
	out := e.databaseReport(app, D{"database_csrs": D{"clients": csrs}})
	signed := 0
	for _, c := range arr(out["database_clients"]) {
		if obj(c)["cert"] != nil {
			signed++
		}
	}
	if raw, _ := json.Marshal(out); len(arr(out["database_clients"])) != 40 || signed != maxDatabaseSigned || len(raw) > 32<<10 {
		t.Fatalf("%d entries, %d signed, %d bytes", len(arr(out["database_clients"])), signed, len(raw))
	}
}

// A grant for a machine that is gone is dropped on the next change, and a
// new machine on the VMID can be let in again.
func TestADatabaseGrantForAGoneMachineIsDropped(t *testing.T) {
	p, e := databaseFixture(t)
	member(p, "database_access", D{"machine": "db", "grant": []any{D{"machine": "app"}}})
	app := p.Store.Get("machines", "10100")
	app["allocation_id"] = "a-later-machine"
	p.Store.Put("machines", 10100, 1, app)
	r := member(p, "database_access", D{"machine": "db", "grant": []any{D{"machine": "app"}}})
	if access := arr(r["access"]); len(access) != 1 {
		t.Fatalf("regrant: %s", encoded(r))
	}
	db := p.Store.Get("machines", "10101")
	if rules := arr(obj(e.databaseReport(db, D{})["database"])["rules"]); len(rules) != 1 {
		t.Fatalf("rules after regrant: %v", rules)
	}
}

// A client VM whose reporter predates certificates is refused (#1258): its
// last report does not say it asks for them. One that says so, or that has
// not reported yet, is let in.
func TestADatabaseGrantNeedsAReporterThatAsksForCertificates(t *testing.T) {
	p, e := databaseFixture(t)
	report := D{"vmid": 10100, "token": "test-token", "boot_id": "00000000-0000-0000-0000-000000000001", "initialization_status": "complete", "application_status": "not_checked"}
	e.GuestReport(report, "10.200.1.10")
	r := member(p, "database_access", D{"machine": "db", "grant": []any{D{"machine": "app"}}})
	if r["ok"] != false || !strings.Contains(str(obj(r["error"])["message"]), "predates database certificates") {
		t.Fatalf("old reporter: %s", encoded(r))
	}
	e.GuestReport(merge(report, D{"features": []any{"database_certificates"}}), "10.200.1.10")
	if r := member(p, "database_access", D{"machine": "db", "grant": []any{D{"machine": "app"}}}); r["ok"] != true {
		t.Fatalf("current reporter: %s", encoded(r))
	}
	// Not reported yet: a machine made now runs the current reporter.
	seedMachine(p, "fresh", 10103)
	if r := member(p, "database_access", D{"machine": "db", "grant": []any{D{"machine": "fresh"}}}); r["ok"] != true {
		t.Fatalf("fresh machine: %s", encoded(r))
	}
}
