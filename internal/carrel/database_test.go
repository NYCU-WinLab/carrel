package carrel

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// machine_create with database plans a Debian VM that installs PostgreSQL
// and checks 5432; the record names the credentials file, never a password.
func TestADatabaseIsAMachineThatInstallsPostgres(t *testing.T) {
	p, _ := fixture(t)
	r := member(p, "machine_create", D{"name": "db", "database": D{"name": "shop"}, "ssh_keys": []any{"ssh-ed25519 AAAA test"}, "dry_run": true})
	m := obj(r["machine"])
	if r["ok"] != true || m["kind"] != "vm" || !contains(arr(m["packages"]), "postgresql") {
		t.Fatalf("plan: %s", encoded(r))
	}
	db := obj(m["database"])
	if db["name"] != "shop" || db["port"] != 5432 || db["credentials"] != databaseCredentials {
		t.Fatalf("database: %s", encoded(m))
	}
	if !strings.Contains(string(encoded(m["health_checks"])), "5432") {
		t.Fatalf("checks: %s", encoded(m))
	}
	plain := member(p, "machine_create", D{"name": "db2", "database": D{}, "dry_run": true})
	if obj(obj(plain["machine"])["database"])["name"] != "app" {
		t.Fatalf("default name: %s", encoded(plain))
	}
	for _, bad := range []D{
		{"name": "c", "kind": "ct", "database": D{}},
		{"name": "c", "image": "ubuntu-24.04", "database": D{}},
		{"name": "c", "database": D{"name": "postgres"}},
		{"name": "c", "database": D{"name": "x; drop"}},
	} {
		bad["dry_run"] = true
		if f := failure(member(p, "machine_create", bad)); f["code"] != "invalid" {
			t.Fatalf("%v: %v", bad, f)
		}
	}
}

// The first-boot script, run against stand-ins for the Debian tools, writes
// the listen address, the hba rules and a 0600 credentials file; a second
// run keeps the first password.
func TestTheDatabaseSetupScript(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	conf := filepath.Join(dir, "etc", "postgresql", "17", "main")
	_ = os.MkdirAll(filepath.Join(conf, "conf.d"), 0o755)
	_ = os.MkdirAll(bin, 0o755)
	_ = os.WriteFile(filepath.Join(conf, "pg_hba.conf"), nil, 0o644)
	roles := filepath.Join(dir, "roles")
	stub := func(name, body string) {
		_ = os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	stub("hostname", "echo 10.200.1.13 fd00::1")
	stub("systemctl", "true")
	stub("chown", "true")
	stub("openssl", "echo 0123456789abcdef")
	stub("runuser", `shift 3; case "$*" in *"select 1"*) cat `+roles+` 2>/dev/null;; *"create role"*) echo 1 > `+roles+`;; esac`)
	stub("createdb", "true")
	creds := filepath.Join(dir, "database.env")
	script := strings.ReplaceAll(strings.ReplaceAll(databaseSetup, "/etc/postgresql", filepath.Join(dir, "etc", "postgresql")), databaseCredentials, creds)
	run := func() {
		cmd := exec.Command("sh", "-c", script, "carrel-database", "shop")
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	run()
	got, _ := os.ReadFile(creds)
	if string(got) != "DATABASE_URL=postgresql://shop:0123456789abcdef@10.200.1.13:5432/shop\n" {
		t.Fatalf("credentials: %q", got)
	}
	if st, _ := os.Stat(creds); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	listen, _ := os.ReadFile(filepath.Join(conf, "conf.d", "carrel.conf"))
	if !strings.Contains(string(listen), "listen_addresses = 'localhost,10.200.1.13'") {
		t.Fatalf("listen: %s", listen)
	}
	_ = os.WriteFile(creds, []byte("kept\n"), 0o600)
	run()
	if again, _ := os.ReadFile(creds); string(again) != "kept\n" {
		t.Fatalf("a second run changed the password: %q", again)
	}
}
