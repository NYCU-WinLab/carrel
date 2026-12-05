package carrel

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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
	stub("ip", "echo '1.1.1.1 via 10.200.1.1 dev eth0 src 10.200.1.13 uid 0'")
	stub("systemctl", "true")
	stub("chown", "true")
	stub("openssl", "echo 0123456789abcdef")
	stub("runuser", `shift 3; case "$*" in *"select 1"*) cat `+roles+` 2>/dev/null;; *"create role"*) echo 1 > `+roles+`;; esac`)
	stub("createdb", "true")
	// The guest's paths, under the test's directory: /home/user first, as
	// the test directory may itself be under a /home/user.
	home := filepath.Join(dir, "home")
	must(os.MkdirAll(home, 0o755))
	creds := filepath.Join(home, "database.env")
	script := strings.ReplaceAll(databaseSetup, "/home/user/", home+"/")
	script = strings.ReplaceAll(script, "/etc/postgresql", filepath.Join(dir, "etc", "postgresql"))
	guest := filepath.Join(dir, "guest.json")
	must(os.WriteFile(guest, []byte(`{"vmid": 10101, "token": "t"}`), 0o600))
	script = strings.ReplaceAll(script, "/etc/carrel/guest.json", guest)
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
	hba, _ := os.ReadFile(filepath.Join(conf, "pg_hba.conf"))
	if strings.Count(string(hba), "include_if_exists") != 1 {
		t.Fatalf("hba appended twice: %s", hba)
	}
	// A branch boots the same disk on another address: its own password
	// and URL, and none of the parent's certificate files.
	carrel := filepath.Join(dir, "etc", "postgresql", "carrel")
	must(os.MkdirAll(carrel, 0o755))
	must(os.WriteFile(filepath.Join(carrel, "hba.conf"), []byte("hostssl shop shop 10.200.1.10/32 cert\n"), 0o644))
	// The parent's client files, listed in its index, go; a member's own stays.
	clients := filepath.Join(home, ".postgresql", "carrel")
	must(os.MkdirAll(clients, 0o755))
	must(os.WriteFile(filepath.Join(clients, "index.json"), []byte(`["orders/app", "stock-db/read_only", "pending/app", "folder/app", "fifo/app", "../x/app"]`), 0o644))
	written := func(m, r string) string {
		base := filepath.Join(clients, m+"-"+r)
		return "DATABASE_URL='postgresql://" + r + "@10.200.1.10:5432/" + r + "?sslmode=verify-full&sslrootcert=" + clients + "/root.crt&sslcert=" + base + ".crt&sslkey=" + base + ".key'\n"
	}
	must(os.WriteFile(filepath.Join(home, "database-orders-app.env"), []byte(written("orders", "app")), 0o600))
	must(os.WriteFile(filepath.Join(home, "database-stock-db-read_only.env"), []byte(written("stock-db", "read_only")), 0o600))
	// A grant still waiting for its certificate: the member's own file stays.
	must(os.WriteFile(filepath.Join(home, "database-pending-app.env"), []byte(written("pending", "app")+"PGAPPNAME=mine\n"), 0o600))
	must(os.WriteFile(filepath.Join(home, "database-mine.env"), []byte(written("mine", "x")), 0o600))
	must(os.MkdirAll(filepath.Join(home, "database-folder-app.env"), 0o755))
	// A FIFO at an indexed path must not hang the setup.
	must(syscall.Mkfifo(filepath.Join(home, "database-fifo-app.env"), 0o600))
	stub("ip", "echo '1.1.1.1 via 10.200.1.1 dev eth0 src 10.200.1.14 uid 0'")
	stub("openssl", "echo fedcba9876543210")
	// A branch whose first run fails halfway, after carrel.conf has its new
	// address, still finishes as a branch on the next run.
	stub("systemctl", "exit 1")
	cmd := exec.Command("sh", "-c", script, "carrel-database", "shop")
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	if cmd.Run() == nil {
		t.Fatal("the failing run succeeded")
	}
	stub("systemctl", "true")
	stub("runuser", `shift 3; case "$*" in *"select 1"*) cat `+roles+` 2>/dev/null;; *"alter role"*) echo "$*" > `+roles+`.altered;; esac`)
	run()
	if got, _ := os.ReadFile(creds); string(got) != "DATABASE_URL=postgresql://shop:fedcba9876543210@10.200.1.14:5432/shop\n" {
		t.Fatalf("branch credentials: %q", got)
	}
	if _, err := os.Stat(filepath.Join(carrel, "hba.conf")); err == nil {
		t.Fatal("the parent's rules stayed")
	}
	for f, kept := range map[string]bool{"database-orders-app.env": false, "database-stock-db-read_only.env": false,
		"database-pending-app.env": true, "database-mine.env": true, "database-folder-app.env": true, "database-fifo-app.env": true} {
		if _, err := os.Stat(filepath.Join(home, f)); (err == nil) != kept {
			t.Fatalf("%s kept=%v: %v", f, kept, err)
		}
	}
	if altered, _ := os.ReadFile(roles + ".altered"); !strings.Contains(string(altered), "alter role shop password") {
		t.Fatalf("password not changed: %q", altered)
	}
	if _, err := os.Stat(filepath.Join(dir, "etc", "postgresql", "carrel-branch")); err == nil {
		t.Fatal("the branch note stayed")
	}
	// A machine listening on more addresses, its own among them, is no branch.
	must(os.WriteFile(filepath.Join(conf, "conf.d", "carrel.conf"), []byte("listen_addresses = 'localhost,10.64.0.10,10.200.1.14'\n"), 0o644))
	before, _ := os.ReadFile(creds)
	run()
	if got, _ := os.ReadFile(creds); string(got) != string(before) {
		t.Fatalf("extra listen address made a branch: %q", got)
	}
	// A member who rewrote listen_addresses still has the VMID: a copy of
	// that disk under another VMID is a branch too.
	must(os.WriteFile(filepath.Join(conf, "conf.d", "carrel.conf"), []byte("listen_addresses = '*'\n"), 0o644))
	must(os.WriteFile(guest, []byte(`{"vmid": 10102, "token": "t"}`), 0o600))
	stub("ip", "echo '1.1.1.1 via 10.200.1.1 dev eth0 src 10.200.1.15 uid 0'")
	stub("openssl", "echo 0011223344556677")
	run()
	if got, _ := os.ReadFile(creds); string(got) != "DATABASE_URL=postgresql://shop:0011223344556677@10.200.1.15:5432/shop\n" {
		t.Fatalf("branch of an edited config: %q", got)
	}
	// The same machine again keeps its password.
	run()
	if got, _ := os.ReadFile(creds); !strings.Contains(string(got), "0011223344556677") {
		t.Fatalf("a re-run changed the password: %q", got)
	}
	// A parent made before carrel-vmid, whose member edited both
	// carrel.conf and the credentials, looks like itself to the guest...
	must(os.Remove(filepath.Join(dir, "etc", "postgresql", "carrel-vmid")))
	edited := "DATABASE_URL=postgresql://shop:mine@db.example:5432/shop\n"
	must(os.WriteFile(creds, []byte(edited), 0o600))
	must(os.WriteFile(guest, []byte(`{"vmid": 10103, "token": "t"}`), 0o600))
	stub("openssl", "echo 8899aabbccddeeff")
	run()
	if got, _ := os.ReadFile(creds); string(got) != edited {
		t.Fatalf("no branch, yet: %q", got)
	}
	// ...so carrel names the parent on a branch's first boot (#1260).
	must(os.Remove(filepath.Join(dir, "etc", "postgresql", "carrel-vmid")))
	cmd = exec.Command("sh", "-c", script, "carrel-database", "shop", "10103")
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got, _ := os.ReadFile(creds); !strings.Contains(string(got), "8899aabbccddeeff") {
		t.Fatalf("branch named by carrel: %q", got)
	}
}

// The first boot of a branch of a database with a data disk (#1381): a clean
// machine that holds a copy of its parent's data disk. It mounts the copy,
// changes the role's password and writes its own credentials. It never makes
// a filesystem and never fills the disk itself.
func TestTheSetupOfADataDiskBranch(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	conf := filepath.Join(dir, "etc", "postgresql", "17", "main")
	data := filepath.Join(dir, "pgdata")
	home := filepath.Join(dir, "home")
	for _, d := range []string{bin, filepath.Join(conf, "conf.d"), filepath.Join(data, "17", "main"), filepath.Join(data, "lost+found"), home} {
		must(os.MkdirAll(d, 0o755))
	}
	must(os.WriteFile(filepath.Join(conf, "pg_hba.conf"), nil, 0o644))
	must(os.WriteFile(filepath.Join(dir, "fstab"), nil, 0o644))
	calls := filepath.Join(dir, "calls")
	stub := func(name, body string) {
		must(os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	}
	note := func(name string) { stub(name, "echo "+name+" \"$@\" >> "+calls) }
	stub("ip", "echo '1.1.1.1 via 10.200.1.1 dev eth0 src 10.200.1.14 uid 0'")
	stub("openssl", "echo fedcba9876543210")
	stub("mountpoint", "exit 1")
	// An empty second disk is there: a setup that looked for one would format it.
	stub("lsblk", `case "$*" in *NAME,TYPE*) echo "/dev/sdc disk";; *) echo sdc;; esac`)
	stub("createdb", "true")
	// The copy's marker: mount puts it where the script looks, when the test says the copy has one.
	marker := filepath.Join(dir, "has-marker")
	stub("mount", "echo mount \"$@\" >> "+calls+"; if [ -e "+marker+" ] && [ \"$#\" = 2 ]; then touch \"$2/.carrel-pgdata\"; fi")
	stub("umount", "rm -f \"$1/.carrel-pgdata\"")
	stub("stat", "echo 999:999")
	stub("id", "echo 105")
	for _, name := range []string{"systemctl", "chown", "mkfs.ext4", "cp"} {
		note(name)
	}
	// The parent's role is in the copied data: the branch changes its password.
	stub("runuser", `shift 3; case "$*" in *"select 1"*) echo 1;; *"create role"*) echo create >> `+calls+`;; *"alter role"*) echo "$*" >> `+calls+`;; esac`)
	script := strings.ReplaceAll(databaseSetup, "/home/user/", home+"/")
	script = strings.ReplaceAll(script, "/etc/postgresql", filepath.Join(dir, "etc", "postgresql"))
	script = strings.ReplaceAll(script, "/etc/carrel/guest.json", filepath.Join(dir, "guest.json"))
	script = strings.ReplaceAll(script, "/etc/fstab", filepath.Join(dir, "fstab"))
	script = strings.ReplaceAll(script, "/var/lib/postgresql", data)
	must(os.WriteFile(filepath.Join(dir, "guest.json"), []byte(`{"vmid": 10102, "token": "t"}`), 0o600))
	creds := filepath.Join(home, "database.env")
	run := func() (string, error) {
		_ = os.Remove(calls)
		cmd := exec.Command("sh", "-c", script, "carrel-database", "shop", "10101", "data")
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		log, _ := os.ReadFile(calls)
		return string(out) + string(log), err
	}
	refused := func(why, message string) {
		t.Helper()
		out, err := run()
		if err == nil || !strings.Contains(out, message) {
			t.Fatalf("%s: %v: %s", why, err, out)
		}
		for _, never := range []string{"mkfs.ext4", "cp -a", "create", "alter role"} {
			if strings.Contains(out, never) {
				t.Fatalf("%s: the setup ran %q: %s", why, never, out)
			}
		}
		if _, err := os.Stat(creds); err == nil {
			t.Fatalf("%s: credentials were written", why)
		}
	}
	// No labelled filesystem: the copy is missing. An empty disk is never formatted.
	stub("blkid", "true")
	refused("no copy", "this branch has no copy of its parent's data disk")
	// A labelled filesystem the parent never filled: nothing is copied onto it.
	stub("blkid", "echo /dev/sdb")
	refused("empty copy", "the copy of the parent's data disk holds no database")
	// The parent's data is for another PostgreSQL version than this machine installed.
	must(os.WriteFile(marker, nil, 0o644))
	refused("another version", "the parent's data is not for PostgreSQL 17")
	// The copy as it should be, written by another numeric owner.
	must(os.WriteFile(filepath.Join(data, "17", "main", "PG_VERSION"), []byte("17\n"), 0o644))
	out, err := run()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, never := range []string{"mkfs.ext4", "cp -a", "create"} {
		if strings.Contains(out, never) {
			t.Fatalf("the branch setup ran %q: %s", never, out)
		}
	}
	if !strings.Contains(out, "alter role shop password") {
		t.Fatalf("the parent's password stayed: %s", out)
	}
	if !strings.Contains(out, "chown -R postgres:postgres "+filepath.Join(data, "17")) || strings.Contains(out, "lost+found") {
		t.Fatalf("the copy keeps another owner, or lost+found changed hands: %s", out)
	}
	if got, _ := os.ReadFile(creds); string(got) != "DATABASE_URL=postgresql://shop:fedcba9876543210@10.200.1.14:5432/shop\n" {
		t.Fatalf("credentials: %q", got)
	}
	if fstab, _ := os.ReadFile(filepath.Join(dir, "fstab")); !strings.Contains(string(fstab), "LABEL=carrel-pgdata "+data+" ext4 defaults,nofail") {
		t.Fatalf("fstab: %q", fstab)
	}
	// The same owner as this machine's postgres user: nothing is rewritten.
	must(os.Remove(creds))
	stub("stat", "echo 105:105")
	if out, err = run(); err != nil || strings.Contains(out, "chown -R") {
		t.Fatalf("an unneeded chown -R: %v: %s", err, out)
	}
}

// A branch's first-boot step names its parent's VMID; a database does not.
func TestABranchSetupNamesItsParent(t *testing.T) {
	parent := D{"vmid": 10101, "image": "debian-13", "disk_gb": 20, "database": D{"name": "shop"}, "allocation_id": "a", "node": "n", "name": "db"}
	m := withDatabase(D{"kind": "vm", "image": "debian-13"}, D{"database": D{}}, parent)
	if step := arr(arr(m["runcmd"])[0]); len(step) != 6 || step[5] != "10101" {
		t.Fatalf("branch step: %v", step)
	}
	m = withDatabase(D{"kind": "vm", "image": "debian-13"}, D{"database": D{"name": "shop"}}, nil)
	if step := arr(arr(m["runcmd"])[0]); len(step) != 7 || step[5] != "" || step[6] != "data" {
		t.Fatalf("database step: %v", step)
	}
}

// A new database gets a data disk of its own, counted in quota; its setup
// mounts it before Postgres restarts. A branch of a database without one has
// none either.
func TestADatabaseKeepsItsDataOnADataDisk(t *testing.T) {
	m := withDatabase(D{"kind": "vm", "image": "debian-13", "disk_gb": 10}, D{"database": D{}}, nil)
	if m["data_disk_gb"] != 20 || obj(m["database"])["data_disk"] != true || diskGB(m) != 30 {
		t.Fatalf("default data disk: %s", encoded(m))
	}
	if delta := machineDelta(m); num(delta["disk_gb"]) != 30 {
		t.Fatalf("quota delta: %v", delta)
	}
	m = withDatabase(D{"kind": "vm", "image": "debian-13", "disk_gb": 10}, D{"database": D{"data_disk_gb": 50}}, nil)
	if m["data_disk_gb"] != 50 || diskGB(m) != 60 {
		t.Fatalf("data disk size: %s", encoded(m))
	}
	for _, size := range []int{4, 1001} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("data_disk_gb %d was accepted", size)
				}
			}()
			withDatabase(D{"kind": "vm", "image": "debian-13"}, D{"database": D{"data_disk_gb": size}}, nil)
		}()
	}
	// The clusters are stopped by name before their files move: stopping
	// postgresql.service alone returns while a cluster still shuts down.
	stop, move := strings.Index(databaseSetup, "systemctl stop postgresql 'postgresql@*.service'"), strings.Index(databaseSetup, "cp -a /var/lib/postgresql/.")
	if stop < 0 || move < 0 || stop > move || strings.Contains(databaseSetup, "systemctl stop postgresql\n") {
		t.Fatalf("the setup must stop the clusters by name before it copies them")
	}
	mount, restart := strings.Index(databaseSetup, "mount /var/lib/postgresql"), strings.Index(databaseSetup, "systemctl restart postgresql")
	if mount < 0 || restart < 0 || mount > restart || !strings.Contains(databaseSetup, "LABEL=carrel-pgdata /var/lib/postgresql ext4 defaults,nofail") {
		t.Fatalf("the setup must mount the data disk by label before it restarts Postgres")
	}
	m = withDatabase(D{"kind": "vm", "image": "debian-13"}, D{"database": D{}}, D{"vmid": 1, "image": "debian-13", "disk_gb": 20, "database": D{"name": "shop"}})
	if m["data_disk_gb"] != nil || obj(m["database"])["data_disk"] != nil {
		t.Fatalf("a branch has no data disk of its own: %s", encoded(m))
	}
}

// machine_get and machine_list show the size of a database's data disk next
// to disk_gb, so the member can see where the quota's extra GiB went.
func TestMachineSummaryShowsTheDataDiskSize(t *testing.T) {
	m := D{"name": "db", "disk_gb": 10, "data_disk_gb": 5, "database": D{"data_disk": true}}
	r := machineSummary(m)
	if r["disk_gb"] != 10 || r["data_disk_gb"] != 5 {
		t.Fatalf("summary: %s", encoded(r))
	}
	if _, ok := machineSummary(D{"name": "plain", "disk_gb": 10})["data_disk_gb"]; ok {
		t.Fatal("a machine without a data disk shows no data_disk_gb")
	}
}
