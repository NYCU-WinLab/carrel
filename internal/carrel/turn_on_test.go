package carrel

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each feature that is off says which handbook row turns it on, and that
// row is in the handbook's table (#1254).
func TestOffFeaturesNameTheHandbookRow(t *testing.T) {
	p, _, _ := originFixture(t)
	p.Config.ServiceHosts, p.Config.IPv6Prefix, p.Config.SSHUserCA = nil, "", ""
	e := p.execution(context.Background())
	catalog, _ := e.Dispatch("catalog_get", D{}, person("alice", false))
	siteFeatures := obj(dicts(catalog["sites"])[0]["features"])
	for _, name := range []string{"services", "ipv6", "machine_freeze"} {
		f := obj(siteFeatures[name])
		if f["available"] != false || !strings.HasPrefix(str(f["turn_on"]), "Operator handbook, Turn a feature on: ") {
			t.Fatalf("%s: %v", name, f)
		}
	}
	// A feature no setting switches names no row.
	if f := obj(siteFeatures["machine_migrate"]); f["available"] == false && f["turn_on"] != nil {
		t.Fatalf("machine_migrate: %v", f)
	}
	cp := obj(catalog["control_plane"])
	for _, name := range []string{"backup_host", "netbox", "ssh_user_ca", "alumni_schedule"} {
		m := obj(cp[name])
		if m["available"] != false || str(m["reason"]) == "" || str(m["turn_on"]) == "" {
			t.Fatalf("%s: %v", name, m)
		}
	}
	p.Config.SSHUserCA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDv9SiZpNZnpG9+nSusPX2+8QBnEMYOiWV8cXl1isl+X"
	if m := obj(p.controlPlane()["ssh_user_ca"]); m["available"] != true || m["turn_on"] != nil {
		t.Fatalf("ssh_user_ca on: %v", m)
	}

	handbook, err := os.ReadFile(filepath.Join("..", "..", "docs", "operator-handbook.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, table, _ := strings.Cut(string(handbook), "\n## Turn a feature on\n")
	table, _, _ = strings.Cut(table, "\n## ")
	rows := []string{}
	for _, f := range features {
		if f.row != "" {
			rows = append(rows, f.row)
		}
	}
	for _, m := range modules {
		rows = append(rows, m.row)
	}
	if len(rows) < 13 {
		t.Fatalf("rows: %v", rows)
	}
	for _, row := range rows {
		if !strings.Contains(table, "\n| "+row+" |") {
			t.Errorf("the handbook's Turn a feature on table has no row %q", row)
		}
	}
}

// The backup host counts once a Host section naming carrel-backup has a
// HostName, written by configure-nodes.py or by hand.
func TestBackupHostFromSSHConfig(t *testing.T) {
	cases := map[string]bool{
		"Host carrel-backup\n  HostName 10.0.0.9\n":                             true,
		"Host a carrel-backup\n  HostName=10.0.0.9\n":                           true,
		"Host carrel-backup\n  HostKeyAlias carrel-backup\nHost x\n HostName y": false,
		"Host carrel-backup-old\n  HostName 10.0.0.9\n":                         false,
		"# Host carrel-backup\n#  HostName 10.0.0.9\n":                          false,
		"Host carrel-backup\nMatch all\n  HostName 10.0.0.9\n":                  false,
	}
	for text, want := range cases {
		if got := sshHostHasName(bufio.NewScanner(strings.NewReader(text)), "carrel-backup"); got != want {
			t.Errorf("%q: got %v", text, got)
		}
	}
	p, _, _ := originFixture(t)
	path := filepath.Join(t.TempDir(), "ssh_config")
	p.Backend = &RoutedBackend{SSH: &SSHBackend{Config: path}}
	if p.backupHostProblem() == "" {
		t.Fatal("no file counted as a backup host")
	}
	os.WriteFile(path, []byte("Host carrel-backup\n  HostName 10.0.0.9\n"), 0o600)
	if r := p.backupHostProblem(); r != "" {
		t.Fatal(r)
	}
}
