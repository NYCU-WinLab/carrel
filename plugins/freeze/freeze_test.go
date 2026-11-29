package freeze

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NYCU-WinLab/carrel/internal/pluginpb"
)

const token = "PVEAPIToken=root@pam!carrel-freeze=secret"

// pbsStore is the backup storage of most tests, as the cluster configures it.
var pbsStore = map[string]any{"storage": "pbs", "type": "pbs", "content": "backup", "shared": 1}

// fakePVE answers the version and the token's permissions by path, on a
// node with a PBS storage.
func fakePVE(privs map[string][]string) http.HandlerFunc {
	return fakeCluster(privs, []map[string]any{pbsStore}, 1)
}

// allPrivs are the privileges a freeze to storage needs.
func allPrivs(storage string) map[string][]string {
	sdn := []string{"SDN.Use"}
	return map[string][]string{"/vms": {"VM.Audit", "VM.Backup", "VM.Allocate", "VM.Config.Options"},
		"/storage/" + storage: {"Datastore.Audit", "Datastore.AllocateSpace", "Datastore.Allocate"},
		"/storage/tank":       {"Datastore.AllocateSpace"}, "/nodes/pve": {"Sys.Audit"}, "/sdn/zones/tenants": sdn, "/sdn/zones/private": sdn}
}

// statusLine answers as PVE refuses a request: the reason is in the status line.
func statusLine(w http.ResponseWriter, status int, reason string) {
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	body := `{"data":null}`
	fmt.Fprintf(buf, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, reason, len(body), body)
	_ = buf.Flush()
}

// storeConfig answers GET /storage/{storage} from these storages; nil
// stores make PVE fail, and a name it does not have is refused as PVE does.
func storeConfig(w http.ResponseWriter, name string, stores []map[string]any) {
	if stores == nil {
		http.Error(w, "storage error", 500)
		return
	}
	for _, st := range stores {
		if st["storage"] == name {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": st})
			return
		}
	}
	statusLine(w, 500, "storage '"+name+"' does not exist")
}

// fakeCluster is fakePVE with these storages in the cluster and this many
// nodes. Nil stores make the storage configuration fail.
func fakeCluster(privs map[string][]string, stores []map[string]any, nodes int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != token {
			http.Error(w, "authentication failure", http.StatusUnauthorized)
			return
		}
		reply := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }
		switch r.URL.Path {
		case "/api2/json/version":
			reply(map[string]any{"version": "9.2"})
		case "/api2/json/access/permissions":
			path := r.URL.Query().Get("path")
			held := map[string]int{}
			for _, p := range privs[path] {
				held[p] = 1
			}
			reply(map[string]any{path: held})
		case "/api2/json/nodes":
			list := []map[string]any{}
			for i := 0; i < nodes; i++ {
				list = append(list, map[string]any{"node": fmt.Sprint("pve", i)})
			}
			reply(list)
		default:
			if name, ok := strings.CutPrefix(r.URL.Path, "/api2/json/nodes/pve/storage/"); ok {
				// The node lists a storage's backups as that storage says.
				name = strings.TrimSuffix(name, "/content")
				for _, st := range stores {
					if st["storage"] != name {
						continue
					}
					switch st["lists"] {
					case "late":
						select {
						case <-r.Context().Done():
						case <-time.After(5 * time.Second):
						}
					case "never":
						http.Error(w, "storage error", 500)
						return
					}
				}
				reply([]map[string]any{})
				return
			}
			if name, ok := strings.CutPrefix(r.URL.Path, "/api2/json/storage/"); ok {
				storeConfig(w, name, stores)
				return
			}
			http.NotFound(w, r)
		}
	}
}

// fixture is a server of a site with this storage and these privileges.
func fixture(t *testing.T, storage string, privs map[string][]string) *server {
	t.Helper()
	return fixtureWith(t, storage, fakePVE(privs))
}

func fixtureWith(t *testing.T, storage string, h http.HandlerFunc) *server {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STATE_DIRECTORY", state)
	t.Setenv("CARREL_PVE_URL", ts.URL)
	t.Setenv("CARREL_PVE_TOKEN", token)
	t.Setenv("CARREL_PVE_NODE", "pve")
	t.Setenv("CARREL_PVE_CA", ca)
	t.Setenv("CARREL_BACKUP_STORAGE", storage)
	t.Setenv("CARREL_GUEST_STORAGE", "tank")
	t.Setenv("CARREL_SITE", "b09")
	return newServer()
}

func probe(t *testing.T, s *server) *pluginpb.ProbeResponse {
	t.Helper()
	p, err := s.Probe(context.Background(), &pluginpb.ProbeRequest{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDescribeListsTheOperations(t *testing.T) {
	d := Describe()
	if d.Name != "freeze" {
		t.Fatalf("name %q", d.Name)
	}
	got := map[string]*pluginpb.OperationType{}
	for _, op := range d.Operations {
		got[op.Name] = op
		if !op.Member {
			// The admin operations have no machine and no object.
			if op.ObjectKind != "" || op.Toolset != "" {
				t.Errorf("admin operation %s: %+v", op.Name, op)
			}
		} else if !op.Member || op.Toolset != "machines" || op.ObjectKind != "frozen" {
			t.Errorf("operation %s: %+v", op.Name, op)
		}
		var schema map[string]any
		if json.Unmarshal([]byte(op.ParamsSchema), &schema) != nil {
			t.Errorf("operation %s: schema is not JSON", op.Name)
		}
	}
	if len(got) != 4 || got["freeze"] == nil || got["thaw"] == nil || got["frozen-delete"] == nil || got["backup-sweep"] == nil {
		t.Fatalf("operations: %v", got)
	}
	if len(d.Objects) != 1 || !d.Objects[0].Gone || d.Objects[0].Name != "frozen" {
		t.Fatalf("objects: %v", d.Objects)
	}
}

// Describe repeats the descriptions of the tools in the live contract.
func TestDescribeMatchesTheContract(t *testing.T) {
	raw, err := os.ReadFile("../../internal/carrel/contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Tools []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	for _, op := range Describe().Operations {
		if !op.Member {
			continue
		}
		i := slices.IndexFunc(c.Tools, func(x struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}) bool {
			return x.Name == "machine_"+op.Name
		})
		if i < 0 || c.Tools[i].Description != op.Description {
			t.Errorf("operation %s differs from the contract", op.Name)
		}
	}
}

func TestProbeWithNoBackupStorageIsUnsupported(t *testing.T) {
	p := probe(t, fixture(t, "", nil))
	if p.Supported || p.Reason != "The site has no backup storage (backup_storage) to freeze machines to" {
		t.Fatalf("probe: %+v", p)
	}
}

func TestProbeNeedsThePrivilegesOnTheStorage(t *testing.T) {
	vms := []string{"VM.Audit", "VM.Backup", "VM.Allocate", "VM.Config.Options"}
	sdn := []string{"SDN.Use"}
	all := map[string][]string{"/vms": vms, "/storage/pbs": {"Datastore.Audit", "Datastore.AllocateSpace", "Datastore.Allocate"},
		"/storage/tank": {"Datastore.AllocateSpace"}, "/nodes/pve": {"Sys.Audit"}, "/sdn/zones/tenants": sdn, "/sdn/zones/private": sdn}
	if p := probe(t, fixture(t, "pbs", all)); !p.Supported {
		t.Fatalf("probe: %+v", p)
	}
	short := map[string][]string{"/vms": vms, "/storage/pbs": {"Datastore.Audit", "Datastore.Allocate"}, "/storage/tank": all["/storage/tank"], "/nodes/pve": {"Sys.Audit"},
		"/sdn/zones/tenants": sdn, "/sdn/zones/private": sdn}
	p := probe(t, fixture(t, "pbs", short))
	if p.Supported || p.Reason != "the token lacks Datastore.AllocateSpace on /storage/pbs" {
		t.Fatalf("probe: %+v", p)
	}
	// Without Sys.Audit the token sees only its own tasks, not the starts of others.
	noAudit := map[string][]string{"/vms": vms, "/storage/pbs": all["/storage/pbs"], "/storage/tank": all["/storage/tank"], "/sdn/zones/tenants": sdn, "/sdn/zones/private": sdn}
	if p := probe(t, fixture(t, "pbs", noAudit)); p.Supported || p.Reason != "the token lacks Sys.Audit on /nodes/pve" {
		t.Fatalf("probe: %+v", p)
	}
	// A thaw restores the disks to the guest storage.
	noGuest := map[string][]string{"/vms": vms, "/storage/pbs": all["/storage/pbs"], "/nodes/pve": {"Sys.Audit"}, "/sdn/zones/tenants": sdn, "/sdn/zones/private": sdn}
	if p := probe(t, fixture(t, "pbs", noGuest)); p.Supported || p.Reason != "the token lacks Datastore.AllocateSpace on /storage/tank" {
		t.Fatalf("probe: %+v", p)
	}
	// A thaw restores the NICs to their networks: PVE checks SDN.Use there.
	noSDN := map[string][]string{"/vms": vms, "/storage/pbs": all["/storage/pbs"], "/storage/tank": all["/storage/tank"], "/nodes/pve": {"Sys.Audit"}, "/sdn/zones/tenants": sdn}
	if p := probe(t, fixture(t, "pbs", noSDN)); p.Supported || p.Reason != "the token lacks SDN.Use on /sdn/zones/private" {
		t.Fatalf("probe: %+v", p)
	}
}

func TestProbeWithNoGuestStorageIsUnsupported(t *testing.T) {
	s := fixture(t, "pbs", nil)
	t.Setenv("CARREL_GUEST_STORAGE", "")
	s = newServer()
	if p := probe(t, s); p.Supported || !strings.Contains(p.Reason, "CARREL_GUEST_STORAGE") {
		t.Fatalf("probe: %+v", p)
	}
	t.Setenv("CARREL_GUEST_STORAGE", "tank")
	t.Setenv("CARREL_SITE", "")
	s = newServer()
	if p := probe(t, s); p.Supported || !strings.Contains(p.Reason, "CARREL_SITE") {
		t.Fatalf("probe without a site: %+v", p)
	}
}

// Probe says which of the 2 a freeze does here, by the storage's type, and
// refuses a storage a freeze or a thaw could not use (#992).
func TestProbeSaysHowAFreezeGoesOn(t *testing.T) {
	dir := map[string]any{"storage": "local", "type": "dir", "content": "iso,backup,vztmpl", "shared": 0}
	nfs := map[string]any{"storage": "shared", "type": "nfs", "content": "backup", "shared": 1}
	for name, c := range map[string]struct {
		storage   string
		stores    []map[string]any
		nodes     int
		supported bool
		reason    string
	}{
		"pbs":                 {"pbs", []map[string]any{pbsStore}, 4, true, "a freeze waits for the verification of its backup on pbs (pbs)"},
		"directory, one node": {"local", []map[string]any{dir}, 1, true, "local (dir) verifies no backup: a freeze goes on once the backup task ended well and the backup is on the storage"},
		"nfs, many nodes":     {"shared", []map[string]any{nfs}, 4, true, "shared (nfs) verifies no backup"},
		"directory, 2 nodes":  {"local", []map[string]any{dir}, 2, false, "the backup storage local is local to each node and the cluster has 2 nodes"},
		"not in the cluster":  {"local", []map[string]any{pbsStore}, 1, false, "the backup storage local is not on node pve"},
		"kept off the node": {"shared", []map[string]any{{"storage": "shared", "type": "nfs", "content": "backup", "shared": 1, "nodes": "pve1,pve2"}}, 3, false,
			"the backup storage shared is not on node pve"},
		"on the node by name": {"shared", []map[string]any{{"storage": "shared", "type": "nfs", "content": "backup", "shared": 1, "nodes": "pve1,pve"}}, 3, true,
			"shared (nfs) verifies no backup"},
		"lists too late": {"shared", []map[string]any{{"storage": "shared", "type": "nfs", "content": "backup", "shared": 1, "lists": "late"}}, 1, false,
			"node pve needs more than 200ms to list the backups on shared"},
		"cannot list": {"shared", []map[string]any{{"storage": "shared", "type": "nfs", "content": "backup", "shared": 1, "lists": "never"}}, 1, false,
			"node pve cannot list the backups on shared"},
		"disabled": {"shared", []map[string]any{{"storage": "shared", "type": "nfs", "content": "backup", "shared": 1, "disable": 1}}, 1, false,
			"the backup storage shared is disabled"},
		"no backup content": {"local", []map[string]any{{"storage": "local", "type": "dir", "content": "iso,vztmpl", "shared": 0}}, 1, false,
			"the storage local does not hold backups"},
		"no type":    {"local", []map[string]any{{"storage": "local", "content": "backup"}}, 1, false, "the backup storage cannot be read: PVE gave the storage no type"},
		"unreadable": {"local", nil, 1, false, "the backup storage cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			defer func(d time.Duration) { listWait = d }(listWait)
			listWait = 200 * time.Millisecond
			p := probe(t, fixtureWith(t, c.storage, fakeCluster(allPrivs(c.storage), c.stores, c.nodes)))
			if p.Supported != c.supported || !strings.Contains(p.Reason, c.reason) {
				t.Fatalf("probe: %+v", p)
			}
		})
	}
}

func TestBackupVolumeAcceptsUpperCaseStorageID(t *testing.T) {
	for _, v := range []string{"Backup:backup/vzdump-qemu-100-x.vma.zst", "backup:backup/vzdump-qemu-100-x.vma.zst"} {
		if !backupVolume.MatchString(v) {
			t.Errorf("backupVolume rejected %q", v)
		}
	}
	for _, v := range []string{"1backup:backup/x", "-b:backup/x", ":backup/x"} {
		if backupVolume.MatchString(v) {
			t.Errorf("backupVolume accepted %q", v)
		}
	}
}
