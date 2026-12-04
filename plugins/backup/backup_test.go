package backup

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/NYCU-WinLab/carrel/internal/pluginpb"
)

// fakePVE is one node's API: guests, the backup storage and the tasks started.
type fakePVE struct {
	mu      sync.Mutex
	auth    string
	power   map[int]string
	config  map[int]map[string]any
	backups []fakeBackup
	tasks   map[string]*fakeTask
	clock   int64
	// verify is the verification state a new backup gets; "" is none yet.
	verify string
	// lose: the next start is done but its answer is cut off.
	lose bool
	// restored counts the restores done, by VMID.
	restored map[int]int
	sent     int
	// snapshots are the guests' snapshot names, by VMID.
	snapshots map[int][]string
	// refuseRemoval is the status PVE answers a removal with once removed
	// removals are done; 0 removes.
	refuseRemoval, removed int
}

type fakeBackup struct {
	volid, notes, verify string
	vmid                 int
	ctime                int64
	config               string
}

type fakeTask struct {
	upid, typ, id string
	start         int64
	exit          string
	apply         func()
}

func (f *fakePVE) task(typ string, vmid int, apply func()) string {
	f.clock++
	upid := fmt.Sprintf("UPID:pve1:%08X:00000000:%08X:%s:%d:root@pam!carrel-backup:", f.clock, f.clock, typ, vmid)
	f.tasks[upid] = &fakeTask{upid: upid, typ: typ, id: fmt.Sprint(vmid), start: time.Now().Unix(), exit: "OK", apply: apply}
	f.sent++
	return upid
}

func configText(c map[string]any) string {
	var b strings.Builder
	for k, v := range c {
		fmt.Fprintf(&b, "%s: %v\n", k, v)
	}
	return b.String()
}

func (f *fakePVE) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != f.auth {
		http.Error(w, "authentication failure", http.StatusUnauthorized)
		return
	}
	reply := func(v any) {
		if f.lose {
			f.lose = false
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": v})
	}
	// A volid is one escaped segment: split before unescaping.
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/api2/json")
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i := range parts {
		parts[i], _ = url.PathUnescape(parts[i])
	}
	_ = r.ParseForm()
	q := r.URL.Query()
	switch {
	case path == "/version":
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"version": "9.2"}})
	case path == "/access/permissions":
		privs := map[string]int{}
		for _, list := range needed("pbs", "tank") {
			for _, p := range list {
				privs[p] = 1
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{q.Get("path"): privs}})
	case path == "/storage/pbs":
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"storage": "pbs", "type": "pbs", "content": "backup"}})
	case len(parts) == 3 && parts[2] == "tasks":
		out := []map[string]any{}
		for _, t := range f.tasks {
			if t.id == q.Get("vmid") && t.typ == q.Get("typefilter") {
				out = append(out, map[string]any{"upid": t.upid, "type": t.typ, "id": t.id, "starttime": t.start})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": out})
	case len(parts) == 5 && parts[2] == "tasks":
		t := f.tasks[parts[3]]
		if t == nil {
			http.Error(w, "no such task", http.StatusNotFound)
			return
		}
		if t.apply != nil {
			t.apply()
			t.apply = nil
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "stopped", "exitstatus": t.exit}})
	case len(parts) == 3 && parts[2] == "vzdump" && r.Method == http.MethodPost:
		var vmid int
		fmt.Sscan(r.PostForm.Get("vmid"), &vmid)
		if r.PostForm.Get("mode") != "snapshot" || r.PostForm.Get("remove") != "0" {
			http.Error(w, "unexpected backup options", http.StatusBadRequest)
			return
		}
		note := r.PostForm.Get("notes-template")
		reply(f.task("vzdump", vmid, func() {
			f.clock++
			ts := time.Unix(1_800_000_000+f.clock*86400, 0).UTC()
			f.backups = append(f.backups, fakeBackup{volid: "pbs:backup/vm/" + fmt.Sprint(vmid) + "/" + ts.Format(time.RFC3339),
				notes: note, verify: f.verify, vmid: vmid, ctime: ts.Unix(), config: configText(f.config[vmid])})
		}))
	case len(parts) == 4 && parts[2] == "vzdump" && parts[3] == "extractconfig":
		for _, b := range f.backups {
			if b.volid == q.Get("volume") {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": b.config})
				return
			}
		}
		http.Error(w, "no such volume", http.StatusInternalServerError)
	case len(parts) == 5 && parts[2] == "storage" && parts[4] == "content" && r.Method == http.MethodGet:
		out := []map[string]any{}
		for _, b := range f.backups {
			if fmt.Sprint(b.vmid) == q.Get("vmid") {
				v := map[string]any{"volid": b.volid, "notes": b.notes, "size": 1 << 30, "ctime": b.ctime}
				if b.verify != "" {
					v["verification"] = map[string]any{"state": b.verify}
				}
				out = append(out, v)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": out})
	case len(parts) == 6 && parts[2] == "storage" && parts[4] == "content" && r.Method == http.MethodDelete:
		volid := parts[5]
		if f.refuseRemoval != 0 && f.removed > 0 {
			f.sent++
			http.Error(w, "Permission check failed", f.refuseRemoval)
			return
		}
		f.removed++
		reply(f.task("imgdel", 0, func() {
			for i, b := range f.backups {
				if b.volid == volid {
					f.backups = append(f.backups[:i], f.backups[i+1:]...)
					return
				}
			}
		}))
	case len(parts) == 3 && (parts[2] == "qemu" || parts[2] == "lxc") && r.Method == http.MethodPost:
		var vmid int
		fmt.Sscan(r.PostForm.Get("vmid"), &vmid)
		if r.PostForm.Get("force") != "1" || f.power[vmid] != "stopped" {
			http.Error(w, "unable to restore: guest is running or force not set", http.StatusInternalServerError)
			return
		}
		typ := map[string]string{"qemu": "qmrestore", "lxc": "vzrestore"}[parts[2]]
		reply(f.task(typ, vmid, func() { f.restored[vmid]++ }))
	case len(parts) == 6 && parts[4] == "status":
		var vmid int
		fmt.Sscan(parts[3], &vmid)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": f.power[vmid]}})
	case len(parts) == 5 && parts[4] == "snapshot":
		var vmid int
		fmt.Sscan(parts[3], &vmid)
		list := []map[string]any{{"name": "current"}}
		for _, name := range f.snapshots[vmid] {
			list = append(list, map[string]any{"name": name})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": list})
	case len(parts) == 5 && parts[4] == "config":
		var vmid int
		fmt.Sscan(parts[3], &vmid)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": f.config[vmid]})
	default:
		http.Error(w, "unexpected "+r.Method+" "+path, http.StatusNotImplemented)
	}
}

const alloc = "c40a1c0d550b860f24f84efb4760fbf2"

// setup runs a plugin against a fake PVE over TLS.
func setup(t *testing.T) (*server, *fakePVE) {
	t.Helper()
	f := &fakePVE{auth: "PVEAPIToken=root@pam!carrel-backup=secret", power: map[int]string{10100: "running", 10101: "running"},
		config: map[int]map[string]any{
			10100: {"cores": 2, "memory": 2048, "scsi0": "tank:vm-10100-disk-0,size=20G", "net0": "virtio=02:ca:01:00:00:01,bridge=t001"},
			10101: {"cores": 1, "memory": 1024, "scsi0": "tank:vm-10101-disk-0,size=10G", "net0": "virtio=02:ca:01:01:00:01,bridge=t001"}},
		tasks: map[string]*fakeTask{}, restored: map[int]int{}, verify: "ok"}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	t.Setenv("CARREL_PVE_URL", srv.URL)
	t.Setenv("CARREL_PVE_TOKEN", f.auth)
	t.Setenv("CARREL_PVE_NODE", "pve1")
	t.Setenv("CARREL_PVE_CA", ca)
	t.Setenv("CARREL_BACKUP_STORAGE", "pbs")
	t.Setenv("CARREL_GUEST_STORAGE", "tank")
	t.Setenv("CARREL_SITE", "b09")
	s := newServer()
	if s.problem != "" {
		t.Fatal(s.problem)
	}
	return s, f
}

func start(t *testing.T, s *server, op, key string, vmid int, power string, params map[string]any) (*pluginpb.Operation, error) {
	t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	params["machine"] = fmt.Sprint(vmid)
	if _, ok := params["schedule"]; !ok && op != "list" {
		params["schedule"] = "daily"
	}
	p, _ := json.Marshal(params)
	m, _ := json.Marshal(map[string]any{"vmid": vmid, "kind": "vm", "power_state": power, "allocation_id": alloc})
	reservation := "backup/schedule/" + fmt.Sprint(vmid) + "/daily"
	if op == "list" {
		reservation = ""
	}
	return s.StartOperation(context.Background(), &pluginpb.StartRequest{Operation: op, IdempotencyKey: key, Params: string(p), Machine: string(m), Reservation: reservation})
}

// finish asks until the run is done.
func finish(t *testing.T, s *server, op *pluginpb.Operation) *pluginpb.Operation {
	t.Helper()
	for i := 0; i < 20 && !op.Done; i++ {
		var err error
		if op, err = s.GetOperation(context.Background(), &pluginpb.GetRequest{IdempotencyKey: op.IdempotencyKey}); err != nil {
			t.Fatal(err)
		}
	}
	if !op.Done {
		t.Fatalf("not done: %+v", op)
	}
	return op
}

func notes(f *fakePVE) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for _, b := range f.backups {
		out = append(out, b.notes)
	}
	return out
}

// A daily run backs the running machine up, then keeps its newest 7. Other
// machines' backups, freeze backups and backups by hand stay.
func TestARunKeepsTheNewestSeven(t *testing.T) {
	s, f := setup(t)
	f.backups = append(f.backups,
		fakeBackup{volid: "pbs:backup/vm/10100/freeze", notes: "carrel-freeze b09 k", vmid: 10100, ctime: 1},
		fakeBackup{volid: "pbs:backup/vm/10100/hand", notes: "", vmid: 10100, ctime: 2},
		fakeBackup{volid: "pbs:backup/vm/10100/other", notes: "carrel-backup b09 another-machine k", vmid: 10100, ctime: 3})
	for i := range 9 {
		op, err := start(t, s, "run", fmt.Sprintf("run-%d", i), 10100, "running", nil)
		if err != nil {
			t.Fatal(err)
		}
		if op = finish(t, s, op); op.State != "succeeded" {
			t.Fatalf("run %d: %+v", i, op)
		}
	}
	mine := 0
	for _, n := range notes(f) {
		if strings.HasPrefix(n, "carrel-backup b09 "+alloc+" ") {
			mine++
		}
	}
	if all := notes(f); mine != Keep || len(all) != Keep+3 || !strings.HasSuffix(all[len(all)-1], "run-8") || f.power[10100] != "running" {
		t.Fatalf("backups: %v", all)
	}
	op, err := start(t, s, "list", "", 10100, "running", nil)
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Backups []struct {
			Backup string `json:"backup"`
		} `json:"backups"`
	}
	if json.Unmarshal([]byte(op.Result), &list) != nil || len(list.Backups) != Keep || list.Backups[0].Backup < list.Backups[1].Backup {
		t.Fatalf("list: %s", op.Result)
	}
}

// A backup that failed verification counts for nothing: it is removed, and
// the newest 7 good ones stay.
func TestAFailedVerificationCountsForNothing(t *testing.T) {
	s, f := setup(t)
	f.verify = "failed"
	op, _ := start(t, s, "run", "bad", 10100, "running", nil)
	finish(t, s, op)
	f.verify = ""
	for i := range Keep {
		op, _ := start(t, s, "run", fmt.Sprintf("run-%d", i), 10100, "running", nil)
		if op = finish(t, s, op); op.State != "succeeded" {
			t.Fatalf("%+v", op)
		}
	}
	for _, n := range notes(f) {
		if strings.HasSuffix(n, " bad") {
			t.Fatalf("the failed backup stayed: %v", notes(f))
		}
	}
	if len(notes(f)) != Keep {
		t.Fatalf("%v", notes(f))
	}
	// A new backup that failed already does not count among the 7: the
	// oldest good one stays this run.
	f.verify = "failed"
	op, _ = start(t, s, "run", "bad-new", 10100, "running", nil)
	finish(t, s, op)
	if len(notes(f)) != Keep+1 || !strings.HasSuffix(notes(f)[0], " run-0") {
		t.Fatalf("a failed new backup removed a good one: %v", notes(f))
	}
}

// A start whose answer is lost is found again by its task, not sent twice.
func TestALostStartIsFoundAgain(t *testing.T) {
	s, f := setup(t)
	f.lose = true
	op, err := start(t, s, "run", "lost", 10100, "running", nil)
	if err != nil {
		t.Fatal(err)
	}
	if op = finish(t, s, op); op.State != "succeeded" || f.sent != 1 || len(notes(f)) != 1 {
		t.Fatalf("%+v sent %d", op, f.sent)
	}
}

// Disabling removes every backup of the machine, and only its own.
func TestDisableRemovesTheMachinesBackups(t *testing.T) {
	s, f := setup(t)
	for i := range 3 {
		op, _ := start(t, s, "run", fmt.Sprintf("run-%d", i), 10100, "running", nil)
		finish(t, s, op)
	}
	f.backups = append(f.backups, fakeBackup{volid: "pbs:backup/vm/10100/freeze", notes: "carrel-freeze b09 k", vmid: 10100, ctime: 1})
	op, err := start(t, s, "disable", "off", 10100, "running", nil)
	if err != nil {
		t.Fatal(err)
	}
	if op = finish(t, s, op); op.State != "succeeded" || len(notes(f)) != 1 || notes(f)[0] != "carrel-freeze b09 k" {
		t.Fatalf("%+v %v", op, notes(f))
	}
}

// A removal PVE refuses for good fails the run at once instead of being sent
// again until the plugin's time runs out (#1249).
func TestALastingRefusalFailsTheRemoval(t *testing.T) {
	s, f := setup(t)
	for i := range 2 {
		op, _ := start(t, s, "run", fmt.Sprintf("run-%d", i), 10100, "running", nil)
		finish(t, s, op)
	}
	// The first removal goes through; PVE refuses the second.
	f.refuseRemoval = http.StatusForbidden
	op, err := start(t, s, "disable", "off", 10100, "running", nil)
	if err != nil {
		t.Fatal(err)
	}
	if op = finish(t, s, op); op.State != "failed" || !strings.Contains(op.Error, "403") || f.removed != 1 || len(f.backups) != 1 {
		t.Fatalf("%+v removed %d", op, f.removed)
	}
}

// A refused resend of a removal whose first answer was lost proves nothing:
// the first removal may still run, so the run waits for it (#1249).
func TestARefusedResendOfALostRemovalWaits(t *testing.T) {
	s, f := setup(t)
	op, _ := start(t, s, "run", "run-0", 10100, "running", nil)
	finish(t, s, op)
	f.lose = true
	op, err := start(t, s, "disable", "off", 10100, "running", nil)
	if err != nil {
		t.Fatal(err)
	}
	f.refuseRemoval = http.StatusForbidden
	s.now = func() time.Time { return time.Now().Add(2 * resendAfter) }
	for range 3 {
		if op, err = s.GetOperation(context.Background(), &pluginpb.GetRequest{IdempotencyKey: op.IdempotencyKey}); err != nil {
			t.Fatal(err)
		}
	}
	if op.Done || f.sent < 3 {
		t.Fatalf("%+v sent %d", op, f.sent)
	}
}

// A restore runs on a stopped machine, from a backup of this machine, only
// while the machine's resources are as the backup has them.
func TestARestore(t *testing.T) {
	s, f := setup(t)
	op, _ := start(t, s, "run", "run-0", 10100, "running", nil)
	finish(t, s, op)
	lop, _ := start(t, s, "list", "", 10100, "running", nil)
	var list struct {
		Backups []struct {
			Backup string `json:"backup"`
		} `json:"backups"`
	}
	_ = json.Unmarshal([]byte(lop.Result), &list)
	when := list.Backups[0].Backup
	params := func() map[string]any { return map[string]any{"backup": when, "confirm": when} }
	if _, err := start(t, s, "restore", "r1", 10100, "running", params()); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("running: %v", err)
	}
	f.power[10100] = "stopped"
	if _, err := start(t, s, "restore", "r2", 10100, "stopped", map[string]any{"backup": when, "confirm": "no"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("confirm: %v", err)
	}
	if _, err := start(t, s, "restore", "r3", 10100, "stopped", map[string]any{"backup": "2001-01-01T00:00:00Z", "confirm": "2001-01-01T00:00:00Z"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("no such backup: %v", err)
	}
	f.config[10100]["memory"] = 4096
	if _, err := start(t, s, "restore", "r4", 10100, "stopped", params()); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "memory") {
		t.Fatalf("resized: %v", err)
	}
	f.config[10100]["memory"] = 2048
	// A forced restore would drop the machine's snapshots.
	f.snapshots = map[int][]string{10100: {"before"}}
	if _, err := start(t, s, "restore", "r4b", 10100, "stopped", params()); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "snapshots") {
		t.Fatalf("snapshots: %v", err)
	}
	f.snapshots = nil
	// A backup that failed verification is not restored.
	for i := range f.backups {
		f.backups[i].verify = "failed"
	}
	if _, err := start(t, s, "restore", "r4c", 10100, "stopped", params()); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "verification") {
		t.Fatalf("failed verification: %v", err)
	}
	for i := range f.backups {
		f.backups[i].verify = ""
	}
	op, err := start(t, s, "restore", "r5", 10100, "stopped", params())
	if err != nil {
		t.Fatal(err)
	}
	if op = finish(t, s, op); op.State != "succeeded" || f.restored[10100] != 1 {
		t.Fatalf("%+v", op)
	}
	// Another machine on the same VMID sees none of these backups.
	m, _ := json.Marshal(map[string]any{"vmid": 10100, "kind": "vm", "power_state": "stopped", "allocation_id": "another"})
	p, _ := json.Marshal(map[string]any{"machine": "10100"})
	if op, err := s.StartOperation(context.Background(), &pluginpb.StartRequest{Operation: "list", Params: string(p), Machine: string(m)}); err != nil || !strings.Contains(op.Result, `"backups":[]`) {
		t.Fatalf("another machine: %v %v", op, err)
	}
}

// A carrel that sends no allocation id is refused before anything runs.
func TestNoAllocationIDIsRefused(t *testing.T) {
	s, _ := setup(t)
	m, _ := json.Marshal(map[string]any{"vmid": 10100, "kind": "vm", "power_state": "running"})
	p, _ := json.Marshal(map[string]any{"machine": "10100", "schedule": "daily"})
	_, err := s.StartOperation(context.Background(), &pluginpb.StartRequest{Operation: "run", IdempotencyKey: "k", Params: string(p), Machine: string(m), Reservation: "r"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("%v", err)
	}
}

// Without backup storage the site reports the capability missing.
func TestNoBackupStorageIsUnsupported(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	t.Setenv("CARREL_BACKUP_STORAGE", "")
	s := newServer()
	p, _ := s.Probe(context.Background(), &pluginpb.ProbeRequest{})
	if p.Supported || !strings.Contains(p.Reason, "no backup storage") {
		t.Fatalf("%+v", p)
	}
}

// A restore must find the same ISO in a CD-ROM and the same set of disks; a
// cloud-init drive and a disk's volume name may differ (#1249.1).
func TestComparableSeesMediaAndMissingDisks(t *testing.T) {
	for _, c := range []struct {
		k, was, now string
		same        bool
	}{
		{"ide2", "local:iso/debian.iso,media=cdrom", "none,media=cdrom", false},
		{"ide2", "local:iso/debian.iso,media=cdrom", "local:iso/debian.iso,media=cdrom", true},
		{"ide2", "local-lvm:vm-10100-cloudinit,media=cdrom", "other:vm-10100-cloudinit,media=cdrom", true},
		{"ide2", "/dev/sr0,media=cdrom", "/dev/sr1,media=cdrom", false},
		{"ide2", "local:10100/vm-10100-cloudinit.qcow2,media=cdrom", "tank:vm-10100-cloudinit,media=cdrom", true},
		{"scsi1", "", "local-lvm:vm-10100-disk-1", false},
		{"scsi0", "local-lvm:vm-10100-disk-0,size=10G", "zfs:vm-10100-disk-0,size=10G", true},
	} {
		if got := comparable(c.k, c.was) == comparable(c.k, c.now); got != c.same {
			t.Errorf("%s %q vs %q: same %v, want %v", c.k, c.was, c.now, got, c.same)
		}
	}
}

// Finished runs older than runKeep are pruned; a run still going stays (#1249).
func TestOldFinishedRunsArePruned(t *testing.T) {
	dir := t.TempDir()
	runs := store{dir: dir}
	for _, r := range []*run{{Key: "old-done", Done: true}, {Key: "old-going"}, {Key: "new-done", Done: true}} {
		if err := runs.save(r); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-runKeep - time.Hour)
	for _, key := range []string{"old-done", "old-going"} {
		if err := os.Chtimes(runs.path(key), old, old); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := runs.prune(time.Now().Add(-runKeep)); err != nil || n != 1 {
		t.Fatalf("pruned %d: %v", n, err)
	}
	for key, want := range map[string]bool{"old-done": false, "old-going": true, "new-done": true} {
		if r, _ := runs.load(key); (r != nil) != want {
			t.Fatalf("%s kept %v", key, r != nil)
		}
	}
}
