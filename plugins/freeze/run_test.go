package freeze

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/NYCU-WinLab/carrel/internal/pluginpb"
)

const volid = "pbs:backup/vm/10100/2026-11-27T00:00:00Z"

// fileVolid is the backup a storage that keeps files lists.
const fileVolid = "pbs:backup/vzdump-qemu-10100-2026_11_27-00_00_00.vma.zst"

// made is the volume a backup task leaves: a snapshot on a Proxmox Backup
// Server, a file on any other storage.
func (n *node) made() string {
	switch {
	case n.dumpVolid != "":
		return n.dumpVolid
	case n.storeType == "" || n.storeType == "pbs":
		return volid
	}
	return fileVolid
}

// node is a fake PVE node with one machine, VMID 10100, and a backup storage.
type node struct {
	mu sync.Mutex
	// the machine
	exists bool
	power  string
	snaps  int
	digest string
	onboot int
	// what the node does
	dumpExit, destroyExit string               // exit status of the task, "OK" unless set
	verification          string               // "ok" unless set
	storeType             string               // "pbs" unless set; any other type lists no verification
	storeContent          string               // "backup" unless set
	storeFails            bool                 // the storage configuration answers 500
	dumpVolid             string               // the volume the backup task leaves, whatever the type says
	dumpEmpty             bool                 // the backup is listed with no size
	onList                func(n *node, i int) // called with the count of each list of the backups, before its answer
	noStore               bool                 // the cluster does not have the storage
	dumpLeavesNothing     bool                 // the backup task ends well and the storage lists no backup
	startDuringDump       bool                 // someone starts and stops the machine while it is backed up
	loseDumpAnswer        bool                 // do the work, answer 504
	// imgdelTask: a backup is removed in an imgdel task, which runs for
	// imgdelPolls looks at its state and ends with imgdelExit ("OK" unless set).
	imgdelTask  bool
	imgdelPolls int
	imgdelExit  string
	imgdelOf    string // the backup the running imgdel task removes
	// what happened
	lists   int // lists of the backups so far
	calls   []string
	destroy url.Values // the query of the last guest removal
	backups map[string]*backupEntry
	tasks   []taskEntry
}

type backupEntry struct {
	notes     string
	protected int
}

type taskEntry struct {
	upid, typ, exit string
	start           int64
}

func newNode() *node {
	return &node{exists: true, power: "stopped", digest: "d0", backups: map[string]*backupEntry{}}
}

// startedBy logs a start of the machine by someone other than the plugin,
// and its stop: the machine is stopped again, and has run.
func (n *node) startedBy(user string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	upid := fmt.Sprintf("UPID:pve:%08X:%08X:%08X:qmstart:10100:%s:", len(n.tasks)+1, 1, time.Now().Unix(), user)
	n.tasks = append(n.tasks, taskEntry{upid, "qmstart", "OK", time.Now().Unix() + 1})
}

func (n *node) called(prefix string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := 0
	for _, x := range n.calls {
		if strings.HasPrefix(x, prefix) {
			c++
		}
	}
	return c
}

func (n *node) task(typ, exit string) string {
	if exit == "" {
		exit = "OK"
	}
	upid := fmt.Sprintf("UPID:pve:%08X:%08X:%08X:%s:10100:root@pam!carrel-freeze:", len(n.tasks)+1, 1, time.Now().Unix(), typ)
	n.tasks = append(n.tasks, taskEntry{upid, typ, exit, time.Now().Unix()})
	return upid
}

func (n *node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	reply := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	_ = r.ParseForm()
	n.calls = append(n.calls, r.Method+" "+path)
	switch {
	case r.Method == "GET" && path == "/nodes/pve/qemu":
		list := []map[string]any{}
		if n.exists {
			list = append(list, map[string]any{"vmid": 10100})
		}
		reply(list)
	case r.Method == "GET" && path == "/nodes/pve/qemu/10100/status/current":
		reply(map[string]any{"status": n.power})
	case r.Method == "GET" && path == "/nodes/pve/qemu/10100/config":
		reply(map[string]any{"digest": n.digest, "onboot": n.onboot})
	case r.Method == "PUT" && path == "/nodes/pve/qemu/10100/config":
		if r.Form.Get("onboot") != "0" {
			http.Error(w, "bad request", 400)
			return
		}
		n.onboot, n.digest = 0, n.digest+"+"
		reply(nil)
	case r.Method == "GET" && path == "/nodes/pve/qemu/10100/snapshot":
		list := []map[string]any{{"name": "current"}}
		for i := 0; i < n.snaps; i++ {
			list = append(list, map[string]any{"name": fmt.Sprint("s", i)})
		}
		reply(list)
	case r.Method == "POST" && path == "/nodes/pve/vzdump":
		if r.Form.Get("mode") != "stop" || r.Form.Get("storage") != "pbs" || r.Form.Get("vmid") != "10100" || r.Form.Get("remove") != "0" {
			http.Error(w, "bad request", 400)
			return
		}
		upid := n.task("vzdump", n.dumpExit)
		if (n.dumpExit == "" || n.dumpExit == "OK") && !n.dumpLeavesNothing {
			n.backups[n.made()] = &backupEntry{notes: r.Form.Get("notes-template"), protected: map[string]int{"1": 1}[r.Form.Get("protected")]}
		}
		if n.startDuringDump {
			start := fmt.Sprintf("UPID:pve:%08X:%08X:%08X:qmstart:10100:alice@pve:", len(n.tasks)+1, 1, time.Now().Unix())
			n.tasks = append(n.tasks, taskEntry{start, "qmstart", "OK", time.Now().Unix() + 1})
		}
		if n.loseDumpAnswer {
			http.Error(w, "gateway timeout", 504)
			return
		}
		reply(upid)
	case r.Method == "GET" && path == "/nodes/pve/tasks":
		out := []map[string]any{}
		for _, t := range n.tasks {
			out = append(out, map[string]any{"upid": t.upid, "type": t.typ, "id": "10100", "starttime": t.start})
		}
		reply(out)
	case r.Method == "GET" && strings.HasSuffix(path, "/status") && strings.HasPrefix(path, "/nodes/pve/tasks/"):
		for _, t := range n.tasks {
			if strings.HasSuffix(strings.TrimSuffix(path, "/status"), t.upid) {
				if t.typ == "imgdel" && n.imgdelPolls > 0 {
					n.imgdelPolls--
					reply(map[string]any{"status": "running"})
					return
				}
				if t.typ == "imgdel" && t.exit == "OK" {
					delete(n.backups, n.imgdelOf)
				}
				reply(map[string]any{"status": "stopped", "exitstatus": t.exit})
				return
			}
		}
		http.NotFound(w, r)
	case r.Method == "GET" && path == "/storage/pbs":
		var stores []map[string]any
		if !n.storeFails {
			stores = []map[string]any{}
			if !n.noStore {
				typ, content := n.storeType, n.storeContent
				if typ == "" {
					typ = "pbs"
				}
				if content == "" {
					content = "backup"
				}
				stores = append(stores, map[string]any{"storage": "pbs", "type": typ, "content": content, "shared": 1})
			}
		}
		storeConfig(w, "pbs", stores)
	case r.Method == "GET" && path == "/nodes/pve/storage/pbs/content":
		n.lists++
		if n.onList != nil {
			n.onList(n, n.lists)
		}
		list := []map[string]any{}
		for id, b := range n.backups {
			entry := map[string]any{"volid": id, "notes": b.notes + "\n", "size": 1 << 30, "protected": b.protected}
			if n.dumpEmpty {
				entry["size"] = 0
			}
			// Only a Proxmox Backup Server lists a verification state.
			if n.storeType == "" || n.storeType == "pbs" {
				v := n.verification
				if v == "" {
					v = "ok"
				}
				if v != "absent" {
					entry["verification"] = map[string]any{"state": v}
				}
			}
			list = append(list, entry)
		}
		reply(list)
	case r.Method == "PUT" && strings.HasPrefix(path, "/nodes/pve/storage/pbs/content/"):
		id := strings.TrimPrefix(path, "/nodes/pve/storage/pbs/content/")
		b := n.backups[id]
		if b == nil {
			http.NotFound(w, r)
			return
		}
		b.protected = map[string]int{"1": 1}[r.Form.Get("protected")]
		reply(nil)
	case r.Method == "DELETE" && strings.HasPrefix(path, "/nodes/pve/storage/pbs/content/"):
		id := strings.TrimPrefix(path, "/nodes/pve/storage/pbs/content/")
		if b := n.backups[id]; b == nil || b.protected != 0 {
			http.Error(w, "protected", 400)
			return
		}
		if n.imgdelTask {
			n.imgdelOf = id
			reply(n.task("imgdel", n.imgdelExit))
			return
		}
		delete(n.backups, id)
		reply(nil)
	case r.Method == "DELETE" && path == "/nodes/pve/qemu/10100":
		n.destroy = r.URL.Query()
		upid := n.task("qmdestroy", n.destroyExit)
		if n.destroyExit == "" || n.destroyExit == "OK" {
			n.exists = false
		}
		reply(upid)
	default:
		http.NotFound(w, r)
	}
}

func freezeReq(key string) *pluginpb.StartRequest {
	return &pluginpb.StartRequest{IdempotencyKey: key, Operation: "freeze", Reservation: "res-1",
		Params:  `{"machine":"10100","confirm":"box"}`,
		Machine: `{"vmid":10100,"kind":"vm","power_state":"stopped"}`}
}

func site(t *testing.T) (*server, *node) {
	t.Helper()
	n := newNode()
	return fixtureWith(t, "pbs", n.ServeHTTP), n
}

func start(t *testing.T, s *server, req *pluginpb.StartRequest) *pluginpb.Operation {
	t.Helper()
	op, err := s.StartOperation(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func get(t *testing.T, s *server, key string) *pluginpb.Operation {
	t.Helper()
	op, err := s.GetOperation(context.Background(), &pluginpb.GetRequest{IdempotencyKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return op
}

// finish asks after the run until it ends.
func finish(t *testing.T, s *server, key string) *pluginpb.Operation {
	t.Helper()
	for i := 0; i < 10; i++ {
		if op := get(t, s, key); op.Done {
			return op
		}
	}
	t.Fatal("the run did not end")
	return nil
}

func TestFreezeBacksUpVerifiesAndRemovesTheMachine(t *testing.T) {
	s, n := site(t)
	op := finish(t, s, start(t, s, freezeReq("k1")).IdempotencyKey)
	if op.State != "succeeded" || !op.Done {
		t.Fatalf("op: %+v", op)
	}
	var res struct {
		Gone   bool `json:"gone"`
		Backup struct {
			Volid, Verification string
			Size                int64
		} `json:"backup"`
	}
	if err := json.Unmarshal([]byte(op.Result), &res); err != nil || !res.Gone || res.Backup.Volid != volid || res.Backup.Verification != "ok" || res.Backup.Size <= 0 {
		t.Fatalf("result %s: %v", op.Result, err)
	}
	// The backup task protects the backup itself: no call of its own does.
	if n.exists || n.backups[volid] == nil || n.backups[volid].protected != 1 || n.backups[volid].notes != "carrel-freeze b09 k1" ||
		n.called("PUT /nodes/pve/storage") != 0 {
		t.Fatalf("node: exists=%v backups=%+v", n.exists, n.backups)
	}
	// Only the disks of the config, which the backup holds, are removed.
	if n.destroy.Get("purge") != "1" || n.destroy.Has("destroy-unreferenced-disks") || len(n.destroy) != 1 {
		t.Fatalf("destroy query %v", n.destroy)
	}
}

func TestFreezeClearsOnbootBeforeTheBackup(t *testing.T) {
	s, n := site(t)
	n.onboot = 1
	op := finish(t, s, start(t, s, freezeReq("k1")).IdempotencyKey)
	if op.State != "succeeded" || n.onboot != 0 || n.called("PUT /nodes/pve/qemu/10100/config") != 1 {
		t.Fatalf("op %+v onboot %d calls %v", op, n.onboot, n.calls)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	put, dump := slices.Index(n.calls, "PUT /nodes/pve/qemu/10100/config"), slices.Index(n.calls, "POST /nodes/pve/vzdump")
	if put < 0 || dump < put {
		t.Fatalf("onboot was not cleared before the backup: %v", n.calls)
	}
}

func TestAMachineStartedAndStoppedDuringTheWaitStays(t *testing.T) {
	s, n := site(t)
	n.verification = "none"
	start(t, s, freezeReq("k1"))
	// The node rebooted, or someone started it and shut it down again.
	n.startedBy("root@pam")
	n.mu.Lock()
	n.verification = "ok"
	n.mu.Unlock()
	op := get(t, s, "k1")
	if op.State != "failed" || !strings.Contains(op.Error, "changed") || !n.exists || len(n.backups) != 0 || n.called("DELETE /nodes/pve/qemu") != 0 {
		t.Fatalf("op %+v node %v %+v", op, n.exists, n.backups)
	}
}

func TestAMachineWhoseConfigChangedDuringTheWaitStays(t *testing.T) {
	s, n := site(t)
	n.verification = "none"
	start(t, s, freezeReq("k1"))
	n.mu.Lock()
	n.verification, n.digest = "ok", "d1"
	n.mu.Unlock()
	op := get(t, s, "k1")
	if op.State != "failed" || !strings.Contains(op.Error, "changed") || !n.exists || len(n.backups) != 0 || n.called("DELETE /nodes/pve/qemu") != 0 {
		t.Fatalf("op %+v node %v %+v", op, n.exists, n.backups)
	}
}

func TestARunWithNoProofDoesNotRemoveTheMachine(t *testing.T) {
	s, n := site(t)
	n.verification = "none"
	start(t, s, freezeReq("k1"))
	// A run stored before the proof existed.
	r, err := s.runs.load("k1")
	if err != nil || r == nil {
		t.Fatalf("run %+v: %v", r, err)
	}
	r.Digest = ""
	if err := s.runs.save(r); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.verification = "ok"
	n.mu.Unlock()
	if op := get(t, s, "k1"); op.State != "failed" || !n.exists || n.called("DELETE /nodes/pve/qemu") != 0 {
		t.Fatalf("op %+v calls %v", op, n.calls)
	}
}

func TestTheSameKeyIsTheSameOperation(t *testing.T) {
	s, n := site(t)
	first := start(t, s, freezeReq("k1"))
	second := start(t, s, freezeReq("k1"))
	if first.Task == "" || second.Task != first.Task {
		t.Fatalf("tasks %q and %q", first.Task, second.Task)
	}
	finish(t, s, "k1")
	again := start(t, s, freezeReq("k1"))
	if !again.Done || again.State != "succeeded" || n.called("POST /nodes/pve/vzdump") != 1 || n.called("DELETE /nodes/pve/qemu/10100") != 1 {
		t.Fatalf("again %+v, calls %v", again, n.calls)
	}
	other := freezeReq("k1")
	other.Operation = "thaw"
	if _, err := s.StartOperation(context.Background(), other); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("another operation under the key: %v", err)
	}
}

func TestARestartedPluginFindsTheStoredTask(t *testing.T) {
	s, n := site(t)
	first := start(t, s, freezeReq("k1"))
	restarted := newServer() // the same state directory and environment
	if st, err := restarted.runs.load("k1"); err != nil || st == nil || st.UPID != first.Task {
		t.Fatalf("stored run %+v: %v", st, err)
	}
	if op := finish(t, restarted, "k1"); op.State != "succeeded" || n.called("POST /nodes/pve/vzdump") != 1 {
		t.Fatalf("op %+v, calls %v", op, n.calls)
	}
}

func TestALostAnswerFindsTheTaskAgain(t *testing.T) {
	s, n := site(t)
	n.loseDumpAnswer = true
	first := start(t, s, freezeReq("k1"))
	if first.Done {
		t.Fatalf("op: %+v", first)
	}
	if op := finish(t, s, "k1"); op.State != "succeeded" || n.called("POST /nodes/pve/vzdump") != 1 {
		t.Fatalf("op %+v, calls %v", op, n.calls)
	}
}

func TestAFailedBackupLeavesTheMachine(t *testing.T) {
	s, n := site(t)
	n.dumpExit = "ERROR: vzdump failed"
	op := finish(t, s, start(t, s, freezeReq("k1")).IdempotencyKey)
	if op.State != "failed" || !strings.Contains(op.Error, "backup task failed") {
		t.Fatalf("op: %+v", op)
	}
	if !n.exists || n.called("DELETE /nodes/pve/qemu") != 0 || len(n.backups) != 0 {
		t.Fatalf("the machine did not stay: %v", n.calls)
	}
}

func TestABackupThatFailsVerificationIsRemovedAndTheMachineStays(t *testing.T) {
	s, n := site(t)
	n.verification = "failed"
	op := finish(t, s, start(t, s, freezeReq("k1")).IdempotencyKey)
	if op.State != "failed" || !strings.Contains(op.Error, "verification") {
		t.Fatalf("op: %+v", op)
	}
	if !n.exists || n.called("DELETE /nodes/pve/qemu") != 0 || len(n.backups) != 0 {
		t.Fatalf("node: %v %+v", n.calls, n.backups)
	}
}

func TestABackupNotVerifiedInTimeIsRemoved(t *testing.T) {
	s, n := site(t)
	n.verification = "none"
	start(t, s, freezeReq("k1"))
	if op := get(t, s, "k1"); op.Done || op.Message != "verify" {
		t.Fatalf("op: %+v", op)
	}
	s.now = func() time.Time { return time.Now().Add(s.verifyWait + time.Second) }
	op := get(t, s, "k1")
	if op.State != "failed" || !strings.Contains(op.Error, "not verified in time") || !n.exists || len(n.backups) != 0 {
		t.Fatalf("op %+v node %v %+v", op, n.exists, n.backups)
	}
}

func TestAMachineStartedDuringTheBackupKeepsItsPower(t *testing.T) {
	s, n := site(t)
	n.verification = "none"
	start(t, s, freezeReq("k1"))
	n.mu.Lock()
	n.verification, n.power = "ok", "running"
	n.mu.Unlock()
	op := get(t, s, "k1")
	if op.State != "failed" || !n.exists || len(n.backups) != 0 || n.called("DELETE /nodes/pve/qemu") != 0 {
		t.Fatalf("op %+v node %v %+v", op, n.exists, n.backups)
	}
}

func TestCancelLeavesTheMachineAsItWas(t *testing.T) {
	s, n := site(t)
	n.verification = "none"
	start(t, s, freezeReq("k1"))
	op, err := s.Cancel(context.Background(), &pluginpb.CancelRequest{IdempotencyKey: "k1"})
	if err != nil || op.State != "cancelled" || !op.Done {
		t.Fatalf("cancel: %+v %v", op, err)
	}
	if !n.exists || len(n.backups) != 0 || n.called("DELETE /nodes/pve/qemu") != 0 {
		t.Fatalf("node: %v %+v", n.calls, n.backups)
	}
}

func TestAFailedRemovalKeepsTheBackup(t *testing.T) {
	s, n := site(t)
	n.destroyExit = "ERROR: busy"
	op := finish(t, s, start(t, s, freezeReq("k1")).IdempotencyKey)
	if op.State != "failed" || !strings.Contains(op.Error, "kept") || n.backups[volid] == nil {
		t.Fatalf("op %+v backups %+v", op, n.backups)
	}
}

func TestFreezeRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(n *node)
		edit  func(r *pluginpb.StartRequest)
		code  codes.Code
	}{
		"running":        {setup: func(n *node) { n.power = "running" }, code: codes.FailedPrecondition},
		"snapshots":      {setup: func(n *node) { n.snaps = 1 }, code: codes.FailedPrecondition},
		"no reservation": {edit: func(r *pluginpb.StartRequest) { r.Reservation = "" }, code: codes.InvalidArgument},
		"other machine":  {edit: func(r *pluginpb.StartRequest) { r.Params = `{"machine":"10101"}` }, code: codes.InvalidArgument},
		"bad key":        {edit: func(r *pluginpb.StartRequest) { r.IdempotencyKey = "a b" }, code: codes.InvalidArgument},
		// The storage's type decides whether a backup is waited for: one that
		// cannot be read is never taken for "verifies nothing".
		"storage unreadable": {setup: func(n *node) { n.storeFails = true }, code: codes.Unavailable},
		"storage not there":  {setup: func(n *node) { n.noStore = true }, code: codes.FailedPrecondition},
		"storage holds none": {setup: func(n *node) { n.storeContent = "iso,vztmpl" }, code: codes.FailedPrecondition},
	} {
		t.Run(name, func(t *testing.T) {
			s, n := site(t)
			if tc.setup != nil {
				tc.setup(n)
			}
			req := freezeReq("k1")
			if tc.edit != nil {
				tc.edit(req)
			}
			if _, err := s.StartOperation(context.Background(), req); status.Code(err) != tc.code {
				t.Fatalf("err %v", err)
			}
			if n.called("POST") != 0 || n.called("DELETE") != 0 {
				t.Fatalf("a refused freeze reached the node: %v", n.calls)
			}
			if st, _ := s.runs.load(req.IdempotencyKey); st != nil {
				t.Fatalf("a refusal left a run: %+v", st)
			}
		})
	}
}

func TestADryRunChangesNothing(t *testing.T) {
	s, n := site(t)
	req := freezeReq("")
	req.DryRun, req.Reservation = true, ""
	if op := start(t, s, req); !op.Done || op.State != "succeeded" {
		t.Fatalf("op: %+v", op)
	}
	if slices.ContainsFunc(n.calls, func(c string) bool { return !strings.HasPrefix(c, "GET ") }) {
		t.Fatalf("calls: %v", n.calls)
	}
}

func TestTheVerifyWaitComesFromTheEnvironment(t *testing.T) {
	t.Setenv("CARREL_FREEZE_VERIFY_WAIT", "60")
	s, _ := site(t)
	if s.verifyWait != time.Minute || s.problem != "" {
		t.Fatalf("wait %v problem %q", s.verifyWait, s.problem)
	}
	t.Setenv("CARREL_FREEZE_VERIFY_WAIT", "soon")
	if s, _ := site(t); s.problem == "" {
		t.Fatal("a bad wait was taken")
	}
	t.Setenv("CARREL_FREEZE_VERIFY_WAIT", "")
	if s, _ := site(t); s.verifyWait != 1800*time.Second {
		t.Fatalf("default %v", s.verifyWait)
	}
}

// A storage that is no Proxmox Backup Server verifies no backup: the freeze
// goes on once the backup task ended well and the backup is listed (#992).
func TestFreezeOnAStorageThatVerifiesNothing(t *testing.T) {
	for _, typ := range []string{"dir", "nfs"} {
		t.Run(typ, func(t *testing.T) {
			s, n := site(t)
			n.storeType = typ
			// No wait at all: the old rule aborted here at once.
			s.verifyWait = 0
			op := finish(t, s, start(t, s, freezeReq("k1")).IdempotencyKey)
			res := resultOf(t, op)
			b, _ := res["backup"].(map[string]any)
			if op.State != "succeeded" || res["gone"] != true || b["verification"] != "none" || b["volid"] != fileVolid {
				t.Fatalf("op %+v", op)
			}
			if n.exists || n.backups[fileVolid] == nil || n.backups[fileVolid].protected != 1 {
				t.Fatalf("node: exists=%v backups=%+v", n.exists, n.backups)
			}
			if r, _ := s.runs.load("k1"); r == nil || !r.Unverified {
				t.Fatalf("run %+v", r)
			}
		})
	}
}

// The checks that need no verification still hold on such a storage.
func TestAStorageThatVerifiesNothingKeepsTheOtherChecks(t *testing.T) {
	// A failed backup task.
	s, n := site(t)
	n.storeType, n.dumpExit = "dir", "job errors"
	if op := finish(t, s, start(t, s, freezeReq("k1")).IdempotencyKey); op.State != "failed" || !n.exists || n.called("DELETE /nodes/pve/qemu") != 0 {
		t.Fatalf("failed task: %+v", op)
	}
	// A task that ended well with no backup on the storage.
	s, n = site(t)
	n.storeType, n.dumpLeavesNothing = "dir", true
	if op := finish(t, s, start(t, s, freezeReq("k2")).IdempotencyKey); op.State != "failed" || !strings.Contains(op.Error, "not on the storage") || !n.exists {
		t.Fatalf("no backup: %+v", op)
	}
	// A machine that ran during the backup.
	s, n = site(t)
	n.storeType, n.startDuringDump = "dir", true
	if op := finish(t, s, start(t, s, freezeReq("k3")).IdempotencyKey); op.State != "failed" || !n.exists || len(n.backups) != 0 {
		t.Fatalf("started: %+v backups %+v", op, n.backups)
	}
	// A backup that went after the run listed it: the last look before the
	// removal finds it gone.
	s, n = site(t)
	n.storeType = "dir"
	n.onList = func(n *node, i int) {
		if i == 2 {
			n.backups = map[string]*backupEntry{}
		}
	}
	if op := finish(t, s, start(t, s, freezeReq("k4")).IdempotencyKey); op.State != "failed" || !strings.Contains(op.Error, "no longer whole") ||
		!n.exists || n.called("DELETE /nodes/pve/qemu") != 0 {
		t.Fatalf("lost backup: %+v", op)
	}
	// A machine that ran during that last look: the look at the machine comes
	// after it.
	s, n = site(t)
	n.storeType = "dir"
	n.onList = func(n *node, i int) {
		if i == 2 {
			start := fmt.Sprintf("UPID:pve:%08X:%08X:%08X:qmstart:10100:alice@pve:", len(n.tasks)+1, 1, time.Now().Unix())
			n.tasks = append(n.tasks, taskEntry{start, "qmstart", "OK", time.Now().Unix() + 1})
		}
	}
	if op := finish(t, s, start(t, s, freezeReq("k8")).IdempotencyKey); op.State != "failed" || !n.exists || n.called("DELETE /nodes/pve/qemu") != 0 {
		t.Fatalf("started during the last look: %+v", op)
	}
	// A storage that became a Proxmox Backup Server under the same name after
	// the freeze began: its backup has no state, and nothing vouches for it.
	s, n = site(t)
	n.storeType, n.dumpVolid, n.verification = "dir", volid, "absent"
	if op := finish(t, s, start(t, s, freezeReq("k5")).IdempotencyKey); op.State != "failed" || !strings.Contains(op.Error, "is not a file on the storage") ||
		!n.exists || n.called("DELETE /nodes/pve/qemu") != 0 || len(n.backups) != 0 {
		t.Fatalf("storage replaced: %+v backups %+v", op, n.backups)
	}
	// A backup with no size, and one a thaw would not find by the machine's VMID.
	for key, setup := range map[string]func(*node){
		"k6": func(n *node) { n.dumpEmpty = true },
		"k7": func(n *node) { n.dumpVolid = strings.Replace(fileVolid, "-10100-", "-10101-", 1) },
	} {
		s, n = site(t)
		n.storeType = "dir"
		setup(n)
		if op := finish(t, s, start(t, s, freezeReq(key)).IdempotencyKey); op.State != "failed" || !strings.Contains(op.Error, "no size or no volume") ||
			!n.exists || n.called("DELETE /nodes/pve/qemu") != 0 {
			t.Fatalf("%s: %+v", key, op)
		}
	}
}

// On a Proxmox Backup Server nothing changes: a backup with no state is one
// that is not verified yet, and a run the old plugin saved still waits.
func TestAPBSBackupWithNoStateStillWaits(t *testing.T) {
	s, n := site(t)
	n.verification = "absent"
	start(t, s, freezeReq("k1"))
	if op := get(t, s, "k1"); op.Done || op.Message != "verify" || !n.exists {
		t.Fatalf("op: %+v", op)
	}
	r, _ := s.runs.load("k1")
	if r == nil || r.Unverified {
		t.Fatalf("run %+v", r)
	}
	// The type the cluster gives later does not change a run that began on a PBS.
	n.mu.Lock()
	n.storeType = "dir"
	n.mu.Unlock()
	if op := get(t, s, "k1"); op.Done || !n.exists {
		t.Fatalf("the run stopped waiting: %+v", op)
	}
	s.now = func() time.Time { return time.Now().Add(s.verifyWait + time.Second) }
	if op := get(t, s, "k1"); op.State != "failed" || !strings.Contains(op.Error, "not verified in time") || !n.exists {
		t.Fatalf("op %+v", op)
	}
}

func TestAFailedFreezeFollowsTheRemovalTaskOfItsBackup(t *testing.T) {
	s, n := site(t)
	n.verification, n.imgdelTask, n.imgdelPolls = "failed", true, 3
	key := start(t, s, freezeReq("k1")).IdempotencyKey
	var op *pluginpb.Operation
	for i := 0; i < 3; i++ {
		op = get(t, s, key)
	}
	// The removal task still runs: the run stays open and the backup is there.
	if op.Done || op.State != "running" || op.Message != "remove" || len(n.backups) != 1 {
		t.Fatalf("op %+v backups %+v", op, n.backups)
	}
	op = finish(t, s, key)
	if op.State != "failed" || !strings.Contains(op.Error, "verification") || strings.Contains(op.Error, "could not be removed") ||
		!strings.Contains(op.Error, "the backup was removed") || len(n.backups) != 0 {
		t.Fatalf("op %+v backups %+v", op, n.backups)
	}
	if n.called("DELETE /nodes/pve/storage") != 1 {
		t.Fatalf("calls %v", n.calls)
	}
}

func TestAFailedFreezeReportsABackupWhoseRemovalTaskFailed(t *testing.T) {
	s, n := site(t)
	n.verification, n.imgdelTask, n.imgdelExit = "failed", true, "permission check failed - missing Datastore.Prune"
	op := finish(t, s, start(t, s, freezeReq("k1")).IdempotencyKey)
	if op.State != "failed" || !strings.Contains(op.Error, "could not be removed") || !strings.Contains(op.Error, "Datastore.Prune") ||
		strings.Contains(op.Error, "was removed") || len(n.backups) != 1 {
		t.Fatalf("op %+v backups %+v", op, n.backups)
	}
}

func TestACancelledFreezeStaysCancelledWhileItsBackupIsRemoved(t *testing.T) {
	s, n := site(t)
	n.verification, n.imgdelTask, n.imgdelPolls = "pending", true, 2
	start(t, s, freezeReq("k1"))
	op, err := s.Cancel(context.Background(), &pluginpb.CancelRequest{IdempotencyKey: "k1"})
	if err != nil || op.Done || op.Message != "remove" {
		t.Fatalf("cancel: %+v %v", op, err)
	}
	// A second cancel does not start another removal.
	if _, err := s.Cancel(context.Background(), &pluginpb.CancelRequest{IdempotencyKey: "k1"}); err != nil {
		t.Fatal(err)
	}
	op = finish(t, s, "k1")
	if op.State != "cancelled" || len(n.backups) != 0 || n.called("DELETE /nodes/pve/storage") != 1 {
		t.Fatalf("op %+v calls %v", op, n.calls)
	}
}
