package tag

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
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/NYCU-WinLab/carrel/internal/pluginpb"
)

const testToken = "carrel@pve!tag=secret"

// fakeGuest is a guest of the fake PVE. The digest changes with every write.
type fakeGuest struct {
	kind   string // qemu or lxc
	tags   string
	digest int
}

// fakePVE is the part of the PVE API the plugin calls, over TLS. It keeps
// guests, counts requests, and can lose an answer, refuse a request or fail
// a read. The plugin starts no task, so it has none.
type fakePVE struct {
	srv *httptest.Server

	mu     sync.Mutex
	guests map[int]*fakeGuest
	privs  map[string]int
	gets   int
	puts   int // PUT requests that arrived, applied or not
	forms  []url.Values

	getFail          int              // answer this many guest config reads with a 500
	failGetsAfterPut int              // after a PUT, answer this many reads with a 500
	putAbort         bool             // apply the next PUT, then drop the connection: the answer is lost
	putDrop          bool             // drop the next PUT without applying it
	putRefuse        *pveError        // refuse the next PUT
	beforePut        func(*fakeGuest) // runs when a PUT arrives, before the digest check
}

var configPath = regexp.MustCompile(`^/api2/json/nodes/([^/]+)/(qemu|lxc)/(\d+)/config$`)

func newFakePVE(t *testing.T) *fakePVE {
	f := &fakePVE{
		guests: map[int]*fakeGuest{
			101: {kind: "qemu", tags: "web", digest: 1},
			102: {kind: "lxc", digest: 1},
		},
		privs: map[string]int{"VM.Audit": 1, "VM.Config.Options": 1, "VM.Snapshot": 1},
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func reply(w http.ResponseWriter, status int, data any, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]any{"data": data}
	if message != "" {
		body["message"] = message
	}
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakePVE) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "PVEAPIToken="+testToken {
		reply(w, 401, nil, "no ticket")
		return
	}
	if r.URL.Path == "/api2/json/access/permissions" {
		if r.URL.Query().Get("path") != "/vms" {
			reply(w, 400, nil, "path")
			return
		}
		reply(w, 200, map[string]any{"/vms": f.privs}, "")
		return
	}
	m := configPath.FindStringSubmatch(r.URL.Path)
	if m == nil {
		reply(w, 404, nil, "no such path")
		return
	}
	vmid, _ := strconv.Atoi(m[3])
	g := f.guests[vmid]
	if m[1] != "pve1" || g == nil || g.kind != m[2] {
		reply(w, 500, nil, fmt.Sprintf("Configuration file 'nodes/%s/%s/%d.conf' does not exist", m[1], m[2], vmid))
		return
	}
	switch r.Method {
	case http.MethodGet:
		f.gets++
		if f.getFail > 0 {
			f.getFail--
			reply(w, 500, nil, "pveproxy is busy")
			return
		}
		data := map[string]any{"digest": fmt.Sprintf("d%d", g.digest), "memory": 2048}
		if g.tags != "" {
			data["tags"] = g.tags
		}
		reply(w, 200, data, "")
	case http.MethodPut:
		f.puts++
		f.getFail = f.failGetsAfterPut
		_ = r.ParseForm()
		f.forms = append(f.forms, r.PostForm)
		if f.beforePut != nil {
			f.beforePut(g)
		}
		if f.putDrop {
			f.putDrop = false
			panic(http.ErrAbortHandler)
		}
		if f.putRefuse != nil {
			e := f.putRefuse
			f.putRefuse = nil
			reply(w, e.Status, nil, e.Message)
			return
		}
		if r.PostForm.Get("digest") != fmt.Sprintf("d%d", g.digest) {
			reply(w, 500, nil, "detected modified configuration - file changed by other user! Try again.")
			return
		}
		if r.PostForm.Get("delete") == "tags" {
			g.tags = ""
		} else {
			g.tags = r.PostForm.Get("tags")
		}
		g.digest++
		if f.putAbort {
			f.putAbort = false
			panic(http.ErrAbortHandler)
		}
		reply(w, 200, nil, "")
	}
}

// harness is a plugin server on a fake PVE and a state directory.
type harness struct {
	t    *testing.T
	fake *fakePVE
	cfg  Config
	dir  string
	s    *Server
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	fake := newFakePVE(t)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fake.srv.Certificate().Raw})
	if err := os.WriteFile(ca, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := Config{URL: fake.srv.URL, Token: testToken, Node: "pve1", CA: ca}
	return &harness{t: t, fake: fake, cfg: cfg, dir: state, s: newServer(cfg, state)}
}

// restart is a new plugin process on the same state directory.
func (h *harness) restart() { h.s = newServer(h.cfg, h.dir) }

// runs counts the runs the state directory keeps.
func (h *harness) runs() int {
	files, err := filepath.Glob(filepath.Join(h.dir, "*"))
	if err != nil {
		h.t.Fatal(err)
	}
	return len(files)
}

func (h *harness) calls() (gets, puts int) {
	h.fake.mu.Lock()
	defer h.fake.mu.Unlock()
	return h.fake.gets, h.fake.puts
}

func (h *harness) guestTags(vmid int) string {
	h.fake.mu.Lock()
	defer h.fake.mu.Unlock()
	return h.fake.guests[vmid].tags
}

// start is a StartRequest as carrel sends it: machine 101 is a vm, 102 a ct.
func start(key, op, name string, vmid int) *pluginpb.StartRequest {
	kind := map[int]string{101: "vm", 102: "ct"}[vmid]
	return &pluginpb.StartRequest{
		IdempotencyKey: key,
		Operation:      op,
		Params:         fmt.Sprintf(`{"machine":"m%d","name":%q}`, vmid, name),
		Reservation:    "rec-" + key,
		Machine:        fmt.Sprintf(`{"vmid":%d,"kind":%q,"node":"carrel01","power_state":"running"}`, vmid, kind),
	}
}

func (h *harness) do(req *pluginpb.StartRequest) (*pluginpb.Operation, error) {
	return h.s.StartOperation(context.Background(), req)
}

func (h *harness) must(req *pluginpb.StartRequest) *pluginpb.Operation {
	h.t.Helper()
	op, err := h.do(req)
	if err != nil {
		h.t.Fatalf("start %s %s: %v", req.Operation, req.IdempotencyKey, err)
	}
	return op
}

func wantCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("error %v, want code %s", err, want)
	}
}

func tagsOf(t *testing.T, op *pluginpb.Operation) []string {
	t.Helper()
	var r struct {
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal([]byte(op.Result), &r); err != nil {
		t.Fatalf("result %q: %v", op.Result, err)
	}
	return r.Tags
}

func wantSucceeded(t *testing.T, op *pluginpb.Operation, tags ...string) {
	t.Helper()
	if op.State != "succeeded" || !op.Done || op.Progress != 100 || op.Error != "" {
		t.Fatalf("operation: %+v", op)
	}
	if got := tagsOf(t, op); len(got)+len(tags) > 0 && !reflect.DeepEqual(got, tags) {
		t.Fatalf("tags %v, want %v", got, tags)
	}
}

// A start, polled to succeeded, and the same key again answering the same.
func TestAddThenTheSameKeyAnswersTheSame(t *testing.T) {
	h := newHarness(t)
	first := h.must(start("k1", "add", "db", 101))
	wantSucceeded(t, first, "web", "db")
	if got := h.guestTags(101); got != "web;db" {
		t.Fatalf("guest tags %q", got)
	}
	_, puts := h.calls()
	form := h.fake.forms[0]
	if puts != 1 || form.Get("tags") != "web;db" || form.Get("digest") != "d1" {
		t.Fatalf("puts %d, form %v", puts, form)
	}
	// The machine changed since: a known key still answers its own run.
	h.fake.mu.Lock()
	h.fake.guests[101].tags = "web"
	h.fake.mu.Unlock()
	gets, _ := h.calls()
	again := h.must(start("k1", "add", "db", 101))
	polled, err := h.s.GetOperation(context.Background(), &pluginpb.GetRequest{IdempotencyKey: "k1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []*pluginpb.Operation{again, polled} {
		if !reflect.DeepEqual(first.String(), op.String()) {
			t.Fatalf("answer changed: %v, then %v", first, op)
		}
	}
	if g, p := h.calls(); g != gets || p != 1 {
		t.Fatalf("a known key called PVE: gets %d to %d, puts %d", gets, g, p)
	}
}

// A known key is answered before any other check, so a retry with a
// request that would be refused still gets the run's answer.
func TestAKnownKeyIsAnsweredBeforeAnyCheck(t *testing.T) {
	h := newHarness(t)
	first := h.must(start("k1", "add", "db", 101))
	bad := &pluginpb.StartRequest{IdempotencyKey: "k1", Operation: "add", Params: `not json`}
	again, err := h.do(bad)
	if err != nil || again.String() != first.String() {
		t.Fatalf("answer %v, %v", again, err)
	}
}

// A known key sent for another operation is refused.
func TestAKnownKeyForAnotherOperationIsRefused(t *testing.T) {
	h := newHarness(t)
	h.must(start("k1", "add", "db", 101))
	_, err := h.do(start("k1", "remove", "db", 101))
	wantCode(t, err, codes.InvalidArgument)
	if got := h.guestTags(101); got != "web;db" {
		t.Fatalf("guest tags %q", got)
	}
}

// A done run survives a restart and answers the same without PVE.
func TestADoneRunSurvivesARestart(t *testing.T) {
	h := newHarness(t)
	first := h.must(start("k1", "add", "db", 101))
	h.restart()
	gets, puts := h.calls()
	polled, err := h.s.GetOperation(context.Background(), &pluginpb.GetRequest{IdempotencyKey: "k1"})
	if err != nil || polled.String() != first.String() {
		t.Fatalf("polled %v, %v", polled, err)
	}
	if g, p := h.calls(); g != gets || p != puts {
		t.Fatal("a done run called PVE")
	}
}

// A restart mid run: the answer to the write is lost and the plugin cannot
// read the guest either. The run is saved and not done. The next process
// finds the change on the guest and does not write again.
func TestARestartMidRunFindsTheChange(t *testing.T) {
	h := newHarness(t)
	h.fake.putAbort = true
	h.fake.failGetsAfterPut = 1
	_, err := h.do(start("k1", "add", "db", 101))
	wantCode(t, err, codes.Unavailable)
	if h.runs() != 1 || h.guestTags(101) != "web;db" {
		t.Fatalf("runs %d, guest tags %q", h.runs(), h.guestTags(101))
	}
	h.restart()
	op := h.must(start("k1", "add", "db", 101))
	wantSucceeded(t, op, "web", "db")
	if _, puts := h.calls(); puts != 1 {
		t.Fatalf("puts %d, want 1", puts)
	}
}

// A restart mid run where the write never reached PVE: the next process
// writes it, once.
func TestARestartMidRunWritesAWriteThatNeverArrived(t *testing.T) {
	h := newHarness(t)
	h.fake.putDrop = true
	h.fake.failGetsAfterPut = 1
	_, err := h.do(start("k1", "add", "db", 101))
	wantCode(t, err, codes.Unavailable)
	if h.guestTags(101) != "web" {
		t.Fatalf("guest tags %q", h.guestTags(101))
	}
	h.restart()
	op, err := h.s.GetOperation(context.Background(), &pluginpb.GetRequest{IdempotencyKey: "k1"})
	if err != nil {
		t.Fatal(err)
	}
	wantSucceeded(t, op, "web", "db")
	if _, puts := h.calls(); puts != 2 || h.guestTags(101) != "web;db" {
		t.Fatalf("puts %d, guest tags %q", puts, h.guestTags(101))
	}
}

// A lost answer: the write reached PVE and the answer did not come back.
// The plugin reads the guest, sees the change and does not send it again.
func TestALostAnswerIsNotSentAgain(t *testing.T) {
	h := newHarness(t)
	h.fake.putAbort = true
	op := h.must(start("k1", "add", "db", 101))
	wantSucceeded(t, op, "web", "db")
	if _, puts := h.calls(); puts != 1 {
		t.Fatalf("puts %d, want 1: the plugin or its HTTP client sent the write again", puts)
	}
	h.restart()
	wantSucceeded(t, h.must(start("k1", "add", "db", 101)), "web", "db")
	if _, puts := h.calls(); puts != 1 {
		t.Fatalf("puts %d after a restart", puts)
	}
}

// The digest makes a concurrent change fail the write instead of being
// overwritten.
func TestAConcurrentChangeFailsTheWrite(t *testing.T) {
	h := newHarness(t)
	h.fake.beforePut = func(g *fakeGuest) {
		g.tags += ";other"
		g.digest++
	}
	op := h.must(start("k1", "add", "db", 101))
	if op.State != "failed" || op.ErrorCode != "conflict" || !op.Done {
		t.Fatalf("operation: %+v", op)
	}
	if got := h.guestTags(101); got != "web;other" {
		t.Fatalf("guest tags %q: the concurrent change was overwritten", got)
	}
	// The failed run is kept and answers the same.
	h.fake.beforePut = nil
	again := h.must(start("k1", "add", "db", 101))
	if again.String() != op.String() {
		t.Fatalf("answer changed: %v, then %v", op, again)
	}
	if _, puts := h.calls(); puts != 1 {
		t.Fatalf("puts %d", puts)
	}
}

// A request PVE refuses fails the operation and leaves the guest as it was.
func TestARequestPVERefusesFailsTheOperation(t *testing.T) {
	cases := []struct {
		name   string
		refuse pveError
		code   string
		detail string
	}{
		{"permission", pveError{403, "Permission check failed (/vms/101, VM.Config.Options)"}, "", `{"made_nothing":true}`},
		{"invalid", pveError{400, "Parameter verification failed. tags: invalid format"}, "invalid", `{"made_nothing":true,"recovery":"revise_request"}`},
		{"gone", pveError{404, "no such guest"}, "not_found", `{"made_nothing":true}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.fake.putRefuse = &c.refuse
			op := h.must(start("k1", "add", "db", 101))
			if op.State != "failed" || !op.Done || op.ErrorCode != c.code || op.ErrorDetails != c.detail || !strings.Contains(op.Error, c.refuse.Message) {
				t.Fatalf("operation: %+v", op)
			}
			if op.Result != "" || h.guestTags(101) != "web" {
				t.Fatalf("result %q, guest tags %q", op.Result, h.guestTags(101))
			}
			h.restart()
			if again := h.must(start("k1", "add", "db", 101)); again.String() != op.String() {
				t.Fatalf("answer changed: %v, then %v", op, again)
			}
		})
	}
}

// A remove PVE refuses leaves the tag on the guest, so it never says
// made_nothing: carrel must keep the record of a tag that still exists.
func TestARefusedRemoveKeepsTheRecord(t *testing.T) {
	cases := []struct {
		name   string
		refuse pveError
		code   string
		detail string
	}{
		{"conflict", pveError{500, "config file has been modified by another process (digest mismatch)"}, "conflict", ""},
		{"permission", pveError{403, "Permission check failed (/vms/101, VM.Config.Options)"}, "", ""},
		{"invalid", pveError{400, "Parameter verification failed. tags: invalid format"}, "invalid", `{"recovery":"revise_request"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.fake.guests[101].tags = "web;db"
			h.fake.putRefuse = &c.refuse
			op := h.must(start("k1", "remove", "db", 101))
			if op.State != "failed" || !op.Done || op.ErrorCode != c.code || op.ErrorDetails != c.detail || strings.Contains(op.ErrorDetails, "made_nothing") {
				t.Fatalf("operation: %+v", op)
			}
			if h.guestTags(101) != "web;db" {
				t.Fatalf("guest tags %q", h.guestTags(101))
			}
		})
	}
}

// An object operation without a reservation is refused, and nothing runs.
func TestAMissingReservationIsRefused(t *testing.T) {
	h := newHarness(t)
	for _, op := range []string{"add", "remove"} {
		for _, dry := range []bool{false, true} {
			req := start("k-"+op, op, "web", 101)
			req.Reservation, req.DryRun = "", dry
			_, err := h.do(req)
			wantCode(t, err, codes.InvalidArgument)
		}
	}
	if gets, puts := h.calls(); gets != 0 || puts != 0 || h.runs() != 0 || h.guestTags(101) != "web" {
		t.Fatalf("a refused start ran: gets %d, puts %d, runs %d", gets, puts, h.runs())
	}
}

// A dry run is answered done, changes nothing and saves nothing.
func TestADryRunChangesNothing(t *testing.T) {
	h := newHarness(t)
	add := start("", "add", "db", 101)
	add.DryRun = true
	wantSucceeded(t, h.must(add), "web", "db")
	remove := start("", "remove", "web", 101)
	remove.DryRun = true
	wantSucceeded(t, h.must(remove))
	absent := start("", "remove", "db", 101)
	absent.DryRun = true
	if op := h.must(absent); op.State != "failed" || op.ErrorCode != "not_found" || !op.Done {
		t.Fatalf("operation: %+v", op)
	}
	present := start("", "add", "web", 101)
	present.DryRun = true
	_, err := h.do(present)
	wantCode(t, err, codes.FailedPrecondition)
	if _, puts := h.calls(); puts != 0 || h.runs() != 0 || h.guestTags(101) != "web" {
		t.Fatalf("a dry run changed something: puts %d, runs %d, guest tags %q", puts, h.runs(), h.guestTags(101))
	}
	// The key of a dry run is not a run: a real start with it still runs.
	real := start("k1", "add", "db", 101)
	real.DryRun = true
	h.must(real)
	real.DryRun = false
	wantSucceeded(t, h.must(real), "web", "db")
}

// Probe names every privilege the token lacks and the script that fixes it.
func TestProbeNamesWhatIsMissing(t *testing.T) {
	h := newHarness(t)
	probe := func() *pluginpb.ProbeResponse {
		r, err := h.s.Probe(context.Background(), &pluginpb.ProbeRequest{})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := probe(); !r.Supported || r.Reason != "" {
		t.Fatalf("probe: %+v", r)
	}
	delete(h.fake.privs, "VM.Config.Options")
	r := probe()
	if r.Supported || !strings.Contains(r.Reason, "VM.Config.Options") || strings.Contains(r.Reason, "VM.Audit") || !strings.Contains(r.Reason, "scripts/configure-tag-plugin.py") {
		t.Fatalf("probe: %+v", r)
	}
	delete(h.fake.privs, "VM.Audit")
	if r := probe(); r.Supported || !strings.Contains(r.Reason, "VM.Audit") || !strings.Contains(r.Reason, "VM.Config.Options") {
		t.Fatalf("probe: %+v", r)
	}
	// The privilege that power would need is not asked for.
	if strings.Contains(strings.Join(privileges, " "), "VM.PowerMgmt") {
		t.Fatal("the plugin asks for power")
	}
}

// Probe says why the API cannot be used: no token, no CA, no answer.
func TestProbeSaysWhyTheAPICannotBeUsed(t *testing.T) {
	h := newHarness(t)
	for name, c := range map[string]struct {
		edit func(*Config)
		want string
	}{
		"token": {func(c *Config) { c.Token = "" }, "CARREL_PVE_TOKEN"},
		"node":  {func(c *Config) { c.Node = "" }, "CARREL_PVE_NODE"},
		"ca":    {func(c *Config) { c.CA = "/nonexistent/ca.pem" }, "PVE CA"},
		"wrong": {func(c *Config) { c.Token = "carrel@pve!tag=wrong" }, "401"},
	} {
		cfg := h.cfg
		c.edit(&cfg)
		r, err := newServer(cfg, h.dir).Probe(context.Background(), &pluginpb.ProbeRequest{})
		if err != nil || r.Supported || !strings.Contains(r.Reason, c.want) {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
	}
	if r, _ := newServer(h.cfg, "").Probe(context.Background(), &pluginpb.ProbeRequest{}); r.Supported || !strings.Contains(r.Reason, "STATE_DIRECTORY") {
		t.Errorf("no state directory: %+v", r)
	}
	h.fake.srv.Close()
	if r, _ := h.s.Probe(context.Background(), &pluginpb.ProbeRequest{}); r.Supported || r.Reason == "" {
		t.Errorf("closed API: %+v", r)
	}
}

// A start the plugin refuses changes nothing and keeps nothing.
func TestARefusedStartKeepsNothing(t *testing.T) {
	h := newHarness(t)
	long := strings.Repeat("a", 33)
	for _, name := range []string{"", "a", "Web", "1db", "-db", "db_x", "db x", "db;x", long} {
		_, err := h.do(start("k-"+name, "add", name, 101))
		wantCode(t, err, codes.InvalidArgument)
	}
	_, err := h.do(start("k1", "frobnicate", "db", 101))
	wantCode(t, err, codes.InvalidArgument)
	_, err = h.do(start("", "add", "db", 101))
	wantCode(t, err, codes.InvalidArgument)
	for _, machine := range []string{``, `{}`, `{"vmid":0,"kind":"vm"}`, `{"vmid":101,"kind":"container"}`, `[]`} {
		req := start("k2", "add", "db", 101)
		req.Machine = machine
		_, err = h.do(req)
		wantCode(t, err, codes.InvalidArgument)
	}
	_, err = h.do(start("k3", "add", "web", 101))
	wantCode(t, err, codes.FailedPrecondition)
	_, err = h.do(start("k4", "add", "db", 103))
	if status.Code(err) != codes.InvalidArgument {
		wantCode(t, err, codes.FailedPrecondition)
	}
	h.fake.getFail = 1
	_, err = h.do(start("k5", "add", "db", 101))
	wantCode(t, err, codes.Unavailable)
	if _, puts := h.calls(); puts != 0 || h.runs() != 0 || h.guestTags(101) != "web" {
		t.Fatalf("a refused start ran: puts %d, runs %d, guest tags %q", puts, h.runs(), h.guestTags(101))
	}
	// A guest PVE does not know is a refusal, not an outage.
	h.fake.mu.Lock()
	delete(h.fake.guests, 102)
	h.fake.mu.Unlock()
	_, err = h.do(start("k6", "add", "db", 102))
	wantCode(t, err, codes.FailedPrecondition)
}

// A plugin without its token refuses, and nothing runs.
func TestAnUnsetPluginRefuses(t *testing.T) {
	h := newHarness(t)
	h.cfg.Token = ""
	h.restart()
	_, err := h.do(start("k1", "add", "db", 101))
	wantCode(t, err, codes.FailedPrecondition)
	if gets, _ := h.calls(); gets != 0 || h.runs() != 0 {
		t.Fatal("an unset plugin called PVE")
	}
}

// remove keeps the other tags, and the last tag goes with delete.
func TestRemove(t *testing.T) {
	h := newHarness(t)
	h.fake.guests[101].tags = "web;db;cache"
	wantSucceeded(t, h.must(start("k1", "remove", "db", 101)), "web", "cache")
	if got := h.guestTags(101); got != "web;cache" {
		t.Fatalf("guest tags %q", got)
	}
	wantSucceeded(t, h.must(start("k2", "remove", "web", 101)), "cache")
	wantSucceeded(t, h.must(start("k3", "remove", "cache", 101)))
	last := h.fake.forms[len(h.fake.forms)-1]
	if last.Get("delete") != "tags" || last.Has("tags") || last.Get("digest") == "" {
		t.Fatalf("the last tag went with %v", last)
	}
	if h.guestTags(101) != "" {
		t.Fatalf("guest tags %q", h.guestTags(101))
	}
}

// A tag that is not on the machine fails as not_found, so carrel can drop
// its record. The failed run is kept and nothing is written.
func TestRemoveOfAnAbsentTagIsNotFound(t *testing.T) {
	h := newHarness(t)
	op := h.must(start("k1", "remove", "db", 101))
	if op.State != "failed" || op.ErrorCode != "not_found" || !op.Done || op.Error == "" || op.ErrorDetails != `{"made_nothing":true}` {
		t.Fatalf("operation: %+v", op)
	}
	if _, puts := h.calls(); puts != 0 || h.runs() != 1 {
		t.Fatalf("puts %d, runs %d", puts, h.runs())
	}
	if again := h.must(start("k1", "remove", "db", 101)); again.String() != op.String() {
		t.Fatalf("answer changed: %v, then %v", op, again)
	}
}

// A container and a vm are 2 PVE paths.
func TestAContainerUsesTheLXCPath(t *testing.T) {
	h := newHarness(t)
	wantSucceeded(t, h.must(start("k1", "add", "db", 102)), "db")
	if got := h.guestTags(102); got != "db" {
		t.Fatalf("guest tags %q", got)
	}
}

// PVE reads "," and spaces as well as ";" and a tag differs by case only.
func TestAddKeepsTheTagsThatAreThere(t *testing.T) {
	h := newHarness(t)
	h.fake.guests[101].tags = "Web, ops;Db"
	_, err := h.do(start("k1", "add", "db", 101))
	wantCode(t, err, codes.FailedPrecondition)
	wantSucceeded(t, h.must(start("k2", "add", "cache", 101)), "Web", "ops", "Db", "cache")
	if got := h.guestTags(101); got != "Web;ops;Db;cache" {
		t.Fatalf("guest tags %q", got)
	}
}

// list reads, answers done in its first reply and keeps no run.
func TestListAnswersDoneAndKeepsNothing(t *testing.T) {
	h := newHarness(t)
	req := &pluginpb.StartRequest{IdempotencyKey: "k1", Operation: "list", Params: `{"machine":"m101"}`,
		Machine: `{"vmid":101,"kind":"vm","node":"carrel01"}`}
	wantSucceeded(t, h.must(req), "web")
	req.IdempotencyKey, req.Machine = "", `{"vmid":102,"kind":"ct"}`
	wantSucceeded(t, h.must(req))
	if _, puts := h.calls(); puts != 0 || h.runs() != 0 {
		t.Fatalf("puts %d, runs %d", puts, h.runs())
	}
	h.fake.getFail = 1
	_, err := h.do(req)
	wantCode(t, err, codes.Unavailable)
}

// GetOperation is NOT_FOUND only for a key the plugin never had, and Cancel
// returns a done run as it is.
func TestGetAndCancel(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	_, err := h.s.GetOperation(ctx, &pluginpb.GetRequest{IdempotencyKey: "nope"})
	wantCode(t, err, codes.NotFound)
	_, err = h.s.Cancel(ctx, &pluginpb.CancelRequest{IdempotencyKey: "nope"})
	wantCode(t, err, codes.NotFound)
	done := h.must(start("k1", "add", "db", 101))
	cancelled, err := h.s.Cancel(ctx, &pluginpb.CancelRequest{IdempotencyKey: "k1"})
	if err != nil || cancelled.String() != done.String() {
		t.Fatalf("cancel of a done run: %v, %v", cancelled, err)
	}
	// A run saved and not done: cancelled when the guest does not show it.
	h.fake.putDrop, h.fake.failGetsAfterPut = true, 1
	_, err = h.do(start("k2", "add", "cache", 101))
	wantCode(t, err, codes.Unavailable)
	h.fake.getFail = 1
	_, err = h.s.Cancel(ctx, &pluginpb.CancelRequest{IdempotencyKey: "k2"})
	wantCode(t, err, codes.Unavailable)
	op, err := h.s.Cancel(ctx, &pluginpb.CancelRequest{IdempotencyKey: "k2"})
	if err != nil || op.State != "cancelled" || !op.Done {
		t.Fatalf("cancel: %v, %v", op, err)
	}
	// And succeeded when it does.
	h.fake.putAbort, h.fake.failGetsAfterPut = true, 1
	_, err = h.do(start("k3", "add", "ops", 101))
	wantCode(t, err, codes.Unavailable)
	op, err = h.s.Cancel(ctx, &pluginpb.CancelRequest{IdempotencyKey: "k3"})
	if err != nil {
		t.Fatal(err)
	}
	wantSucceeded(t, op, "web", "db", "ops")
}

// Operations serialize: 2 adds to one guest both land, none fails on the
// digest, and -race stays quiet.
func TestConcurrentAddsBothLand(t *testing.T) {
	h := newHarness(t)
	var wg sync.WaitGroup
	for i, name := range []string{"db", "cache", "ops", "mon"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			op, err := h.do(start(fmt.Sprintf("k%d", i), "add", name, 101))
			if err != nil || op.State != "succeeded" {
				t.Errorf("%s: %v, %v", name, op, err)
			}
		}()
	}
	wg.Wait()
	got := splitTags(h.guestTags(101))
	if len(got) != 5 {
		t.Fatalf("guest tags %v", got)
	}
}

// Describe is constants: it names the contract, 3 member tools, the quota
// and the object, and answers with no PVE and no state.
func TestDescribe(t *testing.T) {
	s := newServer(Config{}, "")
	d, err := s.Describe(context.Background(), &pluginpb.DescribeRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "tag" || d.Contract != 1 || d.Version == "" || len(d.Operations) != 3 {
		t.Fatalf("describe: %+v", d)
	}
	for _, op := range d.Operations {
		var schema struct {
			Properties map[string]struct {
				Pattern string `json:"pattern"`
			} `json:"properties"`
			Required             []string `json:"required"`
			AdditionalProperties *bool    `json:"additionalProperties"`
		}
		if err := json.Unmarshal([]byte(op.ParamsSchema), &schema); err != nil {
			t.Fatalf("%s: %v", op.Name, err)
		}
		if !op.Member || !reflect.DeepEqual(schema.Required[:1], []string{"machine"}) || schema.AdditionalProperties == nil || *schema.AdditionalProperties {
			t.Errorf("%s: %+v", op.Name, op)
		}
		if op.ObjectEffect != "list" && (schema.Properties["name"].Pattern != namePattern || op.ObjectParam != "name" || !op.DryRun) {
			t.Errorf("%s: %+v", op.Name, op)
		}
		if op.ObjectEffect == "list" && (!op.ReadOnly || op.ObjectParam != "") {
			t.Errorf("%s: %+v", op.Name, op)
		}
	}
	if len(d.Quota) != 1 || d.Quota[0].Name != "tags" || d.Quota[0].DefaultLimit != 8 || d.Quota[0].Measured {
		t.Fatalf("quota: %+v", d.Quota)
	}
	if len(d.Objects) != 1 || d.Objects[0].Name != "tag" || d.Objects[0].Disk || len(d.Objects[0].Holds) != 0 ||
		len(d.Objects[0].Charges) != 1 || d.Objects[0].Charges[0].Amount != 1 || d.Objects[0].Charges[0].Dimension != "tags" {
		t.Fatalf("objects: %+v", d.Objects)
	}
	for name, want := range map[string]bool{"db": true, "a-1": true, "a": false, "A1": false, "1a": false, "a_b": false, strings.Repeat("a", 33): false} {
		if nameRE.MatchString(name) != want {
			t.Errorf("name %q: want %v", name, want)
		}
	}
}
