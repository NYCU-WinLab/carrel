// Package tag is the carrel plugin that lets members label their own
// machines with Proxmox VE tags. A tag is an object carrel keeps a record
// of, so a tenant's quota limits how many it holds.
//
// Every operation is one short, synchronous PVE call: no Proxmox task is
// started. The plugin keeps each run in $STATE_DIRECTORY before it writes
// the guest, and finds out what a run did by reading the guest again.
package tag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/NYCU-WinLab/carrel/internal/pluginpb"
)

// Version is set at build time.
var Version = "0.1.0"

const (
	// Contract is the plugin contract revision this plugin is built against.
	Contract = 1

	pluginName = "tag"
	opAdd      = "add"
	opRemove   = "remove"
	opList     = "list"
	kindTag    = "tag"
	dimension  = "tags"

	// namePattern is the tag names members may use.
	namePattern = `^[a-z][a-z0-9-]{1,31}$`

	// configureScript makes the token and the env file.
	configureScript = "scripts/configure-tag-plugin.py"
)

var nameRE = regexp.MustCompile(namePattern)

// privileges the token must hold on /vms: VM.Audit reads the config,
// VM.Config.Options writes the tags. Power stays with carrel.
var privileges = []string{"VM.Audit", "VM.Config.Options"}

const machineProp = `"machine":{"type":"string","description":"The machine to label, by name."}`

const nameSchema = `{"type":"object","properties":{` + machineProp + `,"name":{"type":"string","pattern":"` + namePattern + `","description":"The tag: a lower case letter, then lower case letters, digits or hyphens, 2 to 32 characters."}},"required":["machine","name"],"additionalProperties":false}`

const listSchema = `{"type":"object","properties":{` + machineProp + `},"required":["machine"],"additionalProperties":false}`

// Describe answers from constants: no network, no state.
func Describe() *pluginpb.DescribeResponse {
	return &pluginpb.DescribeResponse{
		Name:     pluginName,
		Version:  Version,
		Contract: Contract,
		Operations: []*pluginpb.OperationType{
			{
				Name:         opAdd,
				Description:  "Add a tag to one of your machines. The tag shows in the Proxmox VE console. A tenant holds a limited number of tags.",
				ParamsSchema: nameSchema,
				Member:       true,
				Idempotent:   true,
				Toolset:      "machines",
				DryRun:       true,
				ObjectKind:   kindTag,
				ObjectEffect: "create",
				ObjectParam:  "name",
			},
			{
				Name:         opRemove,
				Description:  "Remove a tag from one of your machines.",
				ParamsSchema: nameSchema,
				Member:       true,
				Destructive:  true,
				Idempotent:   true,
				Toolset:      "machines",
				DryRun:       true,
				ObjectKind:   kindTag,
				ObjectEffect: "delete",
				ObjectParam:  "name",
			},
			{
				Name:         opList,
				Description:  "List the tags of one of your machines.",
				ParamsSchema: listSchema,
				Member:       true,
				ReadOnly:     true,
				Idempotent:   true,
				Toolset:      "machines",
				ObjectKind:   kindTag,
				ObjectEffect: "list",
			},
		},
		Quota: []*pluginpb.QuotaDimension{
			{Name: dimension, DefaultLimit: 8, Unit: "tags"},
		},
		Objects: []*pluginpb.ObjectKind{
			{Name: kindTag, Charges: []*pluginpb.Charge{{Dimension: dimension, Amount: 1}}},
		},
	}
}

func operationType(name string) *pluginpb.OperationType {
	for _, op := range Describe().Operations {
		if op.Name == name {
			return op
		}
	}
	return nil
}

// Server is the plugin service.
type Server struct {
	pluginpb.UnimplementedPluginServer
	pve   *pve
	store store
	// mu serializes the operations: 2 changes to one guest read the digest
	// one after the other, and a key never runs twice at once.
	mu sync.Mutex
}

// NewServer reads the environment: CARREL_PVE_* for the API, and
// STATE_DIRECTORY for the runs.
func NewServer() *Server {
	return newServer(ConfigFromEnv(), os.Getenv("STATE_DIRECTORY"))
}

func newServer(cfg Config, stateDir string) *Server {
	return &Server{pve: &pve{cfg: cfg}, store: store{dir: stateDir}}
}

// Problem says why this node cannot run the plugin, or "" when it can.
func Problem(s *Server) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return s.problem(ctx)
}

func (s *Server) problem(ctx context.Context) string {
	if s.store.dir == "" {
		return "STATE_DIRECTORY is not set: run the plugin as its systemd unit"
	}
	if st, err := os.Stat(s.store.dir); err != nil || !st.IsDir() {
		return fmt.Sprintf("the state directory %s is not usable", s.store.dir)
	}
	if m := s.pve.cfg.missing(); m != "" {
		return fmt.Sprintf("%s: run %s", m, configureScript)
	}
	have, err := s.pve.permissions(ctx)
	if err != nil {
		return fmt.Sprintf("the PVE API at %s does not answer for the token: %v: run %s", s.pve.cfg.URL, err, configureScript)
	}
	var missing []string
	for _, p := range privileges {
		if have[p] == 0 {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return fmt.Sprintf("the PVE token lacks %s on /vms: run %s", strings.Join(missing, " and "), configureScript)
	}
	return ""
}

func (s *Server) Describe(context.Context, *pluginpb.DescribeRequest) (*pluginpb.DescribeResponse, error) {
	return Describe(), nil
}

func (s *Server) Probe(ctx context.Context, _ *pluginpb.ProbeRequest) (*pluginpb.ProbeResponse, error) {
	reason := s.problem(ctx)
	return &pluginpb.ProbeResponse{Supported: reason == "", Reason: reason}, nil
}

// machineFacts are the parts of StartRequest.machine the plugin uses.
type machineFacts struct {
	VMID json.Number `json:"vmid"`
	Kind string      `json:"kind"`
	Node string      `json:"node"`
}

// guest is the VMID and the PVE type of the machine a start acts on.
func guest(raw string) (vmid int, kind string, node string, err error) {
	var m machineFacts
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return 0, "", "", fmt.Errorf("machine is not a JSON object: %v", err)
	}
	vmid, err = strconv.Atoi(m.VMID.String())
	if err != nil || vmid <= 0 {
		return 0, "", "", fmt.Errorf("machine has no usable vmid")
	}
	switch m.Kind {
	case "vm":
		kind = "qemu"
	case "ct":
		kind = "lxc"
	default:
		return 0, "", "", fmt.Errorf("machine kind %q is neither vm nor ct", m.Kind)
	}
	return vmid, kind, m.Node, nil
}

// splitTags reads PVE's tag list. PVE writes ";" and reads "," and spaces.
func splitTags(s string) []string {
	var out []string
	for _, t := range strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
		if !hasTag(out, t) {
			out = append(out, t)
		}
	}
	return out
}

func hasTag(tags []string, name string) bool {
	return slices.ContainsFunc(tags, func(t string) bool { return strings.EqualFold(t, name) })
}

// next is the tag list after the run's change.
func (r *run) next(tags []string) []string {
	if r.Operation == opAdd {
		return append(slices.Clone(tags), r.Name)
	}
	out := []string{}
	for _, t := range tags {
		if !strings.EqualFold(t, r.Name) {
			out = append(out, t)
		}
	}
	return out
}

// reached says whether the guest already shows the run's change.
func (r *run) reached(tags []string) bool {
	return hasTag(tags, r.Name) == (r.Operation == opAdd)
}

func result(r *run, tags []string) string {
	if tags == nil {
		tags = []string{}
	}
	m := map[string]any{"tags": tags}
	if r.Name != "" {
		m["tag"] = r.Name
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}

func (r *run) succeed(message string, tags []string) {
	r.Done, r.State, r.Message, r.Result = true, "succeeded", message, result(r, tags)
}

func (r *run) fail(code, message string) {
	r.Done, r.State, r.Error, r.ErrorCode = true, "failed", message, code
	if code == "invalid" {
		r.ErrorDetails = `{"recovery":"revise_request"}`
	}
}

// failNothing fails the run and tells carrel the guest was not changed, so
// carrel can drop the record it holds for the tag. The flag joins the
// details the code already carries.
func (r *run) failNothing(code, message string) {
	r.fail(code, message)
	if r.ErrorDetails == "" {
		r.ErrorDetails = `{"made_nothing":true}`
	} else {
		r.ErrorDetails = `{"made_nothing":true,"recovery":"revise_request"}`
	}
}

func (r *run) operation() *pluginpb.Operation {
	op := &pluginpb.Operation{IdempotencyKey: r.Key, State: "running", Message: "waiting for PVE"}
	if !r.Done {
		return op
	}
	op.State, op.Done, op.Message = r.State, true, r.Message
	op.Result, op.Error, op.ErrorCode, op.ErrorDetails = r.Result, r.Error, r.ErrorCode, r.ErrorDetails
	if r.State == "succeeded" {
		op.Progress = 100
	}
	return op
}

func refuse(code codes.Code, format string, args ...any) error {
	return status.Errorf(code, format, args...)
}

// readFailure turns a failed read of the guest into the answer to a start
// that has changed nothing yet.
func readFailure(err error) error {
	var pe *pveError
	if errors.As(err, &pe) && (pe.Status >= 400 && pe.Status < 500 || strings.Contains(pe.Message, "does not exist")) {
		return refuse(codes.FailedPrecondition, "PVE cannot read the machine: %s", pe.Message)
	}
	return refuse(codes.Unavailable, "PVE does not answer: %v", err)
}

func (s *Server) StartOperation(ctx context.Context, req *pluginpb.StartRequest) (*pluginpb.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := req.GetIdempotencyKey()
	// 1. A key the plugin knows is answered before any other check.
	if key != "" {
		known, err := s.store.load(key)
		if err != nil {
			return nil, refuse(codes.Unavailable, "the state of key %s cannot be read: %v", key, err)
		}
		if known != nil {
			if known.Operation != req.GetOperation() {
				return nil, refuse(codes.InvalidArgument, "key %s ran %s, not %s", key, known.Operation, req.GetOperation())
			}
			return s.advance(ctx, known)
		}
	}
	// 2. Checks that need no PVE. Nothing has run: a refusal is a gRPC status.
	op := operationType(req.GetOperation())
	if op == nil {
		return nil, refuse(codes.InvalidArgument, "unknown operation %q", req.GetOperation())
	}
	var p struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(req.GetParams()), &p); err != nil {
		return nil, refuse(codes.InvalidArgument, "params are not a JSON object: %v", err)
	}
	if op.ObjectEffect != "list" && !nameRE.MatchString(p.Name) {
		return nil, refuse(codes.InvalidArgument, "tag name %q does not match %s", p.Name, namePattern)
	}
	if op.ObjectEffect != "list" && req.GetReservation() == "" {
		return nil, refuse(codes.InvalidArgument, "%s needs the reservation of carrel's record", op.Name)
	}
	if key == "" && !req.GetDryRun() && !op.ReadOnly {
		return nil, refuse(codes.InvalidArgument, "%s needs an idempotency key", op.Name)
	}
	vmid, kind, factsNode, err := guest(req.GetMachine())
	if err != nil {
		return nil, refuse(codes.InvalidArgument, "%v", err)
	}
	if m := s.pve.cfg.missing(); m != "" {
		return nil, refuse(codes.FailedPrecondition, "the plugin is not set up: %s", m)
	}
	node := s.pve.cfg.Node
	if node == "" {
		node = factsNode
	}
	// 3. Read the guest. Still nothing has changed.
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cfg, err := s.pve.config(rctx, node, kind, vmid)
	if err != nil {
		return nil, readFailure(err)
	}
	tags := splitTags(cfg.Tags)
	r := &run{Key: key, Operation: op.Name, Node: node, Kind: kind, VMID: vmid, Name: p.Name,
		Reservation: req.GetReservation(), SentAt: time.Now().Unix()}
	if op.ReadOnly {
		r.succeed(fmt.Sprintf("machine %d has %d tags", vmid, len(tags)), tags)
		return r.operation(), nil
	}
	// 4. Preconditions, then a dry run: neither saves a run.
	switch {
	case op.Name == opAdd && hasTag(tags, p.Name):
		return nil, refuse(codes.FailedPrecondition, "machine %d already has the tag %s", vmid, p.Name)
	case op.Name == opRemove && !hasTag(tags, p.Name):
		// The tag is gone from PVE: not_found lets carrel drop its record.
		r.failNothing("not_found", fmt.Sprintf("machine %d has no tag %s", vmid, p.Name))
		if req.GetDryRun() {
			return r.operation(), nil
		}
		return s.finish(r)
	case req.GetDryRun():
		r.succeed(fmt.Sprintf("would %s the tag %s on machine %d", op.Name, p.Name, vmid), r.next(tags))
		return r.operation(), nil
	}
	// 5. Save the run before the request that changes the guest.
	if err := s.store.save(r); err != nil {
		return nil, refuse(codes.Unavailable, "the run cannot be saved: %v", err)
	}
	return s.apply(ctx, r, cfg)
}

// advance moves a saved run on: a done one answers as it did, one that is
// not done is settled by reading the guest.
func (s *Server) advance(ctx context.Context, r *run) (*pluginpb.Operation, error) {
	if r.Done {
		return r.operation(), nil
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	cfg, err := s.pve.config(rctx, r.Node, r.Kind, r.VMID)
	if err != nil {
		var pe *pveError
		if errors.As(err, &pe) && pe.Status == 404 {
			r.fail("not_found", fmt.Sprintf("machine %d is gone: %s", r.VMID, pe.Message))
			return s.finish(r)
		}
		return nil, refuse(codes.Unavailable, "PVE does not answer: %v", err)
	}
	return s.apply(ctx, r, cfg)
}

// apply makes the guest show the run's change. A run that is saved but not
// done may have written the guest already: the tags tell.
func (s *Server) apply(ctx context.Context, r *run, cfg guestConfig) (*pluginpb.Operation, error) {
	tags := splitTags(cfg.Tags)
	if r.reached(tags) {
		r.succeed(fmt.Sprintf("machine %d shows the %s of tag %s", r.VMID, r.Operation, r.Name), tags)
		return s.finish(r)
	}
	// The change and the checks after it run to the end even if the caller
	// goes away: a run that stops half way is settled by the next call.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	next := r.next(tags)
	err := s.pve.setTags(wctx, r.Node, r.Kind, r.VMID, next, cfg.Digest)
	if err == nil {
		r.succeed(fmt.Sprintf("%s tag %s on machine %d", map[string]string{opAdd: "added", opRemove: "removed"}[r.Operation], r.Name, r.VMID), next)
		return s.finish(r)
	}
	// PVE refused, or the answer was lost. Read the guest again to tell.
	after, gerr := s.pve.config(wctx, r.Node, r.Kind, r.VMID)
	if gerr != nil {
		return nil, refuse(codes.Unavailable, "the change may or may not have reached PVE: %v", err)
	}
	if now := splitTags(after.Tags); r.reached(now) {
		r.succeed(fmt.Sprintf("machine %d shows the %s of tag %s", r.VMID, r.Operation, r.Name), now)
		return s.finish(r)
	}
	var pe *pveError
	if !errors.As(err, &pe) {
		// No answer, and the guest does not show the change yet.
		return nil, refuse(codes.Unavailable, "PVE did not answer the change: %v", err)
	}
	// A refused add left the tag absent, so carrel may drop its record. A
	// refused remove left the tag on the guest: its record must stay.
	if r.Operation == opAdd {
		r.failNothing(refusalCode(pe), "PVE refused the change: "+pe.Message)
	} else {
		r.fail(refusalCode(pe), "PVE refused the change: "+pe.Message)
	}
	return s.finish(r)
}

// refusalCode is the carrel error code for an answer PVE refused with.
func refusalCode(pe *pveError) string {
	msg := strings.ToLower(pe.Message)
	switch {
	case strings.Contains(msg, "modified") || strings.Contains(msg, "digest") || pe.Status == 409 || pe.Status == 412:
		return "conflict"
	case pe.Status == 404 || strings.Contains(msg, "does not exist"):
		return "not_found"
	case pe.Status == 400:
		return "invalid"
	}
	return ""
}

// finish saves the outcome of a run and answers with it. When the outcome
// cannot be saved the run stays not done, and the next call settles it.
func (s *Server) finish(r *run) (*pluginpb.Operation, error) {
	if err := s.store.save(r); err != nil {
		return nil, refuse(codes.Unavailable, "the outcome cannot be saved: %v", err)
	}
	return r.operation(), nil
}

func (s *Server) GetOperation(ctx context.Context, req *pluginpb.GetRequest) (*pluginpb.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.store.load(req.GetIdempotencyKey())
	if err != nil {
		return nil, refuse(codes.Unavailable, "the state of key %s cannot be read: %v", req.GetIdempotencyKey(), err)
	}
	if r == nil {
		return nil, refuse(codes.NotFound, "no operation of key %s", req.GetIdempotencyKey())
	}
	return s.advance(ctx, r)
}

// Cancel cannot stop a PVE call that has gone out. A run that is saved but
// not done is settled by the guest: when it shows the change, the run
// succeeded; when it does not, the run is cancelled.
func (s *Server) Cancel(ctx context.Context, req *pluginpb.CancelRequest) (*pluginpb.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.store.load(req.GetIdempotencyKey())
	if err != nil {
		return nil, refuse(codes.Unavailable, "the state of key %s cannot be read: %v", req.GetIdempotencyKey(), err)
	}
	if r == nil {
		return nil, refuse(codes.NotFound, "no operation of key %s", req.GetIdempotencyKey())
	}
	if r.Done {
		return r.operation(), nil
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	cfg, err := s.pve.config(rctx, r.Node, r.Kind, r.VMID)
	if err != nil {
		return nil, refuse(codes.Unavailable, "PVE does not answer: %v", err)
	}
	tags := splitTags(cfg.Tags)
	if r.reached(tags) {
		r.succeed(fmt.Sprintf("machine %d shows the %s of tag %s", r.VMID, r.Operation, r.Name), tags)
	} else {
		r.Done, r.State, r.Message = true, "cancelled", "cancelled before the change reached the machine"
	}
	return s.finish(r)
}
