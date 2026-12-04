// Package backup is the backup plugin: scheduled backups of carrel machines
// to the site's backup storage, kept to the newest few, and restored on
// request (#572). carrel keeps a schedule record per machine, charges the
// tenant's backups_gb for it and runs backup_run once a day; the plugin
// starts the PVE tasks and follows them.
//
// Every backup carries the note "carrel-backup <site> <allocation id> <run
// key>": the machine's allocation id, not its VMID, so a VMID used again by
// another machine never sees the first machine's backups. The freeze sweep
// reads only "carrel-freeze" notes and never touches these.
//
// It serves the plugin contract on the socket systemd passes as fd 3, and
// keeps each run in $STATE_DIRECTORY under its idempotency key, with the
// task's UPID. The environment names the API, the token, the node, the
// cluster CA and the storages:
//
//	CARREL_PVE_URL            https://localhost:8006 unless set
//	CARREL_PVE_TOKEN          PVEAPIToken=<user>!<token>=<secret>
//	CARREL_PVE_NODE           the PVE node name, which can differ from the host name
//	CARREL_PVE_CA             /etc/carrel/plugins/backup-ca.pem unless set
//	CARREL_BACKUP_STORAGE     the backup storage; with none the site has no backups
//	CARREL_GUEST_STORAGE      the site's guest storage, where a restore puts the disks
//	CARREL_SITE               this carrel site, as the site file names it
package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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
var Version = "0.0.0-dev"

// Keep is how many backups of a machine stay: the newest, after a backup
// that verified.
const Keep = 7

// taskWindow is how far before a request, in seconds, the tasks it may be
// told apart from are looked for: PVE dates a task by its start second.
const taskWindow = 5

// resendAfter is how long a start request whose answer was lost may take to
// show as a task, before it is sent again.
var resendAfter = 30 * time.Second

// allocationID is carrel's allocation id of a machine.
var allocationID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

type server struct {
	pluginpb.UnimplementedPluginServer
	pve *pve
	// problem says why the plugin cannot run here, or "".
	problem                     string
	runs                        store
	storage, guestStorage, site string
	mu                          sync.Mutex
	now                         func() time.Time
	// prunedAt is when the run files were last pruned.
	prunedAt time.Time
}

const machineSchema = `"machine":{"type":"string","minLength":1,"maxLength":32}`
const scheduleSchema = `"schedule":{"type":"string","enum":["daily"],"description":"The backup schedule: daily keeps the newest 7 daily backups."}`
const backupSchema = `"backup":{"type":"string","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$","description":"A backup's time, as backup_list shows it."}`

// Describe is what the plugin declares.
func Describe() *pluginpb.DescribeResponse {
	object := func(op *pluginpb.OperationType, effect string) *pluginpb.OperationType {
		op.ObjectKind, op.ObjectEffect, op.Member, op.Toolset = "schedule", effect, true, "machines"
		if effect != "list" {
			op.ObjectParam = "schedule"
		}
		return op
	}
	params := func(extra string, required ...string) string {
		props := machineSchema
		if extra != "" {
			props += "," + extra
		}
		req, _ := json.Marshal(append([]string{"machine"}, required...))
		return `{"type":"object","properties":{` + props + `},"required":` + string(req) + `,"additionalProperties":false}`
	}
	return &pluginpb.DescribeResponse{Name: "backup", Version: Version, Contract: 1,
		Quota: []*pluginpb.QuotaDimension{{Name: "backups_gb", DefaultLimit: 200, Unit: "GiB"}},
		Objects: []*pluginpb.ObjectKind{{Name: "schedule", Holds: []string{"freeze", "delete", "migrate", "resize"},
			Charges: []*pluginpb.Charge{{Dimension: "backups_gb", Amount: Keep, Per: "disk_gb"}}}},
		Operations: []*pluginpb.OperationType{
			object(&pluginpb.OperationType{Name: "enable", DryRun: true,
				Description: "Back up a machine every day to the site's backup storage and keep the newest 7. " +
					"backups_gb counts 7 times the machine's disk_gb while the schedule exists. The machine keeps running during a backup. " +
					"A machine with a schedule cannot be deleted, frozen, moved or given a larger disk: run backup_disable first.",
				ParamsSchema: params(scheduleSchema, "schedule")}, "create"),
			object(&pluginpb.OperationType{Name: "disable", DryRun: true, Destructive: true, Idempotent: true,
				Description:  "Stop the machine's backups and remove every backup it has. backups_gb is freed.",
				ParamsSchema: params(scheduleSchema, "schedule")}, "delete"),
			object(&pluginpb.OperationType{Name: "run", DryRun: true,
				Description: "Back the machine up now, as the daily schedule does, then keep the newest 7 backups. " +
					"The machine keeps running.",
				ParamsSchema: params(scheduleSchema, "schedule")}, "use"),
			object(&pluginpb.OperationType{Name: "restore", DryRun: true, Destructive: true, Stopped: true, Rewinds: true,
				Description: "Restore the machine's disks from one of its backups; later changes are lost. Confirm the backup's time. " +
					"A running machine is shut down gracefully first and started again after. " +
					"Refused when the machine's CPU, memory, disk or network changed since the backup.",
				ParamsSchema: params(scheduleSchema+","+backupSchema+`,"confirm":{"type":"string"}`, "schedule", "backup", "confirm")}, "use"),
			object(&pluginpb.OperationType{Name: "list", ReadOnly: true,
				Description:  "List the machine's backups, newest first, by time.",
				ParamsSchema: params("")}, "list"),
		}}
}

func (s *server) Describe(context.Context, *pluginpb.DescribeRequest) (*pluginpb.DescribeResponse, error) {
	return Describe(), nil
}

func (s *server) Probe(ctx context.Context, _ *pluginpb.ProbeRequest) (*pluginpb.ProbeResponse, error) {
	if s.problem != "" {
		return &pluginpb.ProbeResponse{Reason: s.problem}, nil
	}
	if err := s.pve.version(ctx); err != nil {
		return &pluginpb.ProbeResponse{Reason: "the PVE API does not answer: " + err.Error()}, nil
	}
	st, err := s.pve.storageOf(ctx, s.storage)
	if err != nil {
		return &pluginpb.ProbeResponse{Reason: "the backup storage's configuration cannot be read: " + err.Error()}, nil
	}
	if st == nil || st.Disable != 0 || !st.holdsBackups() {
		return &pluginpb.ProbeResponse{Reason: "backup storage " + s.storage + " is not an enabled storage for backups on this node"}, nil
	}
	missing, err := s.pve.missing(ctx, s.storage, s.guestStorage)
	if err != nil {
		return &pluginpb.ProbeResponse{Reason: "the token's permissions cannot be read: " + err.Error()}, nil
	}
	if len(missing) > 0 {
		return &pluginpb.ProbeResponse{Reason: "the token lacks " + strings.Join(missing, ", ")}, nil
	}
	return &pluginpb.ProbeResponse{Supported: true}, nil
}

// request is a start, checked.
type request struct {
	op, kind, power, prefix, backup string
	vmid                            int
}

func refuse(code codes.Code, format string, a ...any) error { return status.Errorf(code, format, a...) }

// backupTime is how a backup is named to a member: its time, in UTC.
func backupTime(b backup) string { return time.Unix(b.CTime, 0).UTC().Format(time.RFC3339) }

func (s *server) parse(req *pluginpb.StartRequest) (request, error) {
	var params struct {
		Machine  string `json:"machine"`
		Schedule string `json:"schedule"`
		Backup   string `json:"backup"`
		Confirm  string `json:"confirm"`
	}
	var machine struct {
		VMID         int    `json:"vmid"`
		Kind         string `json:"kind"`
		PowerState   string `json:"power_state"`
		AllocationID string `json:"allocation_id"`
	}
	r := request{op: req.Operation}
	if !slices.Contains([]string{"enable", "disable", "run", "restore", "list"}, r.op) {
		return r, refuse(codes.InvalidArgument, "no operation %q", r.op)
	}
	if json.Unmarshal([]byte(req.Params), &params) != nil || json.Unmarshal([]byte(req.Machine), &machine) != nil {
		return r, refuse(codes.InvalidArgument, "params and machine must be JSON objects")
	}
	if machine.VMID <= 0 || params.Machine != strconv.Itoa(machine.VMID) {
		return r, refuse(codes.InvalidArgument, "the machine's facts do not name the machine of the params")
	}
	if _, ok := kinds[machine.Kind]; !ok {
		return r, refuse(codes.InvalidArgument, "machine kind %q is not vm or ct", machine.Kind)
	}
	// A carrel built before the field sends no allocation id: without it a
	// backup could not be told from another machine's on the same VMID.
	if !allocationID.MatchString(machine.AllocationID) {
		return r, refuse(codes.FailedPrecondition, "carrel sent no allocation id for the machine; upgrade carrel")
	}
	r.kind, r.vmid, r.power = machine.Kind, machine.VMID, machine.PowerState
	r.prefix = fmt.Sprintf("carrel-backup %s %s ", s.site, machine.AllocationID)
	if r.op == "list" {
		return r, nil
	}
	if params.Schedule != "daily" {
		return r, refuse(codes.InvalidArgument, "schedule must be daily")
	}
	if r.op == "restore" {
		if params.Confirm != params.Backup {
			return r, refuse(codes.InvalidArgument, "confirm must equal the backup's time")
		}
		r.backup = params.Backup
	}
	if !req.DryRun && req.Reservation == "" {
		return r, refuse(codes.InvalidArgument, "an operation on a schedule needs carrel's reservation")
	}
	if r.op == "restore" && !req.DryRun && r.power != "stopped" {
		return r, refuse(codes.FailedPrecondition, "a restore runs on a stopped machine")
	}
	return r, nil
}

func done(key, state string) *pluginpb.Operation {
	return &pluginpb.Operation{IdempotencyKey: key, State: state, Done: true, Result: "{}"}
}

func (s *server) StartOperation(ctx context.Context, req *pluginpb.StartRequest) (*pluginpb.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runs.dir == "" {
		return nil, refuse(codes.Unavailable, "%s", s.problem)
	}
	if now := s.now(); now.Sub(s.prunedAt) >= 24*time.Hour {
		s.prunedAt = now
		if n, err := s.runs.prune(now.Add(-runKeep)); err != nil {
			slog.Warn("backup_runs_not_pruned", "error", err)
		} else if n > 0 {
			slog.Info("backup_runs_pruned", "removed", n)
		}
	}
	// A key it knows is answered before any check: carrel takes a refusal
	// of a key it sent before as proof that no run of it goes on.
	if !req.DryRun && req.IdempotencyKey != "" && req.Operation != "list" {
		if old, err := s.runs.load(req.IdempotencyKey); err != nil {
			return nil, refuse(codes.Unavailable, "read the run: %v", err)
		} else if old != nil {
			if old.Operation != req.Operation {
				return nil, refuse(codes.InvalidArgument, "the idempotency key names another operation")
			}
			if s.problem != "" {
				return nil, refuse(codes.Unavailable, "%s", s.problem)
			}
			return s.answer(ctx, old), nil
		}
	}
	if s.problem != "" {
		return nil, refuse(codes.FailedPrecondition, "%s", s.problem)
	}
	r, err := s.parse(req)
	if err != nil {
		return nil, err
	}
	backups, err := s.pve.backupsOf(ctx, s.storage, r.vmid, r.prefix)
	if err != nil {
		return nil, refuse(codes.Unavailable, "list the backups: %v", err)
	}
	var chosen *backup
	if r.op == "restore" {
		for i := range backups {
			if backupTime(backups[i]) == r.backup {
				chosen = &backups[i]
			}
		}
		if chosen == nil {
			return nil, refuse(codes.FailedPrecondition, "the machine has no backup from %s; backup_list shows its backups", r.backup)
		}
		if chosen.Verification.State == "failed" {
			return nil, refuse(codes.FailedPrecondition, "the backup %s failed verification; choose another", r.backup)
		}
		// A forced restore replaces the guest and drops its snapshots, which
		// the snapshot plugin's records would still count.
		if snaps, err := s.pve.snapshotCount(ctx, r.kind, r.vmid); err != nil {
			return nil, refuse(codes.Unavailable, "list the machine's snapshots: %v", err)
		} else if snaps > 0 {
			return nil, refuse(codes.FailedPrecondition, "the machine has %d snapshots, which a restore would destroy; delete them first", snaps)
		}
		if problem, err := s.differs(ctx, r, chosen.Volid); err != nil {
			return nil, refuse(codes.Unavailable, "compare the backup with the machine: %v", err)
		} else if problem != "" {
			return nil, refuse(codes.FailedPrecondition, "%s", problem)
		}
	}
	if r.op == "list" {
		out := []map[string]any{}
		for i := len(backups) - 1; i >= 0; i-- {
			b := backups[i]
			v := map[string]any{"backup": backupTime(b), "size_gb": float64(b.Size) / (1 << 30)}
			if b.Verification.State != "" {
				v["verification"] = b.Verification.State
			}
			out = append(out, v)
		}
		result, err := json.Marshal(map[string]any{"backups": out, "keep": Keep})
		if err != nil {
			return nil, refuse(codes.Internal, "encode the backups: %v", err)
		}
		op := done(req.IdempotencyKey, "succeeded")
		op.Result = string(result)
		return op, nil
	}
	if req.DryRun {
		return done(req.IdempotencyKey, "succeeded"), nil
	}
	run := &run{Key: req.IdempotencyKey, Operation: r.op, Kind: r.kind, VMID: r.vmid, Prefix: r.prefix}
	switch r.op {
	case "enable":
		// Nothing to start: carrel's record is the schedule.
		run.Done, run.State = true, "succeeded"
		if err := s.runs.save(run); err != nil {
			return nil, refuse(codes.Unavailable, "save the run: %v", err)
		}
		return s.answer(ctx, run), nil
	case "disable":
		run.Phase = "remove"
		for _, b := range backups {
			run.Pending = append(run.Pending, b.Volid)
		}
		if err := s.runs.save(run); err != nil {
			return nil, refuse(codes.Unavailable, "save the run: %v", err)
		}
		return s.answer(ctx, run), nil
	case "run":
		run.Phase, run.Note = "backup", r.prefix+req.IdempotencyKey
	case "restore":
		run.Phase, run.Volid = "restore", chosen.Volid
		if power, err := s.pve.status(ctx, r.kind, r.vmid); err != nil {
			return nil, refuse(codes.Unavailable, "read the machine's power: %v", err)
		} else if power != "stopped" {
			return nil, refuse(codes.FailedPrecondition, "the machine is %s; a restore runs on a stopped machine", power)
		}
	}
	refused, err := s.send(ctx, run, true)
	if err != nil {
		return nil, refuse(codes.Unavailable, "%v", err)
	}
	if refused {
		return nil, refuse(codes.FailedPrecondition, "%s", run.Error)
	}
	return s.answer(ctx, run), nil
}

// differs says how the machine changed since the backup, or "": a restore
// brings the backup's CPU, memory, disks and NICs back, which carrel
// counted and routed for the machine as it is now.
func (s *server) differs(ctx context.Context, r request, volid string) (string, error) {
	was, err := s.pve.backupConfig(ctx, volid)
	if err != nil {
		return "", err
	}
	now, err := s.pve.guestConfig(ctx, r.kind, r.vmid)
	if err != nil {
		return "", err
	}
	keys := []string{"cores", "sockets", "memory", "swap"}
	for k := range now {
		if strings.HasPrefix(k, "net") || k == "rootfs" || strings.HasPrefix(k, "mp") || isDisk(k) {
			keys = append(keys, k)
		}
	}
	for k := range was {
		if strings.HasPrefix(k, "net") || k == "rootfs" || strings.HasPrefix(k, "mp") || isDisk(k) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range slices.Compact(keys) {
		if comparable(k, was[k]) != comparable(k, fmt.Sprint(valueOr(now[k]))) {
			return fmt.Sprintf("the machine's %s changed since this backup; a restore would bring the old one back", k), nil
		}
	}
	return "", nil
}

// diskKey matches a VM disk key such as scsi0 or virtio1.
var diskKey = regexp.MustCompile(`^(scsi|virtio|sata|ide|efidisk|tpmstate)[0-9]+$`)

func isDisk(k string) bool { return diskKey.MatchString(k) }

func valueOr(v any) any {
	if v == nil {
		return ""
	}
	if f, ok := v.(float64); ok {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return v
}

// comparable is what of a configuration value a restore must find the same:
// a disk's size, not its volume, which a restore names anew; a NIC whole.
func comparable(k, v string) string {
	if !(isDisk(k) || k == "rootfs" || strings.HasPrefix(k, "mp")) {
		return v
	}
	// An absent key is not a disk with no size: a disk added or removed
	// since the backup counts (#1249.1).
	if v == "" {
		return ""
	}
	// A CD-ROM with an ISO or none is its medium: a restore puts back the
	// ISO the backup had, which may have been ejected or deleted since
	// (#1249.1). A cloud-init drive is made anew, so only its kind counts.
	if strings.Contains(v, "media=cdrom") {
		medium, _, _ := strings.Cut(v, ",")
		// A cloud-init drive is remade for the guest, on whatever storage:
		// its volume, vm-<vmid>-cloudinit, may differ. Any other medium (an
		// ISO, a host device, none, the physical drive) must be the same.
		if _, volume, ok := strings.Cut(medium, ":"); ok && cloudInitVolume.MatchString(volume) {
			return "cdrom"
		}
		return "cdrom=" + medium
	}
	for _, part := range strings.Split(v, ",") {
		if size, ok := strings.CutPrefix(part, "size="); ok {
			return "size=" + size
		}
	}
	return "disk"
}

// taskTypes are the PVE task types of a phase, by machine kind.
func taskType(r *run) string {
	switch r.Phase {
	case "restore":
		return map[string]string{"vm": "qmrestore", "ct": "vzrestore"}[r.Kind]
	case "backup":
		return "vzdump"
	}
	return ""
}

// start sends the request of the run's phase.
func (s *server) start(ctx context.Context, r *run) (string, error) {
	switch r.Phase {
	case "backup":
		return s.pve.startBackup(ctx, s.storage, r.VMID, r.Note)
	case "restore":
		return s.pve.startRestore(ctx, r.Kind, r.VMID, r.Volid, s.guestStorage)
	case "remove":
		// The listed backup, so a protected one is unprotected first.
		b := &backup{Volid: r.Removing}
		if list, err := s.pve.backupsOf(ctx, s.storage, r.VMID, r.Prefix); err == nil {
			for i := range list {
				if list[i].Volid == r.Removing {
					b = &list[i]
				}
			}
		}
		return s.pve.startRemoval(ctx, s.storage, b)
	}
	return "", fmt.Errorf("no task for phase %q", r.Phase)
}

// cloudInitVolume is a cloud-init drive's volume name, on block storage
// (vm-100-cloudinit) or file storage (100/vm-100-cloudinit.qcow2).
var cloudInitVolume = regexp.MustCompile(`(^|/)vm-[0-9]+-cloudinit(\.[a-z0-9]+)?$`)

// lasting says whether PVE refused a request for a reason a resend keeps:
// the request itself, or the token's rights.
func lasting(api *apiError) bool {
	return api.Status == 400 || api.Status == 401 || api.Status == 403
}

// send saves the run, then starts its phase's task and saves the UPID. A
// request whose answer is lost leaves no UPID: follow finds the task or
// sends again. refused: PVE answered the run's first request with an error,
// or a removal with a lasting refusal, so nothing ran.
func (s *server) send(ctx context.Context, r *run, first bool) (refused bool, err error) {
	now := s.now().Unix()
	if tt := taskType(r); tt != "" {
		before, err := s.pve.tasks(ctx, tt, r.VMID, now-taskWindow)
		if err != nil {
			return false, fmt.Errorf("list the guest's tasks: %w", err)
		}
		if !first {
			fresh := []string{}
			for _, upid := range before {
				if !slices.Contains(r.Before, upid) {
					fresh = append(fresh, upid)
				}
			}
			if len(fresh) > 0 {
				if len(fresh) == 1 {
					r.UPID = fresh[0]
				}
				r.Ambiguous = len(fresh) > 1
				return false, s.runs.save(r)
			}
		}
		r.Before = append(r.Before, before...)
	}
	r.SentAt = now
	if err := s.runs.save(r); err != nil {
		return false, fmt.Errorf("save the run: %w", err)
	}
	upid, err := s.start(ctx, r)
	var api *apiError
	switch {
	case errors.As(err, &api) && first:
		r.Done, r.State, r.Error = true, "failed", api.Error()
		refused = true
	case errors.As(err, &api) && r.Phase == "remove" && lasting(api) && !r.resend:
		// The backup is still there, so PVE refused this removal itself, and
		// would refuse it again every time it is sent (#1249).
		r.Done, r.State, r.Error = true, "failed", api.Error()
		refused = true
	case errors.As(err, &api):
		// A refusal of a request sent again says nothing of the first.
		slog.Warn("backup_start_refused", "key", r.Key, "phase", r.Phase, "error", err)
	case err != nil:
		slog.Warn("backup_start_unanswered", "key", r.Key, "phase", r.Phase, "error", err)
	default:
		r.UPID = upid
		if upid == "" && r.Phase == "remove" {
			// PVE removed it at once.
			s.removed(r)
		}
	}
	if err := s.runs.save(r); err != nil {
		slog.Warn("backup_run_not_saved", "key", r.Key, "error", err)
	}
	return refused, nil
}

// removed moves the run past the backup it just removed.
func (s *server) removed(r *run) {
	r.Pending = slices.DeleteFunc(r.Pending, func(v string) bool { return v == r.Removing })
	r.Removing, r.UPID, r.Before, r.SentAt = "", "", nil, 0
}

// answer is the run as an operation, after it learns what it can.
func (s *server) answer(ctx context.Context, r *run) *pluginpb.Operation {
	if !r.Done {
		before, _ := json.Marshal(r)
		s.advance(ctx, r)
		if after, _ := json.Marshal(r); string(after) != string(before) {
			if err := s.runs.save(r); err != nil {
				slog.Warn("backup_run_not_saved", "key", r.Key, "error", err)
			}
		}
	}
	op := &pluginpb.Operation{IdempotencyKey: r.Key, State: "running", Task: r.UPID}
	if !r.Done && r.UPID == "" && r.Ambiguous {
		op.Message = "more than one PVE task could be this run's; a person must look at the guest's tasks"
	}
	if r.Done {
		op.State, op.Done, op.Error, op.ErrorCode, op.Result = r.State, true, r.Error, r.ErrorCode, "{}"
		if r.Result != "" {
			op.Result = r.Result
		}
	}
	return op
}

// advance takes the run as far as it can go now, one phase at a time.
func (s *server) advance(ctx context.Context, r *run) {
	for range 8 {
		phase, pending := r.Phase, len(r.Pending)
		switch r.Phase {
		case "backup", "restore":
			s.followTask(ctx, r)
		case "verify":
			s.verify(ctx, r)
		case "remove":
			s.remove(ctx, r)
		}
		if r.Done || (r.Phase == phase && len(r.Pending) == pending) {
			return
		}
	}
}

// followTask learns how far the phase's task got, and moves on when it ended.
func (s *server) followTask(ctx context.Context, r *run) {
	if r.UPID == "" {
		if r.Ambiguous {
			return
		}
		found, err := s.pve.tasks(ctx, taskType(r), r.VMID, r.SentAt-taskWindow)
		if err != nil {
			return
		}
		fresh := []string{}
		for _, upid := range found {
			if !slices.Contains(r.Before, upid) {
				fresh = append(fresh, upid)
			}
		}
		switch {
		case len(fresh) == 1:
			r.UPID = fresh[0]
		case len(fresh) > 1:
			slog.Warn("backup_run_ambiguous", "key", r.Key, "tasks", len(fresh))
			r.Ambiguous = true
			return
		case s.now().Sub(time.Unix(r.SentAt, 0)) >= resendAfter:
			_, _ = s.send(ctx, r, false)
			return
		default:
			return
		}
	}
	ended, exit, err := s.pve.taskStatus(ctx, r.UPID)
	if err != nil || !ended {
		return
	}
	if exit != "OK" {
		r.Done, r.State, r.Error = true, "failed", "the PVE task failed: "+exit
		return
	}
	switch r.Phase {
	case "restore":
		r.Done, r.State = true, "succeeded"
	case "backup":
		r.Phase, r.UPID, r.Before, r.SentAt = "verify", "", nil, 0
	}
}

// verify finds the new backup, then lists the backups to remove. It does not
// wait for a Proxmox Backup Server's verification, which a store without
// verify-new never gives, and which would hold the machine for minutes each
// day. A backup that failed verification counts for nothing: it is removed,
// and the newest Keep of the others stay. The new one stays this run even if
// it failed already; the next run removes it.
func (s *server) verify(ctx context.Context, r *run) {
	backups, err := s.pve.backupsOf(ctx, s.storage, r.VMID, r.Prefix)
	if err != nil {
		return
	}
	var mine *backup
	for i := range backups {
		if strings.TrimSpace(backups[i].Notes) == r.Note {
			mine = &backups[i]
		}
	}
	if mine == nil {
		r.Done, r.State, r.Error = true, "failed", "the PVE task ended OK, but the storage shows no backup with this run's note"
		return
	}
	r.Volid = mine.Volid
	result, _ := json.Marshal(map[string]any{"backup": backupTime(*mine), "size_gb": float64(mine.Size) / (1 << 30)})
	r.Result = string(result)
	r.Phase, r.Pending = "remove", nil
	good := 0
	for _, b := range backups {
		if b.Verification.State != "failed" {
			good++
		}
	}
	// Oldest first: a failed one goes, and good ones go until Keep are left.
	for _, b := range backups {
		switch {
		case b.Volid == mine.Volid:
		case b.Verification.State == "failed":
			r.Pending = append(r.Pending, b.Volid)
		case good > Keep:
			r.Pending = append(r.Pending, b.Volid)
			good--
		}
	}
}

// remove removes the pending backups one at a time, following each removal
// across calls. A backup the storage no longer shows is removed.
func (s *server) remove(ctx context.Context, r *run) {
	if r.Removing != "" && r.UPID != "" {
		ended, exit, err := s.pve.taskStatus(ctx, r.UPID)
		if err != nil || !ended {
			return
		}
		if exit != "OK" {
			slog.Warn("backup_removal_failed", "key", r.Key, "volid", r.Removing, "exit", exit)
		}
	}
	backups, err := s.pve.backupsOf(ctx, s.storage, r.VMID, r.Prefix)
	if err != nil {
		return
	}
	there := map[string]bool{}
	for _, b := range backups {
		there[b.Volid] = true
	}
	r.Pending = slices.DeleteFunc(r.Pending, func(v string) bool { return !there[v] })
	if r.Removing != "" && !there[r.Removing] {
		r.Removing, r.UPID, r.Before, r.SentAt = "", "", nil, 0
	}
	if r.Removing != "" {
		if r.UPID == "" && s.now().Sub(time.Unix(r.SentAt, 0)) >= resendAfter {
			// The first request's answer was lost, so its removal may still
			// run: a refusal of this one proves nothing (#1249).
			r.resend = true
			_, _ = s.send(ctx, r, false)
			r.resend = false
		} else if r.UPID != "" {
			// The removal ended and the backup is still there.
			r.Done, r.State, r.Error = true, "failed", "PVE could not remove backup "+r.Removing
		}
		return
	}
	if len(r.Pending) == 0 {
		r.Done, r.State = true, "succeeded"
		return
	}
	r.Removing = r.Pending[0]
	if _, err := s.send(ctx, r, false); err != nil {
		slog.Warn("backup_removal_not_sent", "key", r.Key, "error", err)
	}
}

func (s *server) GetOperation(ctx context.Context, req *pluginpb.GetRequest) (*pluginpb.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runs.dir == "" {
		return nil, refuse(codes.Unavailable, "%s", s.problem)
	}
	r, err := s.runs.load(req.IdempotencyKey)
	if err != nil {
		return nil, refuse(codes.Unavailable, "read the run: %v", err)
	}
	if r == nil {
		return nil, refuse(codes.NotFound, "no run under this idempotency key")
	}
	if s.problem != "" {
		return &pluginpb.Operation{IdempotencyKey: r.Key, State: "running", Task: r.UPID, Message: s.problem}, nil
	}
	return s.answer(ctx, r), nil
}

// Cancel does not stop a PVE task: a backup cut off leaves the guest locked,
// and a restore cut off leaves it half made. It answers how the run stands.
func (s *server) Cancel(ctx context.Context, req *pluginpb.CancelRequest) (*pluginpb.Operation, error) {
	return s.GetOperation(ctx, &pluginpb.GetRequest{IdempotencyKey: req.IdempotencyKey})
}

// NewServer reads the environment. A plugin that cannot run here still
// answers Describe, and says why in Probe.
func NewServer() pluginpb.PluginServer { return newServer() }

func newServer() *server {
	s := &server{runs: store{dir: os.Getenv("STATE_DIRECTORY")}, now: time.Now,
		storage:      strings.TrimSpace(os.Getenv("CARREL_BACKUP_STORAGE")),
		guestStorage: strings.TrimSpace(os.Getenv("CARREL_GUEST_STORAGE")),
		site:         strings.TrimSpace(os.Getenv("CARREL_SITE"))}
	base := os.Getenv("CARREL_PVE_URL")
	if base == "" {
		base = "https://localhost:8006"
	}
	ca := os.Getenv("CARREL_PVE_CA")
	if ca == "" {
		ca = "/etc/carrel/plugins/backup-ca.pem"
	}
	token, node := os.Getenv("CARREL_PVE_TOKEN"), os.Getenv("CARREL_PVE_NODE")
	switch {
	case s.runs.dir == "":
		s.problem = "no STATE_DIRECTORY"
	case s.storage == "":
		s.problem = "the site has no backup storage (CARREL_BACKUP_STORAGE)"
	case s.guestStorage == "":
		s.problem = "CARREL_GUEST_STORAGE must name the site's guest storage, where a restore puts the disks"
	case s.site == "" || strings.ContainsAny(s.site, " \t\n"):
		s.problem = "CARREL_SITE must name this carrel site, as the site file's site does: backups are told apart by it"
	case token == "" || node == "":
		s.problem = "CARREL_PVE_TOKEN and CARREL_PVE_NODE must be set in /etc/carrel/plugins/backup.env"
	default:
		p, err := newPVE(base, token, node, ca)
		if err != nil {
			s.problem = err.Error()
		}
		s.pve = p
	}
	return s
}

// Problem says why the server cannot run here, or "".
func Problem(p pluginpb.PluginServer) string {
	if s, ok := p.(*server); ok {
		return s.problem
	}
	return ""
}
