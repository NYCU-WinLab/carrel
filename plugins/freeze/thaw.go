package freeze

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"

	"github.com/NYCU-WinLab/carrel/internal/pluginpb"
)

// freezeNote starts the notes of every backup a freeze makes. The plugin
// removes no backup whose notes do not start with it: the cluster's own
// backups are never its to touch.
const freezeNote = "carrel-freeze "

// sweepAgeSchema bounds the age a sweep removes at: an hour to a year.
const sweepAgeSchema = `"older_than":{"type":"integer","minimum":3600,"maximum":31536000}`

// adminOperations are the operations only an admin may call. They have no
// machine: carrel calls them to delete a frozen machine and to sweep.
func adminOperations() []*pluginpb.OperationType {
	return []*pluginpb.OperationType{
		{Name: "frozen-delete", DryRun: true, Idempotent: true, Destructive: true,
			Description: "Remove the backup of a frozen machine, after carrel has deleted the frozen record. " +
				"With vmid, kind and name it first removes what a cut-off thaw restored under that VMID, if the guest is that machine's half. " +
				"Only a backup whose notes are the given note, or start with carrel-freeze and this site, is removed.",
			ParamsSchema: `{"type":"object","properties":{"volid":{"type":"string","minLength":1,"maxLength":256},` +
				`"note":{"type":"string","maxLength":256},"vmid":{"type":"integer","minimum":1},` +
				`"kind":{"type":"string","enum":["vm","ct"]},"name":{"type":"string","minLength":1,"maxLength":63}},` +
				`"required":["volid"],"additionalProperties":false}`},
		{Name: "backup-sweep", DryRun: true, Idempotent: true, Destructive: true,
			Description: "List this site's freeze backups on the backup storage that no record names: not in keep (notes), not made under a key in keep_keys and not in keep_volids. " +
				"With older_than (seconds) it also removes the listed ones older than that. A backup whose age is unknown stays.",
			ParamsSchema: `{"type":"object","properties":{"keep":{"type":"array","maxItems":100000,"items":{"type":"string","maxLength":256}},` +
				`"keep_keys":{"type":"array","maxItems":100000,"items":{"type":"string","maxLength":128}},` +
				`"keep_volids":{"type":"array","maxItems":100000,"items":{"type":"string","maxLength":256}},` + sweepAgeSchema + `},"additionalProperties":false}`},
	}
}

// guestState says what a guest of the thaw's VMID is.
type guestState int

const (
	guestAbsent  guestState = iota
	guestWhole              // the machine itself, restored and unlocked
	guestHalf               // a restore that was cut off: locked "create", of this machine or unnamed
	guestForeign            // anything else holds the VMID
)

func (s *server) guestOf(ctx context.Context, kind string, vmid int, name string) (guestState, error) {
	exists, err := s.pve.exists(ctx, kind, vmid)
	if err != nil || !exists {
		return guestAbsent, err
	}
	lock, got, err := s.pve.guestConfig(ctx, kind, vmid)
	if err != nil {
		return guestAbsent, err
	}
	switch {
	case lock == "" && got == name && name != "":
		return guestWhole, nil
	case lock == "create" && (got == "" || got == name):
		return guestHalf, nil
	}
	return guestForeign, nil
}

// ownBackup says whether the notes of a backup are the record's note when it
// gave one, which may be a note from before #202 without a site, or else
// those of a freeze of this site.
func (s *server) ownBackup(b *backup, note string) bool {
	notes := strings.TrimSpace(b.Notes)
	if note != "" {
		return strings.HasPrefix(notes, freezeNote) && notes == note
	}
	return strings.HasPrefix(notes, s.notePrefix())
}

// volumeOK checks a backup volume and returns the storage it is on: the
// site's backup storage, or one it used before.
func (s *server) volumeOK(volid string) (string, error) {
	store := strings.SplitN(volid, ":", 2)[0]
	if !backupVolume.MatchString(volid) || !s.backupStorage(store) {
		return "", refuse(codes.InvalidArgument, "the backup volume %q is not on the site's backup storage", volid)
	}
	return store, nil
}

// backupStorage reports whether store is the site's backup storage or one
// it used before.
func (s *server) backupStorage(store string) bool {
	return store == s.storage || slices.Contains(s.former, store)
}

func (s *server) runKey(req *pluginpb.StartRequest) error {
	if req.DryRun {
		return nil
	}
	if req.Reservation == "" && req.Operation == "thaw" {
		return refuse(codes.InvalidArgument, "a thaw needs carrel's reservation")
	}
	if !keyPattern.MatchString(req.IdempotencyKey) {
		return refuse(codes.InvalidArgument, "%s needs an idempotency key of letters, digits and _.:-", req.Operation)
	}
	return nil
}

// parseThaw reads a start of thaw. carrel sends the frozen record's
// facts: the VMID, the kind, the name and the backup's volume and note.
func (s *server) parseThaw(req *pluginpb.StartRequest) (*run, error) {
	var params struct {
		Machine string `json:"machine"`
	}
	var f struct {
		VMID  int    `json:"vmid"`
		Kind  string `json:"kind"`
		Name  string `json:"name"`
		Volid string `json:"backup_volid"`
		Store string `json:"backup_storage"`
		Note  string `json:"backup_note"`
	}
	if json.Unmarshal([]byte(req.Params), &params) != nil || json.Unmarshal([]byte(req.Machine), &f) != nil {
		return nil, refuse(codes.InvalidArgument, "params and machine must be JSON objects")
	}
	if f.VMID <= 0 || params.Machine != strconv.Itoa(f.VMID) {
		return nil, refuse(codes.InvalidArgument, "the machine's facts do not name the machine of the params")
	}
	if kinds[f.Kind] == "" || f.Name == "" {
		return nil, refuse(codes.InvalidArgument, "a thaw needs the machine's kind (vm or ct) and name")
	}
	store, err := s.volumeOK(f.Volid)
	if err != nil {
		return nil, err
	}
	if f.Store != "" && f.Store != store {
		return nil, refuse(codes.InvalidArgument, "the backup is on %q, not on the site's backup storage", f.Store)
	}
	if err := s.runKey(req); err != nil {
		return nil, err
	}
	return &run{Key: req.IdempotencyKey, Operation: req.Operation, Kind: f.Kind, VMID: f.VMID, Name: f.Name,
		Volid: f.Volid, Storage: store, Target: s.guestStorage, Note: strings.TrimSpace(f.Note)}, nil
}

// parseDelete reads a start of frozen-delete.
func (s *server) parseDelete(req *pluginpb.StartRequest) (*run, error) {
	var p struct {
		Volid string `json:"volid"`
		Note  string `json:"note"`
		VMID  int    `json:"vmid"`
		Kind  string `json:"kind"`
		Name  string `json:"name"`
	}
	if json.Unmarshal([]byte(req.Params), &p) != nil {
		return nil, refuse(codes.InvalidArgument, "params must be a JSON object")
	}
	store, err := s.volumeOK(p.Volid)
	if err != nil {
		return nil, err
	}
	r := &run{Key: req.IdempotencyKey, Operation: req.Operation, Volid: p.Volid, Storage: store, Note: strings.TrimSpace(p.Note)}
	if p.VMID != 0 || p.Kind != "" || p.Name != "" {
		if p.VMID <= 0 || kinds[p.Kind] == "" || p.Name == "" {
			return nil, refuse(codes.InvalidArgument, "vmid, kind and name go together")
		}
		r.VMID, r.Kind, r.Name, r.Discard = p.VMID, p.Kind, p.Name, true
	}
	if err := s.runKey(req); err != nil {
		return nil, err
	}
	return r, nil
}

// dumpFile is the file of a backup on a storage that keeps files, such as
// vzdump-lxc-10100-2026_11_27-00_00_00.tar.zst.
var dumpFile = regexp.MustCompile(`^vzdump-(?:qemu|lxc)-([0-9]+)-`)

// fileBackup reports a backup that is a file on its storage, as every
// storage but a Proxmox Backup Server keeps one.
func fileBackup(volid string) bool {
	_, name, ok := strings.Cut(volid, ":backup/")
	return ok && dumpFile.MatchString(name)
}

// volidVMID is the VMID in a backup volume, such as 10100 in
// pbs:backup/vm/10100/2026-11-27T00:00:00Z or in
// local:backup/vzdump-qemu-10100-2026_11_27-00_00_00.vma.zst, or 0.
func volidVMID(volid string) int {
	parts := strings.Split(strings.SplitN(volid, ":", 2)[1], "/")
	id := ""
	switch {
	case len(parts) >= 3:
		id = parts[2]
	case len(parts) == 2:
		if m := dumpFile.FindStringSubmatch(parts[1]); m != nil {
			id = m[1]
		}
	}
	n, _ := strconv.Atoi(id)
	return n
}

// startThaw starts thaw or frozen-delete. Everything is checked
// before anything is sent: a refusal proves nothing ran.
func (s *server) startThaw(ctx context.Context, req *pluginpb.StartRequest) (*pluginpb.Operation, error) {
	var r *run
	var err error
	if req.Operation == "thaw" {
		r, err = s.parseThaw(req)
	} else {
		r, err = s.parseDelete(req)
	}
	if err != nil {
		return nil, err
	}
	backupVMID := volidVMID(r.Volid)
	if backupVMID <= 0 || (req.Operation == "thaw" && backupVMID != r.VMID) {
		return nil, refuse(codes.InvalidArgument, "the backup volume does not belong to the machine")
	}
	b, err := s.pve.backupVolid(ctx, r.Storage, backupVMID, r.Volid)
	if err != nil {
		// A storage that is disabled or kept off this node fails the list
		// too: that is a precondition, not an outage, so name it (#1263.1).
		if _, problem, stErr := s.backupStoreOf(ctx, r.Storage); stErr == nil && problem != "" {
			return nil, refuse(codes.FailedPrecondition, "%s", problem)
		}
		return nil, refuse(codes.Unavailable, "list the backups: %v", err)
	}
	if b != nil && !s.ownBackup(b, r.Note) {
		return nil, refuse(codes.FailedPrecondition, "the backup %s is not the backup of a frozen machine", r.Volid)
	}
	state := guestAbsent
	if r.Kind != "" {
		if state, err = s.guestOf(ctx, r.Kind, r.VMID, r.Name); err != nil {
			return nil, refuse(codes.Unavailable, "read the guest: %v", err)
		}
	}
	if req.Operation == "thaw" {
		// Only a storage that verifies backups gives one a state to ask for.
		verifies := true
		if state != guestWhole && b != nil {
			st, problem, err := s.backupStoreOf(ctx, r.Storage)
			if err != nil {
				return nil, refuse(codes.Unavailable, "read the backup storage: %v", err)
			}
			if problem != "" {
				return nil, refuse(codes.FailedPrecondition, "%s", problem)
			}
			verifies = st.verifies()
		}
		switch {
		case state == guestForeign:
			return nil, refuse(codes.FailedPrecondition, "the VMID %d is in use by another guest; if it is an unlocked cut-off restore of this machine, %s",
				r.VMID, destroyHint(r.Kind, r.VMID, false))
		case state == guestWhole && b != nil:
			// No run of this key restored it: an unlocked cut-off restore
			// also looks whole. Never remove the only backup on that guess.
			return nil, refuse(codes.FailedPrecondition, "the VMID %d holds a guest named %s while the backup %s is still on the storage; "+
				"it may be a cut-off restore that was unlocked, so the backup is kept: if it is, %s; if it is the restored machine, remove the backup with frozen-delete",
				r.VMID, r.Name, r.Volid, destroyHint(r.Kind, r.VMID, false))
		case state == guestWhole && b == nil:
			// A thaw that finished and removed its backup, asked again.
			r.Done, r.State, r.Result = true, "succeeded", thawResult(r, nil)
		case state != guestWhole && b == nil:
			return nil, refuse(codes.FailedPrecondition, "the backup %s is not on the storage", r.Volid)
		case state != guestWhole && (verifies || b.Verification.State != "") && b.Verification.State != "ok":
			// A backup that carries a state is judged by it on any storage.
			return nil, refuse(codes.FailedPrecondition, "the backup %s is not verified", r.Volid)
		}
	} else if state == guestForeign || state == guestWhole {
		// A delete removes a cut-off restore, never a machine that came back.
		return nil, refuse(codes.FailedPrecondition, "the VMID %d holds a machine that is not a cut-off restore", r.VMID)
	}
	if req.DryRun {
		return done(req.IdempotencyKey, "succeeded"), nil
	}
	switch {
	case r.Done:
	case state == guestHalf:
		r.Phase = "discard"
	case req.Operation == "thaw" && state == guestAbsent:
		r.Phase = "restore"
	default:
		r.Phase = "remove"
	}
	if r.Phase == "restore" || r.Phase == "discard" {
		if err := s.launch(ctx, r); err != nil {
			var api *apiError
			if !errors.As(err, &api) {
				return nil, refuse(codes.Unavailable, "%v", err)
			}
			// PVE refused the request and started no task: nothing ran.
			message := "PVE refused the " + r.Phase + ": " + api.Error()
			if r.Phase == "discard" {
				message += "; " + destroyHint(r.Kind, r.VMID, true)
			}
			s.fail(r, message+"; the backup is kept")
		}
	}
	if err := s.runs.save(r); err != nil {
		return nil, refuse(codes.Unavailable, "save the run: %v", err)
	}
	return s.answer(ctx, r), nil
}

// destroyHint tells an admin how to remove a cut-off restore by hand. PVE
// destroys a locked guest only with skiplock, which only root@pam may set.
// Unlocking alone is not enough: an unlocked half looks whole or foreign, and
// a thaw refuses both while the backup is there.
func destroyHint(kind string, vmid int, locked bool) string {
	cmd, id := map[string]string{"vm": "qm", "ct": "pct"}[kind], strconv.Itoa(vmid)
	run := cmd + " destroy " + id + " --purge"
	if locked {
		run = cmd + " unlock " + id + " && " + run
	}
	return "an admin on the node removes it with `" + run + "` and asks again"
}

// thawResult is what a thaw ends with. The backup the thaw left on the storage
// is reported as thaw_backup, so carrel can remove it with frozen-delete once
// it has committed the live row.
func thawResult(r *run, left *backup) string {
	res := map[string]any{"machine": map[string]any{"vmid": r.VMID, "name": r.Name, "state": "stopped"}, "backup_removed": left == nil}
	if left != nil {
		res["thaw_backup"] = map[string]any{"volid": left.Volid, "note": strings.TrimSpace(left.Notes)}
	}
	raw, _ := json.Marshal(res)
	return string(raw)
}

// followThaw moves a thaw or a delete as far as PVE shows it can go.
func (s *server) followThaw(ctx context.Context, r *run) bool {
	switch r.Phase {
	case "restore":
		return s.followRestore(ctx, r)
	case "discard":
		return s.followDiscard(ctx, r)
	case "remove":
		return s.followRemove(ctx, r)
	}
	s.fail(r, "the run is in no known phase")
	return false
}

// lose ends a thaw that did not restore the machine; the backup is kept.
func (s *server) lose(r *run, message string) {
	s.fail(r, message+"; the backup "+r.Volid+" is kept")
	if r.Cancelled {
		r.State = "cancelled"
	}
}

func (s *server) followRestore(ctx context.Context, r *run) bool {
	known, exit := s.taskEnd(ctx, r)
	if !known || r.Done {
		return false
	}
	if exit == "OK" {
		state, err := s.guestOf(ctx, r.Kind, r.VMID, r.Name)
		if err != nil {
			return false
		}
		if state != guestWhole {
			s.lose(r, "the restore ended but the machine is not there as the backup holds it")
			return false
		}
		// The plugin never removes a backup as part of a thaw: until carrel
		// has committed the live row, the backup is the only copy.
		b, err := s.pve.backupVolid(ctx, r.Storage, volidVMID(r.Volid), r.Volid)
		if err != nil {
			slog.Warn("freeze_backup_unreadable", "key", r.Key, "error", err)
			return false
		}
		r.Done, r.State, r.Result = true, "succeeded", thawResult(r, b)
		return false
	}
	message := "the PVE restore task failed: " + exit
	if r.Cancelled {
		message = "cancelled"
	}
	state, err := s.guestOf(ctx, r.Kind, r.VMID, r.Name)
	if err != nil {
		return false
	}
	if state != guestHalf {
		s.lose(r, message)
		return false
	}
	// PVE leaves a failed restore locked: take the half away.
	r.Error = message
	r.Phase, r.UPID, r.Before, r.SentAt = "discard", "", nil, 0
	var api *apiError
	if err := s.launch(ctx, r); errors.As(err, &api) {
		s.lose(r, message+"; PVE refused to remove the half restored machine: "+api.Error()+"; "+destroyHint(r.Kind, r.VMID, true))
	}
	return false
}

func (s *server) followDiscard(ctx context.Context, r *run) bool {
	known, exit := s.taskEnd(ctx, r)
	if !known || r.Done {
		return false
	}
	state, err := s.guestOf(ctx, r.Kind, r.VMID, r.Name)
	if err != nil {
		return false
	}
	if state != guestAbsent {
		message := "the half restored machine was not removed (" + exit + ")"
		if state == guestHalf {
			// PVE destroys a locked guest only with skiplock, which only
			// root@pam may set, never an API token.
			message += "; it is locked: " + destroyHint(r.Kind, r.VMID, true)
		}
		if r.Error != "" {
			message += "; " + r.Error
		}
		s.lose(r, message)
		return false
	}
	switch {
	case r.Error != "":
		// A restore that failed: its half is gone.
		s.lose(r, r.Error+"; the half restored machine was removed")
		return false
	case r.Operation == "thaw":
		// A cut-off thaw of an earlier run: restore again.
		r.Phase, r.UPID, r.Before, r.SentAt = "restore", "", nil, 0
		var api *apiError
		if err := s.launch(ctx, r); errors.As(err, &api) {
			s.lose(r, "PVE refused the restore: "+api.Error())
			return false
		}
		return false
	}
	r.Phase, r.UPID, r.Before, r.SentAt = "remove", "", nil, 0
	return true
}

// followRemove removes the backup of a frozen-delete; a backup that stays fails it.
func (s *server) followRemove(ctx context.Context, r *run) bool {
	var b *backup
	if r.UPID == "" {
		var err error
		b, err = s.pve.backupVolid(ctx, r.Storage, volidVMID(r.Volid), r.Volid)
		if err != nil {
			slog.Warn("freeze_backup_unreadable", "key", r.Key, "error", err)
			return false
		}
		if b != nil && !s.ownBackup(b, r.Note) {
			s.fail(r, "the backup "+r.Volid+" is not the backup of a frozen machine")
			return false
		}
	}
	ended, left, cause := s.removeStep(ctx, r, b)
	if !ended {
		return false
	}
	if r.Operation == "thaw" {
		r.Done, r.State, r.Result = true, "succeeded", thawResult(r, left)
		if left != nil {
			slog.Warn("freeze_thaw_backup_kept", "key", r.Key, "volid", left.Volid, "error", cause)
		}
		return false
	}
	if left != nil {
		s.fail(r, "the backup "+r.Volid+" could not be removed: "+cause)
		return false
	}
	res, _ := json.Marshal(map[string]any{"deleted": true, "volid": r.Volid})
	r.Done, r.State, r.Result = true, "succeeded", string(res)
	return false
}

// removeStep moves the removal of a backup one step, and never waits: PVE
// removes a backup in a task, which the run keeps in r.UPID and follows across
// calls. With no task followed yet it starts the removal of b, the backup as
// just looked up (nil: it is gone). ended is false while the removal goes on:
// the task runs, its state cannot be read, or the request went unanswered and
// the next look sees whether the backup is still there. Once ended, kept is
// the backup when it stayed on the storage, and cause says why.
func (s *server) removeStep(ctx context.Context, r *run, b *backup) (ended bool, kept *backup, cause string) {
	if r.UPID != "" {
		known, kept, cause := s.removalEnd(ctx, r.UPID, r.Storage, r.Volid, r.Unprotected)
		if known {
			r.UPID = ""
		}
		return known, kept, cause
	}
	if b == nil {
		return true, nil, ""
	}
	// Kept across a request sent again, which finds the protection lifted.
	r.Unprotected = r.Unprotected || b.Protected != 0
	id, err := s.pve.startRemoval(ctx, r.Storage, b)
	var api *apiError
	switch {
	case errors.As(err, &api):
		// PVE refused: no task runs, the backup stays.
		s.reprotect(ctx, r.Storage, b, r.Unprotected)
		return true, b, err.Error()
	case err != nil:
		slog.Warn("freeze_removal_unanswered", "key", r.Key, "volid", b.Volid, "error", err)
		return false, nil, ""
	case id == "":
		return true, nil, ""
	}
	r.UPID, r.Volid = id, b.Volid
	return false, nil, ""
}

// removalEnd looks once at the removal task id of the backup volid. known is
// false while the task runs or its state or the storage cannot be read. Once
// the task has ended, kept is the backup when it is still on the storage, with
// its protection put back if the removal lifted it, and cause says why.
func (s *server) removalEnd(ctx context.Context, id, storage, volid string, unprotected bool) (known bool, kept *backup, cause string) {
	ended, exit, err := s.pve.taskStatus(ctx, id)
	if err != nil || !ended {
		return false, nil, ""
	}
	b, err := s.pve.backupVolid(ctx, storage, volidVMID(volid), volid)
	if err != nil {
		slog.Warn("freeze_backup_unreadable", "volid", volid, "error", err)
		return false, nil, ""
	}
	if b == nil {
		return true, nil, ""
	}
	cause = "PVE's removal task failed: " + exit
	if exit == "OK" {
		cause = "PVE's removal task ended but the backup is still there"
	}
	s.reprotect(ctx, storage, b, unprotected)
	return true, b, cause
}

// reprotect puts back the protection a removal that failed lifted, so a
// prune job still skips the backup that stays.
func (s *server) reprotect(ctx context.Context, storage string, b *backup, unprotected bool) {
	if !unprotected {
		return
	}
	if err := s.pve.protect(ctx, storage, b.Volid, true); err != nil {
		slog.Warn("freeze_reprotect_failed", "volid", b.Volid, "error", err)
		return
	}
	b.Protected = 1
}

// sweep lists the freeze backups no record names and, with older_than,
// removes those older than that.
func (s *server) sweep(ctx context.Context, req *pluginpb.StartRequest) (*pluginpb.Operation, error) {
	var p struct {
		Keep       []string `json:"keep"`
		KeepKeys   []string `json:"keep_keys"`
		KeepVolids []string `json:"keep_volids"`
		OlderThan  int64    `json:"older_than"`
	}
	if json.Unmarshal([]byte(req.Params), &p) != nil {
		return nil, refuse(codes.InvalidArgument, "params must be a JSON object")
	}
	list, err := s.pve.backupList(ctx, s.storage, map[string][]string{"content": {"backup"}})
	if err != nil {
		return nil, refuse(codes.Unavailable, "list the backups: %v", err)
	}
	// A key names the note a freeze of this site writes under it.
	keep := slices.Clone(p.Keep)
	for _, k := range p.KeepKeys {
		keep = append(keep, s.notePrefix()+k)
	}
	orphans, removed, failed, pending := []string{}, []string{}, []string{}, []string{}
	for i := range list {
		b := &list[i]
		notes := strings.TrimSpace(b.Notes)
		// Another site's backups, and those without a site, are never this
		// sweep's: only the record that names one removes it.
		if !strings.HasPrefix(notes, s.notePrefix()) || slices.Contains(keep, notes) || slices.Contains(p.KeepVolids, b.Volid) || !backupVolume.MatchString(b.Volid) {
			continue
		}
		orphans = append(orphans, b.Volid)
		// Only a backup whose age is known goes.
		if p.OlderThan > 0 && !req.DryRun && b.CTime > 0 && b.CTime < s.now().Unix()-p.OlderThan {
			id, err := s.pve.startRemoval(ctx, s.storage, b)
			if err != nil {
				s.reprotect(ctx, s.storage, b, b.Protected != 0)
				failed = append(failed, b.Volid)
				continue
			}
			if id == "" {
				removed = append(removed, b.Volid)
				continue
			}
			// One look at the removal task, never a wait: a removal still
			// running is pending, and the next sweep sees whether it stayed.
			known, kept, _ := s.removalEnd(ctx, id, s.storage, b.Volid, b.Protected != 0)
			switch {
			case !known:
				pending = append(pending, b.Volid)
			case kept != nil:
				failed = append(failed, b.Volid)
			default:
				removed = append(removed, b.Volid)
			}
		}
	}
	res, _ := json.Marshal(map[string]any{"orphans": orphans, "removed": removed, "failed": failed, "pending": pending})
	op := done(req.IdempotencyKey, "succeeded")
	op.Result = string(res)
	return op, nil
}
