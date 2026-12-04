package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// run is one operation under its idempotency key, as the state directory
// keeps it. It is written before each request that starts a PVE task, and
// again with the task's UPID, so a plugin that restarts finds the task
// again, or learns that it never started.
type run struct {
	// resend is set while a removal whose first answer was lost is sent
	// again; it is never saved.
	resend    bool
	Key       string `json:"key"`
	Operation string `json:"operation"`
	Kind      string `json:"kind"`
	VMID      int    `json:"vmid"`
	// Prefix starts the notes of every backup of the machine; Note is the
	// notes of the backup this run makes.
	Prefix string `json:"prefix"`
	Note   string `json:"note,omitempty"`
	// Phase is the step the run is at: backup, verify (find the backup and
	// what to remove), remove or restore.
	Phase string `json:"phase"`
	// Volid is the backup a restore uses, or the one a backup made.
	Volid string `json:"volid,omitempty"`
	// Pending are the backups still to remove, oldest first; the first is
	// the one Removing names while its removal runs.
	Pending  []string `json:"pending,omitempty"`
	Removing string   `json:"removing,omitempty"`
	// SentAt is when the task's start request was about to go, in Unix seconds.
	SentAt int64  `json:"sent_at,omitempty"`
	UPID   string `json:"upid,omitempty"`
	// Before are the tasks of the same type on the guest that were there
	// before the request: none of them is the run's.
	Before []string `json:"before,omitempty"`
	// Ambiguous: more than one task could be the run's; a person must look.
	Ambiguous bool `json:"ambiguous,omitempty"`
	// Done runs keep their outcome: a later call answers the same.
	Done      bool   `json:"done,omitempty"`
	State     string `json:"state,omitempty"`
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	Result    string `json:"result,omitempty"`
}

type store struct{ dir string }

func (s store) path(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:])+".json")
}

// load is the run of key, or nil when there is none.
func (s store) load(key string) (*run, error) {
	raw, err := os.ReadFile(s.path(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r run
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// save writes the run so that it survives a crash: a temporary file,
// synced, renamed over the old one, and the directory synced.
func (s store) save(r *run) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	path := s.path(r.Key)
	f, err := os.CreateTemp(s.dir, ".run-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// runKeep is how long a finished run's file stays (#1249). Carrel follows a
// run for at most 2 hours and a retry sends a new key, so no key comes back
// this late; the file only answers such a resend the same.
const runKeep = 30 * 24 * time.Hour

// prune removes the files of finished runs last written before cutoff, and
// says how many went. A run still going, or a file it cannot read, stays.
func (s store) prune(cutoff time.Time) (int, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || filepath.Ext(name) != ".json" || strings.HasPrefix(name, ".") {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		path := filepath.Join(s.dir, name)
		raw, err := os.ReadFile(path)
		var r run
		if err != nil || json.Unmarshal(raw, &r) != nil || !r.Done {
			continue
		}
		if err := os.Remove(path); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}
