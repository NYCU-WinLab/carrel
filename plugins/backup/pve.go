package backup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
)

// pve is the Proxmox VE HTTP API of the node the plugin runs on. It acts
// with an API token, and verifies the node's certificate against the cluster CA.
type pve struct {
	base, token, node string
	client            *http.Client
}

// apiError is an answer PVE gave: the request reached it and was refused.
// Any other error says nothing of what PVE did. A status from 502 up is not
// PVE's answer: pveproxy gives 59x of its own when pvedaemon is slow, and
// pvedaemon may still start the task.
type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("PVE answered %d: %s", e.Status, e.Message) }

func newPVE(base, token, node, caFile string) (*pve, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read the PVE CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the PVE CA file holds no certificate")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &pve{base: strings.TrimRight(base, "/"), token: token, node: node,
		client: &http.Client{Transport: transport, Timeout: 30 * time.Second}}, nil
}

// do sends one request and returns the answer's data.
func (p *pve) do(ctx context.Context, method, path string, form url.Values) (json.RawMessage, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+"/api2/json"+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", p.token)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 502 {
		return nil, fmt.Errorf("PVE's proxy answered %s", resp.Status)
	}
	if resp.StatusCode >= 300 {
		// PVE puts the reason in the status line, and field errors in the body.
		message := strings.TrimSpace(strings.TrimPrefix(resp.Status, fmt.Sprint(resp.StatusCode)))
		var e struct {
			Errors map[string]string `json:"errors"`
		}
		if json.Unmarshal(raw, &e) == nil {
			for k, v := range e.Errors {
				message += fmt.Sprintf("; %s: %s", k, strings.TrimSpace(v))
			}
		}
		return nil, &apiError{Status: resp.StatusCode, Message: message}
	}
	var out struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("PVE answered with no JSON: %w", err)
	}
	return out.Data, nil
}

// version answers whether the API is reachable with the token.
func (p *pve) version(ctx context.Context) error {
	_, err := p.do(ctx, http.MethodGet, "/version", nil)
	return err
}

// needed are the privileges the token must hold, by the path they are held
// on. VM.Backup and Datastore.AllocateSpace write a backup; Datastore.Allocate
// removes one; VM.Backup restores over the guest with force; SDN.Use
// lets a restore keep the guest's NICs on their networks. The token reads
// only the tasks it started, which needs no Sys.Audit on the node.
func needed(storage, guestStorage string) map[string][]string {
	need := map[string][]string{
		"/vms":                {"VM.Audit", "VM.Backup"},
		"/storage/" + storage: {"Datastore.Audit", "Datastore.AllocateSpace", "Datastore.Allocate"},
	}
	for _, zone := range []string{"tenants", "private"} {
		need["/sdn/zones/"+zone] = []string{"SDN.Use"}
	}
	if guestStorage != storage {
		need["/storage/"+guestStorage] = []string{"Datastore.AllocateSpace"}
	}
	return need
}

// missing are the needed privileges the token does not hold, as "<priv> on <path>".
func (p *pve) missing(ctx context.Context, storage, guestStorage string) ([]string, error) {
	need := needed(storage, guestStorage)
	paths := make([]string, 0, len(need))
	for path := range need {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	out := []string{}
	for _, path := range paths {
		raw, err := p.do(ctx, http.MethodGet, "/access/permissions?"+url.Values{"path": {path}}.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var perms map[string]map[string]int
		if err := json.Unmarshal(raw, &perms); err != nil {
			return nil, fmt.Errorf("PVE's permissions: %w", err)
		}
		for _, priv := range need[path] {
			if _, ok := perms[path][priv]; !ok {
				out = append(out, priv+" on "+path)
			}
		}
	}
	return out, nil
}

// backupStore is the backup storage as the cluster configures it.
type backupStore struct {
	Storage string `json:"storage"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Shared  int    `json:"shared"`
	Nodes   string `json:"nodes"`
	Disable int    `json:"disable"`
}

// verifies reports a storage whose backups get a verification state. Only a
// Proxmox Backup Server gives one: on any other type a backup never has it,
// so the type decides, never a backup that lacks the state (#992).
func (b *backupStore) verifies() bool { return b.Type == "pbs" }

// holdsBackups reports the content type a vzdump needs.
func (b *backupStore) holdsBackups() bool {
	return slices.Contains(strings.Split(b.Content, ","), "backup")
}

// storageOf is the storage as the cluster configures it, or nil when the
// cluster has none by that name or keeps it off this node. The configuration
// answers at once. The node's own storage list first checks every storage
// the node has, and one slow check outlasts the time a plugin has to answer:
// an NFS server that drops port 111 costs 10 seconds each time (#992).
func (p *pve) storageOf(ctx context.Context, storage string) (*backupStore, error) {
	data, err := p.do(ctx, http.MethodGet, "/storage/"+url.PathEscape(storage), nil)
	if err != nil {
		var api *apiError
		if errors.As(err, &api) && api.Status == http.StatusInternalServerError && strings.Contains(api.Message, "does not exist") {
			return nil, nil
		}
		return nil, err
	}
	var st backupStore
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("PVE's storage configuration: %w", err)
	}
	if st.Type == "" {
		return nil, errors.New("PVE gave the storage no type")
	}
	if st.Nodes != "" && !slices.Contains(strings.Split(st.Nodes, ","), p.node) {
		return nil, nil
	}
	return &st, nil
}

// kinds are the API names of the guest kinds.
var kinds = map[string]string{"vm": "qemu", "ct": "lxc"}

// guest is the API path of a guest on this node.
func (p *pve) guest(kind string, vmid int) string {
	return fmt.Sprintf("/nodes/%s/%s/%d", url.PathEscape(p.node), kinds[kind], vmid)
}

// status is the guest's power state: running, stopped or paused.
func (p *pve) status(ctx context.Context, kind string, vmid int) (string, error) {
	data, err := p.do(ctx, http.MethodGet, p.guest(kind, vmid)+"/status/current", nil)
	if err != nil {
		return "", err
	}
	var s struct {
		Status    string `json:"status"`
		QMPStatus string `json:"qmpstatus"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return "", err
	}
	if s.QMPStatus == "paused" || s.QMPStatus == "suspended" {
		return "paused", nil
	}
	return s.Status, nil
}

// upid reads the task a request started.
func upid(data json.RawMessage) (string, error) {
	var id string
	if err := json.Unmarshal(data, &id); err != nil || !strings.HasPrefix(id, "UPID:") {
		return "", fmt.Errorf("PVE answered with no task: %s", data)
	}
	return id, nil
}

// tasks are the UPIDs of the tasks of type tt on the guest that this token
// started at or after since, running or ended, oldest first.
func (p *pve) tasks(ctx context.Context, tt string, vmid int, since int64) ([]string, error) {
	// source=all: the default lists only tasks that have ended.
	q := url.Values{"vmid": {fmt.Sprint(vmid)}, "typefilter": {tt}, "since": {fmt.Sprint(since)}, "limit": {"500"}, "source": {"all"}}
	data, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/tasks?%s", url.PathEscape(p.node), q.Encode()), nil)
	if err != nil {
		return nil, err
	}
	var tasks []struct {
		UPID      string `json:"upid"`
		Type      string `json:"type"`
		ID        string `json:"id"`
		StartTime int64  `json:"starttime"`
	}
	if err := json.Unmarshal(data, &tasks); err != nil {
		return nil, err
	}
	// A UPID ends with the user that started the task.
	mine := ":" + p.tokenID() + ":"
	sort.SliceStable(tasks, func(i, j int) bool { return tasks[i].StartTime < tasks[j].StartTime })
	out := []string{}
	for _, t := range tasks {
		if t.Type == tt && t.ID == fmt.Sprint(vmid) && t.StartTime >= since && strings.HasSuffix(t.UPID, mine) {
			out = append(out, t.UPID)
		}
	}
	return out, nil
}

// tokenID is the user part of the token, such as root@pam!carrel-freeze.
func (p *pve) tokenID() string {
	id := strings.TrimPrefix(p.token, "PVEAPIToken=")
	if i := strings.LastIndex(id, "="); i >= 0 {
		id = id[:i]
	}
	return id
}

// taskStatus says whether a task has ended and, if so, its exit status.
func (p *pve) taskStatus(ctx context.Context, upid string) (ended bool, exit string, err error) {
	data, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/tasks/%s/status", url.PathEscape(p.node), url.PathEscape(upid)), nil)
	if err != nil {
		return false, "", err
	}
	var s struct {
		Status     string `json:"status"`
		ExitStatus string `json:"exitstatus"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return false, "", err
	}
	return s.Status == "stopped", s.ExitStatus, nil
}

// backup is a backup on the storage as PVE lists it.
type backup struct {
	Volid        string `json:"volid"`
	Notes        string `json:"notes"`
	Size         int64  `json:"size"`
	CTime        int64  `json:"ctime"`
	Protected    int    `json:"protected"`
	Verification struct {
		State string `json:"state"`
	} `json:"verification"`
}

// startRemoval asks PVE to remove a backup, lifting its protection first.
// PVE removes it in a task (imgdel) and answers with the task's UPID, so the
// answer alone is not the removal: the caller follows the task across calls,
// never inside one. "" means PVE answered with no task and removed it at once.
func (p *pve) startRemoval(ctx context.Context, storage string, b *backup) (string, error) {
	if b.Protected != 0 {
		if err := p.protect(ctx, storage, b.Volid, false); err != nil {
			return "", err
		}
	}
	data, err := p.do(ctx, http.MethodDelete, fmt.Sprintf("/nodes/%s/storage/%s/content/%s", url.PathEscape(p.node), url.PathEscape(storage), url.PathEscape(b.Volid)), nil)
	if err != nil {
		return "", err
	}
	if len(data) == 0 || string(data) == "null" {
		return "", nil
	}
	return upid(data)
}

// backupList lists the backups of the storage that match the query.
func (p *pve) backupList(ctx context.Context, storage string, q url.Values) ([]backup, error) {
	data, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/storage/%s/content?%s", url.PathEscape(p.node), url.PathEscape(storage), q.Encode()), nil)
	if err != nil {
		return nil, err
	}
	var list []backup
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// protect marks a backup protected or not.
func (p *pve) protect(ctx context.Context, storage, volid string, on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	_, err := p.do(ctx, http.MethodPut, fmt.Sprintf("/nodes/%s/storage/%s/content/%s", url.PathEscape(p.node), url.PathEscape(storage), url.PathEscape(volid)), url.Values{"protected": {v}})
	return err
}

// backupsOf are the guest's backups on the storage whose notes start with
// prefix, oldest first. A backup with other notes is never one of carrel's.
func (p *pve) backupsOf(ctx context.Context, storage string, vmid int, prefix string) ([]backup, error) {
	list, err := p.backupList(ctx, storage, url.Values{"content": {"backup"}, "vmid": {fmt.Sprint(vmid)}})
	if err != nil {
		return nil, err
	}
	out := []backup{}
	for _, b := range list {
		if strings.HasPrefix(strings.TrimSpace(b.Notes), prefix) {
			out = append(out, b)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CTime < out[j].CTime })
	return out, nil
}

// startBackup starts a backup of the running or stopped guest without
// stopping it: a snapshot-mode vzdump, unprotected so the plugin's own
// pruning can remove it, and with remove=0 so vzdump prunes nothing itself.
func (p *pve) startBackup(ctx context.Context, storage string, vmid int, note string) (string, error) {
	data, err := p.do(ctx, http.MethodPost, fmt.Sprintf("/nodes/%s/vzdump", url.PathEscape(p.node)), url.Values{
		"vmid": {fmt.Sprint(vmid)}, "storage": {storage}, "mode": {"snapshot"}, "notes-template": {note},
		"protected": {"0"}, "remove": {"0"}})
	if err != nil {
		return "", err
	}
	return upid(data)
}

// startRestore restores a backup over the guest, which must be stopped.
// The disks go to the site's guest storage; the backup brings its own
// configuration, tags and NICs back.
func (p *pve) startRestore(ctx context.Context, kind string, vmid int, volid, guestStorage string) (string, error) {
	form := url.Values{"vmid": {fmt.Sprint(vmid)}, "storage": {guestStorage}, "force": {"1"}}
	if kind == "ct" {
		form.Set("ostemplate", volid)
		form.Set("restore", "1")
	} else {
		form.Set("archive", volid)
	}
	data, err := p.do(ctx, http.MethodPost, fmt.Sprintf("/nodes/%s/%s", url.PathEscape(p.node), kinds[kind]), form)
	if err != nil {
		return "", err
	}
	return upid(data)
}

// guestConfig is the guest's configuration as PVE gives it.
func (p *pve) guestConfig(ctx context.Context, kind string, vmid int) (map[string]any, error) {
	data, err := p.do(ctx, http.MethodGet, p.guest(kind, vmid)+"/config", nil)
	if err != nil {
		return nil, err
	}
	c := map[string]any{}
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	return c, nil
}

// backupConfig is the guest configuration a backup holds, as key: value
// lines read into a map. Lines of a snapshot section ([name]) are skipped.
func (p *pve) backupConfig(ctx context.Context, volid string) (map[string]string, error) {
	data, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/vzdump/extractconfig?%s", url.PathEscape(p.node), url.Values{"volume": {volid}}.Encode()), nil)
	if err != nil {
		return nil, err
	}
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return nil, fmt.Errorf("PVE's backup configuration: %w", err)
	}
	return parseConfig(text), nil
}

// parseConfig reads PVE configuration text up to the first section.
func parseConfig(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			break
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// snapshotCount is how many snapshots the guest has, not counting PVE's
// "current".
func (p *pve) snapshotCount(ctx context.Context, kind string, vmid int) (int, error) {
	data, err := p.do(ctx, http.MethodGet, p.guest(kind, vmid)+"/snapshot", nil)
	if err != nil {
		return 0, err
	}
	var list []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return 0, err
	}
	n := 0
	for _, s := range list {
		if s.Name != "current" {
			n++
		}
	}
	return n, nil
}
