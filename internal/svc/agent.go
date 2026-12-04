//go:build linux

package svc

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	"github.com/NYCU-WinLab/carrel/internal/schedule"
)

// The host agent keeps a service host at the control plane's desired state
// (PLAN 7.11). It asks for the state with the host's one token, builds the
// versions it lacks, puts each service's current version live, removes what
// the state no longer names, and reports what the host holds. Both sides are
// level-triggered: the agent sends the whole inventory after every pass, so a
// lost report or a restart on either side heals on the next pass.

// DesiredVersion is one version of a service, as the control plane asks for it.
type DesiredVersion struct {
	Version        string `json:"version"`
	Image          string `json:"image"`
	Port           int    `json:"port"`
	MemoryMB       int    `json:"memory_mb"`
	Mode           string `json:"mode"`
	IdleSeconds    int    `json:"idle_seconds"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	MaxInstances   int    `json:"max_instances"`
	WakePath       string `json:"wake_path,omitempty"`
	// HasEnv says the version has the member's KEY=VALUE pairs. The agent
	// fetches them only to build it, and writes them into the version's
	// root file system, never into service.json.
	HasEnv bool `json:"has_env,omitempty"`
	// HasAuth says the image's registry wants the member's credentials,
	// which the agent fetches only to build the version.
	HasAuth bool `json:"has_auth,omitempty"`
}

// DesiredService names a service on the host, t<tenant>-<name>, its
// versions to keep and the one to put live. Current is empty until a version
// built.
type DesiredService struct {
	ID       string           `json:"id"`
	Current  string           `json:"current,omitempty"`
	Versions []DesiredVersion `json:"versions"`
	// Schedules fire requests to the service on this host (#643).
	Schedules []schedule.Schedule `json:"schedules,omitempty"`
}

// Desired is the whole state of one host.
type Desired struct {
	Revision int64            `json:"revision"`
	Services []DesiredService `json:"services"`
}

// HeldVersion is a version the host holds, or failed to build.
type HeldVersion struct {
	Version string `json:"version"`
	// State is "ready", "failed", or "kept": on disk, but no longer named.
	State  string `json:"state"`
	Bytes  int64  `json:"bytes,omitempty"`
	Digest string `json:"digest,omitempty"`
	Error  string `json:"error,omitempty"`
}

// HeldService is what the host holds of one service.
type HeldService struct {
	ID       string        `json:"id"`
	Current  string        `json:"current,omitempty"`
	Versions []HeldVersion `json:"versions"`
}

// Inventory is the agent's report after a pass.
type Inventory struct {
	Revision int64         `json:"revision"`
	Services []HeldService `json:"services"`
}

// Agent runs on a service host next to the router.
type Agent struct {
	// Control is the control plane's base URL, Token the host's token.
	Control string
	Token   string
	Root    string
	Client  *http.Client
	// Build makes one version. It must not activate it. The agent holds
	// the service's lock while it runs.
	Build func(ctx context.Context, f Service, image string, env []string, auth *RegistryAuth) error
	// Lock takes a service's lock, the one a build from the command line
	// takes too. It fails at once when the lock is held.
	Lock func(name string) (unlock func(), err error)
	// Forget tells the router a service changed or went away.
	Forget func(name string)
	// Scheduler fires the services' schedules; nil fires none.
	Scheduler *Scheduler
	// EnvKey opens environments sealed to this host (envkey.go); nil
	// takes only environments carrel sends open.
	EnvKey        hpke.PrivateKey
	keyRegistered bool
	keyRetryAt    time.Time
	// failed holds the error of a version that did not build, so the agent
	// does not build it again while the control plane still names it.
	failed map[string]string
	// retries counts a version's failed builds, and retryAt holds when it
	// may build again: a registry hiccup or a full disk must not fail a
	// version for good.
	retries map[string]int
	retryAt map[string]time.Time
}

// transient says a failed build may work when tried again: the network or the
// registry failed, or the disk was full. A wrong name, a refused pull or a bad
// image fails the version at once.
func transient(err error) bool {
	var te *transport.Error
	if errors.As(err, &te) {
		return te.StatusCode >= 500 || te.StatusCode == http.StatusTooManyRequests
	}
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOSPC)
}

// buildRetryPauses are the pauses before building a version again after a
// failed build; the build after the last pause that fails, fails the version.
// They add up to 2.5 minutes, inside the deploy action's default 300 second
// wait.
var buildRetryPauses = []time.Duration{30 * time.Second, 2 * time.Minute}

const (
	// agentPoll is how long one request for the state may wait for a change.
	agentPoll = 30 * time.Second
	// agentRetry is the pause after a failed request.
	agentRetry = 5 * time.Second
	// maxState bounds the desired state the agent reads.
	maxState = 4 << 20
	// maxError bounds a build error in a report.
	maxError = 2000
)

// Run asks for the state and applies it until ctx ends.
func (a *Agent) Run(ctx context.Context) {
	if a.failed == nil {
		a.failed = map[string]string{}
	}
	// Log requests are answered beside the state poll, so a long build
	// does not hold them up.
	logs := make(chan struct{})
	go func() {
		defer close(logs)
		a.serveLogs(ctx)
	}()
	defer func() { <-logs }()
	var since int64 = -1
	for ctx.Err() == nil {
		a.registerKey(ctx)
		desired, err := a.fetch(ctx, since)
		if err == nil && desired.Revision < since {
			// An older state than one already applied comes from a control
			// plane restored from a backup or a stale copy. Applying it would
			// remove what newer states built; a restart of the agent accepts it.
			err = fmt.Errorf("the control plane's revision went back from %d to %d", since, desired.Revision)
		}
		if err == nil {
			a.apply(ctx, desired)
			err = a.report(ctx, a.inventory(desired))
			since = desired.Revision
		}
		if err != nil && ctx.Err() == nil {
			slog.Warn("service host agent", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(agentRetry):
			}
		}
	}
}

// fetch waits for a state newer than since. The control plane answers at
// once when it has one, and otherwise at the end of the poll with the same
// revision, which serves as a heartbeat.
func (a *Agent) fetch(ctx context.Context, since int64) (Desired, error) {
	query := url.Values{"since": {strconv.FormatInt(since, 10)}, "wait": {strconv.Itoa(int(agentPoll / time.Second))}}
	ctx, cancel := context.WithTimeout(ctx, agentPoll+15*time.Second)
	defer cancel()
	var answer struct {
		Revision *int64            `json:"revision"`
		Services *[]DesiredService `json:"services"`
	}
	if err := a.call(ctx, http.MethodGet, "/services/v1/agent/state?"+query.Encode(), nil, &answer); err != nil {
		return Desired{}, err
	}
	// An empty list removes every service, so only a whole state counts:
	// an answer without both fields is an error, never "nothing".
	if answer.Revision == nil || answer.Services == nil {
		return Desired{}, errors.New("the control plane's state lacks revision or services")
	}
	desired := Desired{Revision: *answer.Revision, Services: *answer.Services}
	if err := desired.check(); err != nil {
		return Desired{}, fmt.Errorf("the control plane's state is refused: %w", err)
	}
	return desired, nil
}

var envKeyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// checkEnv refuses pairs the guest's init could not set as given.
func checkEnv(env []string) error {
	size := 0
	for _, pair := range env {
		key, _, ok := strings.Cut(pair, "=")
		if !ok || !envKeyRE.MatchString(key) || strings.ContainsAny(pair, "\x00\n\r") {
			return errors.New("an environment entry is not KEY=VALUE")
		}
		size += len(pair)
	}
	if size > 128<<10 || len(env) > 200 {
		return errors.New("the environment is too large")
	}
	return nil
}

// fetchEnv asks the control plane for a version's environment.
func (a *Agent) fetchEnv(ctx context.Context, id, version string) ([]string, error) {
	var answer struct {
		Env    *[]string `json:"env"`
		EnvBox *string   `json:"env_box"`
	}
	query := url.Values{"service": {id}, "version": {version}}
	if err := a.call(ctx, http.MethodGet, "/services/v1/agent/env?"+query.Encode(), nil, &answer); err != nil {
		return nil, err
	}
	if answer.EnvBox != nil {
		env, err := a.openEnv(id, *answer.EnvBox)
		if err != nil {
			// The same box never opens on a later try: fail the version.
			return nil, &statusError{code: http.StatusConflict, message: err.Error()}
		}
		answer.Env = &env
	}
	if answer.Env == nil {
		return nil, errors.New("the answer lacks env")
	}
	if err := checkEnv(*answer.Env); err != nil {
		return nil, err
	}
	return *answer.Env, nil
}

// fetchAuth asks the control plane for the credentials of a version's image.
func (a *Agent) fetchAuth(ctx context.Context, id, version string) (*RegistryAuth, error) {
	var answer struct {
		Auth     *RegistryAuth `json:"auth"`
		AuthBox  *string       `json:"auth_box"`
		Registry string        `json:"registry"`
	}
	query := url.Values{"service": {id}, "version": {version}}
	if err := a.call(ctx, http.MethodGet, "/services/v1/agent/auth?"+query.Encode(), nil, &answer); err != nil {
		return nil, err
	}
	if answer.AuthBox != nil {
		auth, err := a.openAuth(id, answer.Registry, *answer.AuthBox)
		if err != nil {
			// The same box never opens on a later try: fail the version.
			return nil, &statusError{code: http.StatusConflict, message: err.Error()}
		}
		answer.Auth = auth
	}
	if answer.Auth == nil || answer.Auth.Registry == "" || answer.Auth.Username == "" || answer.Auth.Password == "" {
		return nil, errors.New("the answer lacks credentials")
	}
	return answer.Auth, nil
}

// check refuses a state with any part the agent cannot use, before any file
// changes: a service skipped for a bad field would look unnamed, and its
// files would go.
func (d Desired) check() error {
	ids := map[string]bool{}
	for _, f := range d.Services {
		if !nameRE.MatchString(f.ID) || ids[f.ID] {
			return fmt.Errorf("service id %q is invalid or repeated", f.ID)
		}
		ids[f.ID] = true
		if f.Versions == nil {
			return fmt.Errorf("service %s has no versions list", f.ID)
		}
		versions := map[string]bool{}
		for _, v := range f.Versions {
			if !versionRE.MatchString(v.Version) || versions[v.Version] {
				return fmt.Errorf("service %s: version %q is invalid or repeated", f.ID, v.Version)
			}
			versions[v.Version] = true
		}
		if f.Current != "" && !versions[f.Current] {
			return fmt.Errorf("service %s: current version %q is not listed", f.ID, f.Current)
		}
	}
	return nil
}

func (a *Agent) report(ctx context.Context, inventory Inventory) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return a.call(ctx, http.MethodPost, "/services/v1/agent/report", inventory, nil)
}

// statusError is an answer from the control plane other than 200.
type statusError struct {
	code    int
	message string
}

func (e *statusError) Error() string { return e.message }

// settled says the control plane answered that asking again will not help:
// a sealed value no configured key opens (409). Anything else, an outage or
// a host token the control plane does not know, is asked again next pass.
func settled(err error) bool {
	var s *statusError
	return errors.As(err, &s) && s.code == http.StatusConflict
}

func (a *Agent) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		content, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(content)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.Control+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := a.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	content, err := io.ReadAll(io.LimitReader(resp.Body, maxState+1))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &statusError{code: resp.StatusCode, message: fmt.Sprintf("%s %s: %s: %s", method, path, resp.Status, bytes.TrimSpace(content[:min(len(content), 500)]))}
	}
	if len(content) > maxState {
		return fmt.Errorf("%s %s: answer larger than %d bytes", method, path, maxState)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(content, out)
}

// apply brings the host to the desired state: builds first, then the live
// versions, then removals, so a service never loses its live version to a
// build that has not finished. Every change to a service's files happens
// under the service's lock; a service whose lock is held waits for the
// next pass.
func (a *Agent) apply(ctx context.Context, desired Desired) {
	// Every service sheds the versions it no longer keeps before any
	// builds: the quota check counted that space as freed, and a service
	// earlier in the list must not build into it first (#249).
	for _, f := range desired.Services {
		if ctx.Err() != nil {
			return
		}
		if !nameRE.MatchString(f.ID) || !realDirs(a.Root, f.ID) {
			continue
		}
		if unlock, err := a.Lock(f.ID); err == nil {
			a.prune(f.ID, namedVersions(f))
			unlock()
		}
	}
	wanted := map[string]map[string]bool{}
	for _, f := range desired.Services {
		if !nameRE.MatchString(f.ID) {
			slog.Warn("desired service has an invalid id", "id", f.ID)
			continue
		}
		keep := namedVersions(f)
		for _, v := range f.Versions {
			if !versionRE.MatchString(v.Version) {
				slog.Warn("desired version is invalid", "service", f.ID, "version", v.Version)
			}
		}
		wanted[f.ID] = keep
		if a.Scheduler != nil {
			a.Scheduler.Set(f.ID, f.Schedules)
		}
		if ctx.Err() != nil {
			return
		}
		if !realDirs(a.Root, f.ID) {
			slog.Warn("service directory is not a plain directory", "service", f.ID)
			continue
		}
		unlock, err := a.Lock(f.ID)
		if err != nil {
			slog.Info("service busy, left for the next pass", "service", f.ID)
			continue
		}
		a.applyService(ctx, f, keep)
		unlock()
	}
	// Forget the failures the control plane no longer asks for.
	for key := range a.failed {
		if id, version, _ := strings.Cut(key, "/"); !wanted[id][version] {
			delete(a.failed, key)
		}
	}
	for key := range a.retries {
		if id, version, _ := strings.Cut(key, "/"); !wanted[id][version] {
			delete(a.retries, key)
			delete(a.retryAt, key)
		}
	}
	if ctx.Err() == nil {
		a.remove(wanted)
		if a.Scheduler != nil {
			ids := map[string]bool{}
			for id := range wanted {
				ids[id] = true
			}
			a.Scheduler.Keep(ids)
		}
	}
}

// clip keeps a failure message within what the report carries.
func clip(message string) string {
	if len(message) > maxError {
		return message[:maxError]
	}
	return message
}

// applyService runs with the service's lock held.
func (a *Agent) applyService(ctx context.Context, f DesiredService, keep map[string]bool) {
	a.prune(f.ID, keep)
	for _, v := range f.Versions {
		key := f.ID + "/" + v.Version
		// The live version stays, even one built before versions kept
		// their own service.json.
		if !keep[v.Version] || Built(a.Root, f.ID, v.Version) || a.failed[key] != "" || v.Version == liveVersion(a.Root, f.ID) || time.Now().Before(a.retryAt[key]) {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		// A build that a crash or a stop cut short left a directory without
		// service.json, and a version is built only once. The lock says no
		// build is writing it now.
		_ = os.RemoveAll(filepath.Join(a.Root, f.ID, "v", v.Version))
		var env []string
		if v.HasEnv {
			var err error
			if env, err = a.fetchEnv(ctx, f.ID, v.Version); err != nil {
				slog.Warn("environment not fetched", "service", f.ID, "version", v.Version, "error", err)
				// A refusal fails the version; anything else is asked
				// again next pass.
				if settled(err) {
					a.failed[key] = clip("environment: " + err.Error())
				}
				continue
			}
		}
		var auth *RegistryAuth
		if v.HasAuth {
			var err error
			if auth, err = a.fetchAuth(ctx, f.ID, v.Version); err != nil {
				slog.Warn("registry credentials not fetched", "service", f.ID, "version", v.Version, "error", err)
				if settled(err) {
					a.failed[key] = clip("registry credentials: " + err.Error())
				}
				continue
			}
		}
		start := time.Now()
		err := a.Build(ctx, Service{
			Name: f.ID, Version: v.Version, Port: v.Port, MemoryMB: v.MemoryMB, Mode: v.Mode,
			IdleSeconds: v.IdleSeconds, TimeoutSeconds: v.TimeoutSeconds,
			MaxInstances: v.MaxInstances, WakePath: v.WakePath,
		}, v.Image, env, auth)
		if err != nil {
			if ctx.Err() != nil {
				return // a stop is not a failed build
			}
			if n := a.retries[key]; n < len(buildRetryPauses) && transient(err) {
				if a.retries == nil {
					a.retries, a.retryAt = map[string]int{}, map[string]time.Time{}
				}
				a.retries[key], a.retryAt[key] = n+1, time.Now().Add(buildRetryPauses[n])
				slog.Warn("version not built, trying again", "service", f.ID, "version", v.Version, "error", err, "after_seconds", buildRetryPauses[n].Seconds())
				continue
			}
			a.failed[key] = clip(err.Error())
			slog.Warn("version not built", "service", f.ID, "version", v.Version, "error", err)
			continue
		}
		delete(a.retries, key)
		delete(a.retryAt, key)
		slog.Info("version built", "service", f.ID, "version", v.Version, "seconds", time.Since(start).Seconds())
	}
	if f.Current != "" && keep[f.Current] && liveVersion(a.Root, f.ID) != f.Current && Built(a.Root, f.ID, f.Current) {
		if err := Activate(a.Root, f.ID, f.Current); err != nil {
			slog.Warn("version not activated", "service", f.ID, "version", f.Current, "error", err)
		} else {
			a.Forget(f.ID)
			slog.Info("version live", "service", f.ID, "version", f.Current)
		}
	}
	// A service with no current version serves nothing: a service removed
	// and deployed again under its name must not answer with the old one
	// while its first version builds.
	if f.Current == "" && liveVersion(a.Root, f.ID) != "" {
		_ = os.Remove(filepath.Join(a.Root, f.ID, "service.json"))
		a.Forget(f.ID)
		slog.Info("service has no live version", "service", f.ID)
	}
	// Again after a new version went live: the one it replaced may go now.
	a.prune(f.ID, keep)
}

// namedVersions is the set of valid versions the state names for f.
func namedVersions(f DesiredService) map[string]bool {
	keep := map[string]bool{}
	for _, v := range f.Versions {
		if versionRE.MatchString(v.Version) {
			keep[v.Version] = true
		}
	}
	return keep
}

// prune deletes the versions the state no longer names, except the live
// one. It runs before the builds too, so the space a deploy's quota check
// counted as freed is free before the new version takes it (#249).
func (a *Agent) prune(id string, keep map[string]bool) {
	live := liveVersion(a.Root, id)
	versions, err := os.ReadDir(filepath.Join(a.Root, id, "v"))
	if err != nil {
		return
	}
	for _, v := range versions {
		if v.IsDir() && !keep[v.Name()] && v.Name() != live {
			_ = os.RemoveAll(filepath.Join(a.Root, id, "v", v.Name()))
		}
	}
}

// remove deletes the services the state does not name, each under its lock.
func (a *Agent) remove(wanted map[string]map[string]bool) {
	entries, err := os.ReadDir(a.Root)
	if err != nil {
		slog.Warn("services not listed", "error", err)
		return
	}
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() || !nameRE.MatchString(id) {
			continue // .jail, .lock and the kernel
		}
		if _, named := wanted[id]; named {
			continue
		}
		if !realDirs(a.Root, id) {
			slog.Warn("service directory is not a plain directory", "service", id)
			continue
		}
		unlock, err := a.Lock(id)
		if err != nil {
			continue // a build from the command line; the next pass removes it
		}
		// No new request finds the service, and Forget returns when no
		// instance of it runs.
		_ = os.Remove(filepath.Join(a.Root, id, "service.json"))
		a.Forget(id)
		if err := os.RemoveAll(filepath.Join(a.Root, id)); err != nil {
			slog.Warn("service not removed", "service", id, "error", err)
		} else {
			slog.Info("service removed", "service", id)
		}
		unlock()
	}
}

// realDirs reports whether a service's directory and its v directory, when
// they exist, are directories and not links: the agent removes files under
// them as root, and a link would lead it outside the services' directory.
func realDirs(root, id string) bool {
	for _, path := range []string{filepath.Join(root, id), filepath.Join(root, id, "v")} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

// inventory lists what the host holds of the services the state names.
func (a *Agent) inventory(desired Desired) Inventory {
	inv := Inventory{Revision: desired.Revision, Services: []HeldService{}}
	for _, f := range desired.Services {
		if !nameRE.MatchString(f.ID) {
			continue
		}
		held := HeldService{ID: f.ID, Current: liveVersion(a.Root, f.ID), Versions: []HeldVersion{}}
		for _, v := range f.Versions {
			if message := a.failed[f.ID+"/"+v.Version]; message != "" {
				held.Versions = append(held.Versions, HeldVersion{Version: v.Version, State: "failed", Error: message})
				continue
			}
			if !Built(a.Root, f.ID, v.Version) {
				continue
			}
			dir := filepath.Join(a.Root, f.ID, "v", v.Version)
			version := HeldVersion{Version: v.Version, State: "ready", Bytes: diskUse(dir)}
			if built, err := readService(filepath.Join(dir, "service.json")); err == nil {
				version.Digest = built.Digest
			}
			held.Versions = append(held.Versions, version)
		}
		// A version the state no longer names but whose files are still
		// here: the control plane keeps it charged until it is gone.
		named := namedVersions(f)
		if dirs, err := os.ReadDir(filepath.Join(a.Root, f.ID, "v")); err == nil {
			for _, d := range dirs {
				if d.IsDir() && versionRE.MatchString(d.Name()) && !named[d.Name()] {
					held.Versions = append(held.Versions, HeldVersion{Version: d.Name(), State: "kept"})
				}
			}
		}
		inv.Services = append(inv.Services, held)
	}
	return inv
}

// liveVersion is the version service.json names, or "".
func liveVersion(root, id string) string {
	f, err := readService(filepath.Join(root, id, "service.json"))
	if err != nil {
		return ""
	}
	return f.Version
}

func readService(path string) (Service, error) {
	var f Service
	content, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(content, &f)
	}
	return f, err
}

// diskUse counts the blocks a directory's files take: a snapshot's memory
// file is sparse, and quota counts the disk it uses.
func diskUse(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			total += stat.Blocks * 512
		}
		return nil
	})
	return total
}
