package carrel

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed contract.json
var contractJSON string
var Contract = decode(contractJSON)
var Units = D{"cpu": "vCPU", "vcpu": "vCPU", "memory_mb": "MiB", "swap_mb": "MiB", "disk_gb": "GiB", "snapshot_gb": "GiB", "frozen_gb": "GiB", "backups_gb": "GiB"}
var reservedLabels = []string{"carrel", "www", "auth", "mail", "admin", "api", "mcp", "status", "internal"}

func named(group, name string) bool { return contains(Contract[group], name) }
func normalizeSlug(v string) string {
	return strings.Trim(regexp.MustCompile(`-+`).ReplaceAllString(strings.NewReplacer(".", "-", "_", "-").Replace(strings.ToLower(v)), "-"), "-")
}
func slug(v string) string {
	v = normalizeSlug(v)
	if !matches(`^[a-z][a-z0-9-]{0,31}$`, v) || contains(reservedLabels, v) {
		fail("conflict", "Username requires an administrator-assigned tenant alias")
	}
	return v
}
func validateKeys(keys any) {
	ks := arr(keys)
	if len(ks) < 1 || len(ks) > 20 {
		fail("invalid", "Supply 1 to 20 SSH public keys")
	}
	for _, k := range ks {
		if len(str(k)) > 16000 || !matches(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+) [A-Za-z0-9+/=]+( [^\r\n]*)?$`, str(k)) {
			fail("invalid", "Only SSH public keys are accepted")
		}
	}
}

type Platform struct {
	// privateSitesHeld is set while a restored control plane waits for an
	// admin to reapply revocations made after its archive (#1237).
	privateSitesHeld atomic.Bool
	// siteMarksWake wakes the sync of the site marks to the backup host.
	siteMarksWake chan struct{}
	// siteMarksLast is the result of the latest copy attempt (D), or nil
	// before the first one; request_approve shows it.
	siteMarksLast atomic.Pointer[D]
	// refusedSites are the stored site ids already logged as refused
	// (storedSites), so a bad row is logged once, not on every lookup.
	refusedSites sync.Map
	// privateSending holds the private sites a reconcile send is still
	// running for (site_reconcile.go).
	privateSending sync.Map
	// lastAlumni is when the maintenance pass last asked Keycloak about
	// tenants (alumni.go). The writer lock guards it.
	lastAlumni time.Time
	Store      *Store
	Backend    Backend
	// Hub carries calls to nodes on the agent transport (PLAN 8.6).
	Hub    *AgentHub
	Config Config
	// Telemetry is where capacity gauges go; nil sends nothing.
	Telemetry *Telemetry
	HTTP      *http.Client
	writer    sync.Mutex
	// remembered is the digest of the plugin tools last written to the
	// site table (rememberPluginTools).
	rememberMu sync.Mutex
	remembered string
	// backfilling holds the VMIDs whose disk machine_ca_backfill is writing
	// with the writer released. Dry runs read it without the writer, so it
	// has its own lock: use markBackfill, isBackfilling and backfillVMIDs.
	backfilling  map[int]bool
	backfillMu   sync.Mutex
	snapshotting sync.Mutex
	originRetry  backoff
	// renewals holds a backoff per certificate lineage (#1435).
	renewals   map[string]*backoff
	renewalsMu sync.Mutex
	// originWarned is when the placed origin pair was last reported
	// missing or expiring on a site with no DNS provider (#994).
	originWarned time.Time
	certificates sync.Mutex
	registration sync.Mutex
	delivered    atomic.Value
	// gateway sends gateway configs off the writer lock (#800). Nil until it is
	// wired in.
	gateway *gatewaySender
	// desired holds, per node name, the revision of the last reconcile the
	// node took (#603); node_list compares what the node reports with it.
	desired sync.Map
	// agentRoots is the lab root agents' client certificates chain to (#601).
	agentRoots agentRoots
	// pairingID is the pairing listener's certificate and pin (#1092).
	pairingID pairingIdentity
	pairingOn atomic.Bool
	// privCA is the private site CA (#1153).
	privCA privateCA
	// streamRecheck, when set, replaces the console streams' recheck interval (tests).
	streamRecheck time.Duration
	// dbCA is the database CA (#644).
	dbCA      privateCA
	delegated sync.Mutex
	// delegatedAsks bounds the work Caddy's on-demand asks cause.
	delegatedAsks askLimiter
	// proxyProbe replaces the check through Cloudflare in tests.
	proxyProbe func(name, token string) string
	// tenantAsk replaces the HTTP question to a tenant's ask_url in tests.
	tenantAsk     func(address string, port int, name string) bool
	netboxKick    chan struct{}
	inventoryMu   sync.Mutex
	inventories   map[string]*ObservationCache
	Operations    *Operations
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	platformMu    sync.Mutex
	platformCodes map[string]D
	fnLogs        serviceLogs
	appLogs       serviceLogs
	reportMu      sync.Mutex
	// jumpMu makes a jump sync read the store and send under one lock.
	jumpMu sync.Mutex
	// jumpGen is the last generation number sent; read and set under jumpMu.
	jumpGen int64
	// jumpClockGen is the last generation lockJumpState took from the clock
	// fallback (raised above jumpSentGen) because jumpGen+1 was out of range;
	// read and set under jumpMu.
	jumpClockGen int64
	// jumpSentGen is the highest generation SyncJump sent below maxJumpGen-1
	// and at most maxJumpGenAhead above the clock at send time or the last
	// recorded send, whichever is higher, so the clock fallback never goes
	// below a write that may still land on the jump host; read and set under
	// jumpMu.
	jumpSentGen int64
	// jumpBaseGen is the highest generation lockJumpState took within
	// maxJumpGenAhead of the clock or the last such number. Resends above a
	// held value do not move it, so it bounds a held value without following
	// refusals; read and set under jumpMu.
	jumpBaseGen int64
	// jumpQueueMu guards the background jump sync: one worker, one pending ask.
	jumpQueueMu sync.Mutex
	jumpPending bool
	jumpRunning bool
	jumpClosed  bool
	// jumpRetry makes the worker resend with backoff until one sync reports
	// "synced"; Start sets it. jumpWake ends a backoff wait early when a new
	// ask arrives. Both are guarded by jumpQueueMu.
	jumpRetry bool
	jumpWake  chan struct{}
	// jumpBackoff and jumpBackoffMax bound the retry wait (tests shorten them).
	jumpBackoff    time.Duration
	jumpBackoffMax time.Duration
	// jumpLast is the outcome of the last background SyncJump ("" before any).
	jumpLast string
	reports  map[int]chan struct{}
	events   eventHub
	// maintainKick wakes the maintenance loop before its 5 minutes are up,
	// so a preview's domain is published at once (#645).
	maintainKick chan struct{}
	// domainKick wakes the domain loop, which runs only MaintainDomains.
	// domainTimer re-kicks it when a tenant's certificate is due (#780).
	domainKick chan struct{}
	domainMu   sync.Mutex
	domainRun  sync.Mutex
	// domainMinDelay is the shortest retry wait (5 s when zero; tests shorten it).
	domainMinDelay     time.Duration
	domainTimer        *time.Timer
	domainTimerAt      time.Time
	uploadMu           sync.Mutex
	uploads            map[string]int64
	sshProbe           func(context.Context, D) bool
	serviceProbe       func(context.Context, D) bool
	certificatePrepare func(D) D
	// issue and lookupTXT replace Let's Encrypt and DNS in tests.
	issue     func(context.Context, string) ([]byte, []byte, error)
	lookupTXT func(context.Context, string) ([]string, error)
}
type Execution struct {
	P                   *Platform
	S                   *Store
	Ctx                 context.Context
	Op                  D
	publicationPrepared bool
	placement           nodeRef
	// deferJump leaves the jump push out of Reconcile; the caller sends it
	// with syncJumpNow after it releases the writer.
	deferJump bool
}

func NewPlatform(s *Store, b Backend, c Config) *Platform {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Platform{Store: s, Backend: b, Config: c, HTTP: &http.Client{Timeout: 20 * time.Second}, ctx: ctx, cancel: cancel, reports: map[int]chan struct{}{}, backfilling: map[int]bool{}, netboxKick: make(chan struct{}, 1), maintainKick: make(chan struct{}, 1), domainKick: make(chan struct{}, 1)}
	// One site per process: the zone and the public name are fixed at start.
	// LoadConfig requires domain; a config built in code without one keeps
	// the zone already set.
	if c.Domain != "" {
		specialZone = c.Domain
	}
	publicHost = or(c.PublicHost, "carrel."+specialZone)
	p.Operations = NewOperations(p)
	p.Hub = NewAgentHub()
	// The origin's address record waits for the gateway to hold its pair,
	// so a pair the gateway takes for the first time starts the next
	// maintenance pass, which writes the record (#1253).
	var sentOrigin any
	var sentOriginMu sync.Mutex
	p.gateway = newGatewaySender(func(g gatewaySync) error {
		if problem := attempt(func() { p.execution(p.ctx).sendGatewaySync(g) }); problem != nil {
			return errors.New(describe(problem))
		}
		sentOriginMu.Lock()
		origin := g.held["_origin"]
		first := origin != nil && origin != sentOrigin
		if first {
			sentOrigin = origin
		}
		sentOriginMu.Unlock()
		if first {
			p.kickMaintenance()
		}
		return nil
	}, &p.delivered)
	if len(c.WebhookBlockedRanges) > 0 {
		webhookBlocked = nil
		for _, r := range c.WebhookBlockedRanges {
			if prefix, err := netip.ParsePrefix(r); err == nil {
				webhookBlocked = append(webhookBlocked, prefix.Masked())
			}
		}
	}
	return p
}
func (p *Platform) execution(ctx context.Context) *Execution {
	return &Execution{P: p, S: p.Store, Ctx: ctx}
}
func (e *Execution) Put(kind string, id any, n int, value any) {
	v, ok := value.(D)
	if !ok {
		v = decode(string(encoded(value)))
	}
	if e.Op != nil && kind != "operations" && kind != "guest_reports" && kind != "requests" && kind != "certificates" {
		old := e.S.Get(kind, str(id))
		if old == nil {
			v = merge(v, D{"operation_id": e.Op["id"]})
		} else if old["operation_id"] != nil {
			v = merge(D{"operation_id": old["operation_id"]}, v)
		}
	}
	e.S.Put(kind, id, n, v)
}

// Call asks a node adapter. Machine requests go to the machine's node; other
// requests without a target go to the first node.
func (e *Execution) Call(r D, target ...string) any {
	to := e.P.home().first().Target
	if len(target) > 0 {
		to = target[0]
	} else if m, ok := r["machine"].(map[string]any); ok {
		to = e.P.nodeOf(m).Target
	}
	if e.Op != nil && (r["op"] == "create" || r["op"] == "action") {
		// The files a start carries are not part of what it asks for.
		identity := without(r, "machine", "cloud_init")
		identity["vmid"] = obj(r["machine"])["vmid"]
		// The node's name, not its SSH alias: renaming an alias keeps the
		// journal of an operation in flight (issue #45).
		r = merge(r, D{"request_id": digest(string(encoded([]any{e.Op["id"], e.Op["generation"], e.P.nodeNameOf(to), identity})))})
	}
	ctx := e.Ctx
	if e.Op != nil {
		ctx = context.WithValue(ctx, operationLogKey{}, e.Op["id"])
	}
	v, err := e.P.Backend.Call(ctx, r, to)
	must(err)
	return v
}
func (e *Execution) Transaction(f func(*Execution)) {
	e.S.Transaction(func(s *Store) { child := *e; child.S = s; f(&child) })
}
func subjects(w D) [][2]string {
	out := [][2]string{{"user:" + str(w["sub"]), str(w["username"])}}
	for _, v := range arr(w["projects"]) {
		s := str(v)
		out = append(out, [2]string{s, strings.TrimPrefix(s, projectSubject)})
	}
	return out
}
func (e *Execution) Register(w D, name string, overview bool) []D {
	e.P.registration.Lock()
	defer e.P.registration.Unlock()
	ss := subjects(w)
	if !overview {
		if name == "" {
			ss = ss[:1]
		} else {
			for _, s := range ss {
				if t := e.S.Tenant(s[0]); t != nil && t["slug"] == name {
					return []D{}
				}
			}
			wanted := [][2]string{}
			for _, s := range ss {
				if normalizeSlug(s[1]) == name {
					wanted = append(wanted, s)
				}
			}
			ss = wanted
			if len(ss) == 0 {
				fail("forbidden", "Tenant is not in your current Keycloak memberships")
			}
		}
	}
	missing := [][2]string{}
	for _, s := range ss {
		if e.S.Tenant(s[0]) == nil {
			missing = append(missing, s)
		}
	}
	if len(missing) == 0 {
		return []D{}
	}
	var reserved map[string]bool
	err := attempt(func() { reserved = e.Reserved() })
	problems := []D{}
	if err != nil {
		if !overview {
			panic(err)
		}
		for _, s := range missing {
			problems = append(problems, D{"name": s[1], "code": "registration_unavailable"})
		}
		return problems
	}
	for _, t := range e.S.Tenants() {
		reserved[str(t["slug"])] = true
	}
	// A granted special domain keeps its label from becoming a slug: the
	// tenant's wildcard would cover it (PLAN 6.10). A pending request does
	// not; its approval checks the slugs again.
	for _, g := range e.grants() {
		if g.zone() != specialZone || g.Name == specialZone {
			continue
		}
		labels := relativeLabels(g.Name)
		reserved[labels[len(labels)-1]] = true
	}
	for _, s := range missing {
		err := attempt(func() {
			label := slug(s[1])
			if reserved[label] {
				fail("conflict", "Tenant slug is already owned; administrator alias required")
			}
			t := e.S.Register(s[0], label)
			reserved[label] = true
			e.S.Log(str(w["sub"]), t["n"], "tenant_register", D{}, "ok")
		})
		if err != nil {
			if !overview {
				panic(err)
			}
			problems = append(problems, merge(D{"name": s[1]}, obj(failureResult(err)["error"])))
		}
	}
	return problems
}

// holdsTenant reports whether identity w reaches tenant n now, and n is active.
func holdsTenant(s *Store, w D, n int) bool {
	for _, subject := range subjects(w) {
		if t := s.Tenant(subject[0]); t != nil && integer(t["n"]) == n {
			return t["status"] == "active"
		}
	}
	return false
}

func (e *Execution) Tenant(w D, name string) D {
	for _, s := range subjects(w) {
		t := e.S.Tenant(s[0])
		if t != nil && ((name == "" && s[0] == "user:"+str(w["sub"])) || name == str(t["slug"])) {
			return t
		}
	}
	fail("forbidden", "Tenant is not registered or is not in your current Keycloak memberships")
	return nil
}
func (e *Execution) Machine(t D, ref any) D {
	m := find(e.S.Objects("machines", integer(t["n"])), func(m D) bool { return str(m["vmid"]) == str(ref) || str(m["name"]) == str(ref) })
	if m == nil {
		if e.frozenMachine(t, ref) != nil || e.goneMachine(t, ref) != nil {
			fail("conflict", "The machine is frozen; thaw it with machine_thaw first", D{"recovery": "resolve_prerequisite"})
		}
		fail("not_found", "Machine not found in this tenant")
	}
	return m
}
func (e *Execution) RequireActive(n int) {
	t := e.S.TenantN(n)
	if t == nil || t["status"] != "active" {
		fail("forbidden", "Tenant is suspended or suspension is pending")
	}
}

// Usage is what tenant t holds. The per-site dimensions (SiteQuotaDimensions)
// count only what is on site; the per-tenant ones count every site. The empty
// site is the tenant totals.
func (e *Execution) Usage(t D, site string) D {
	n := integer(t["n"])
	used := D{}
	for k := range DefaultQuota {
		used[k] = 0
	}
	private := e.P.privateNamed
	if site != "" {
		isPrivate := map[string]bool{}
		private = func(name string) bool {
			v, ok := isPrivate[name]
			if !ok {
				v = e.P.privateNamed(name)
				isPrivate[name] = v
			}
			return v
		}
	}
	here := func(name string) bool { return site == "" || sameQuotaSite(private, name, site) }
	for _, m := range e.S.Objects("machines", n) {
		on := here(e.P.siteOf(m).Name)
		for k, v := range (D{"vcpu": m["cpu"], "memory_mb": m["memory_mb"], "disk_gb": diskGB(m), "machines": 1, "ips": 1}) {
			if SiteQuotaDimensions[k] && !on {
				continue
			}
			used[k] = num(used[k]) + num(v)
		}
	}
	for kind, dim := range map[string]string{"ports": "public_ports", "domains": "domains", "networks": "networks"} {
		used[dim] = len(e.S.Objects(kind, n))
	}
	// A frozen machine keeps its address and charges its disk to its own quota.
	for _, f := range frozenRows(e.S, n) {
		// The tenant totals never resolve the site: a frozen row may name a
		// site the configuration no longer lists, and frozenSite refuses it.
		on := site == "" || here(e.P.frozenSite(f).Name)
		used["ips"] = num(used["ips"]) + 1
		if on {
			used["frozen_gb"] = num(used["frozen_gb"]) + diskGB(f)
		}
		// A thaw that was begun holds its compute until the live row is
		// committed or the frozen row is deleted.
		if boolean(f["thaw_reserved"]) {
			for k, v := range (D{"vcpu": f["cpu"], "memory_mb": f["memory_mb"], "disk_gb": diskGB(f), "machines": 1}) {
				if SiteQuotaDimensions[k] && !on {
					continue
				}
				used[k] = num(used[k]) + num(v)
			}
		}
	}
	// A freeze in flight holds the disk its frozen machine will take.
	used["frozen_gb"] = num(used["frozen_gb"]) + e.reservedDisksAt(str(e.Op["id"]), site, n)
	// A gone machine keeps its address; its record charges the rest.
	used["ips"] = num(used["ips"]) + float64(len(e.goneRecords(n)))
	used["services"] = len(e.S.Objects("services", n))
	used["service_gb"] = math.Round(e.serviceBytes(n)/GiB*100) / 100
	e.pluginUsage(n, site, used)
	return used
}

// Quota is the tenant's quota as it stands, plus delta. site is the site of
// the machine being admitted: per-site usage is held to that site's limits
// (siteLimits) and per-tenant usage to the tenant's. The empty site reads
// and checks the tenant totals.
func (e *Execution) Quota(t D, site string, delta ...D) D {
	used := without(e.Usage(t, site), "images_gb")
	limit := obj(t["quota"])
	if site != "" {
		limit = e.siteLimits(t, site)
	}
	limit = without(limit, "images_gb")
	units := clone(Units)
	e.pluginLimits(limit, units)
	d := D{}
	if len(delta) > 0 && delta[0] != nil {
		d = delta[0]
	}
	for k, v := range d {
		used[k] = num(used[k]) + num(v)
	}
	remaining := D{}
	over := []string{}
	violations := []D{}
	// Sorted: the first violation is the error's headline.
	for _, k := range slices.Sorted(maps.Keys(used)) {
		v := used[k]
		remaining[k] = num(limit[k]) - num(v)
		if num(v) > num(limit[k]) {
			over = append(over, k)
			// Only growth in an exceeded dimension is refused. A request that adds
			// nothing (a redeploy, a replayed request) passes while over.
			if len(delta) > 0 && delta[0] != nil && num(d[k]) > 0 {
				violations = append(violations, D{"dimension": k, "used": v, "limit": limit[k]})
			}
		}
	}
	result := D{"used": used, "limit": limit, "remaining": remaining, "units": units, "over_limit": over}
	if len(violations) > 0 {
		fail("quota_exceeded", "Tenant quota would be exceeded", merge(violations[0], D{"violations": violations, "quota_after": result}))
	}
	return result
}

// A storage sample older than this many seconds is not trusted. Nodes are
// sampled every 300 seconds and after each snapshot operation.
const snapshotSampleMaxAge = 900

// storageView is the tenant's last storage sample as a member sees it: the
// sites' samples added, the oldest date.
func (e *Execution) storageView(t D) D {
	var sum storageUsage
	found := false
	for _, s := range e.P.Sites() {
		u, ok := rowOf[storageUsage](e.S, "storage_usage", e.P.storageKey(integer(t["n"]), s.Name))
		if !ok {
			continue
		}
		if !found {
			sum, found = u, true
			continue
		}
		sum.Available = sum.Available && u.Available
		sum.RetainedSnapshotBytes += u.RetainedSnapshotBytes
		sum.UniqueTotalBytes += u.UniqueTotalBytes
		sum.SampledAt = math.Min(sum.SampledAt, u.SampledAt)
	}
	if found {
		return D{"accounting": sum.Accounting, "available": sum.Available, "retained_snapshot_bytes": sum.RetainedSnapshotBytes, "sampled_at": sum.SampledAt, "unique_total_bytes": sum.UniqueTotalBytes}
	}
	return D{"available": false, "retained_snapshot_bytes": nil, "accounting": "pending_sample"}
}

const maxBootstrapArgumentBytes = 64 * 1024

func validateBootstrapArguments(tool string, args D) {
	var machines []D
	switch tool {
	case "machine_create":
		machines = []D{args}
	case "deployment_plan", "deployment_apply":
		machines = dicts(args["machines"])
	default:
		return
	}
	for _, machine := range machines {
		for commandIndex, command := range arr(machine["runcmd"]) {
			for argumentIndex, argument := range arr(command) {
				if size := len(str(argument)); size > maxBootstrapArgumentBytes {
					fail("invalid", "runcmd argument exceeds 65536 UTF-8 bytes; transfer larger files over SSH after creation", D{"machine": machine["name"], "command_index": commandIndex, "argument_index": argumentIndex, "actual_bytes": size, "max_bytes": maxBootstrapArgumentBytes})
				}
			}
		}
	}
}

func (e *Execution) MachineSpec(t, a D, dry bool) D {
	if find(e.S.Objects("machines", integer(t["n"])), func(m D) bool { return m["name"] == a["name"] }) != nil || e.frozenMachine(t, a["name"]) != nil || e.goneMachine(t, a["name"]) != nil {
		fail("conflict", "Machine name is already allocated", D{"recovery": "revise_request", "machine": a["name"]})
	}
	if a["iso"] != nil {
		if a["database"] != nil {
			fail("invalid", "A database is a Debian 13 VM; leave iso unset", D{"recovery": "revise_request"})
		}
		return e.ISOMachineSpec(t, a)
	}
	kind := textAt(a, "kind", "vm")
	defaultImage := find(dicts(Contract["images"]), func(i D) bool { return i["kind"] == kind && boolean(i["default"]) })
	image := textAt(a, "image", str(defaultImage["name"]))
	ref := parseImage(image)
	tenantImage := ref.scope == "tenant"
	if tenantImage {
		if kind != "vm" {
			fail("invalid", "Only a VM boots a cloud image", D{"recovery": "revise_request"})
		}
		// Sized and set up like the minimal image; the disk comes from the import.
		image = "debian-13-minimal"
	}
	installed := find(dicts(Contract["images"]), func(i D) bool { return i["name"] == image && i["kind"] == kind })
	if installed == nil {
		fail("invalid", "Image is not available")
	}
	spec := merge(obj(obj(Contract["sizes"])[textAt(a, "size", textAt(installed, "default_size", "tiny"))]), pick(a, "cpu", "memory_mb", "disk_gb"))
	keys := arr(a["ssh_keys"])
	if len(keys) == 0 {
		for _, k := range rowsOf[sshKey](e.S, "keys", integer(t["n"])) {
			keys = append(keys, k.Key)
		}
	}
	if len(keys) == 0 {
		// The creator's keys on the portal, read when the call arrived.
		keys = arr(a["portal_keys"])
	}
	if (len(keys) > 0 || !dry) && !(tenantImage && e.tenantImageServesPorts(t, a)) {
		validateKeys(keys)
	}
	// A lab site with no public address gives no machine a public port
	// (#1252): SSH goes through the jump host, which Validate requires.
	// Where the site is not yet decided, placement checks it later and
	// AllocateMachine opens no port there either.
	noPublic := e.noPublicAddress(t, a)
	if a["public_ssh"] == false && !e.jumpEnabled() && !(tenantImage && e.tenantImageServesPorts(t, a)) {
		fail("invalid", "This site has no SSH jump host; every machine needs a public SSH port", D{"recovery": "revise_request"})
	}
	if kind == "ct" && (boolean(a["nested_virt"]) || len(arr(a["packages"])) > 0 || len(arr(a["runcmd"])) > 0 || len(arr(a["health_checks"])) > 0) {
		fail("invalid", "Use a VM for nested virtualization or cloud-init commands")
	}
	swap := 0
	if kind == "vm" {
		swap = 1024
	}
	var token any
	if !dry {
		token = random(32)
	}
	m := merge(spec, D{"name": a["name"], "kind": kind, "image": image, "ssh_keys": keys, "nested_virt": boolean(a["nested_virt"]), "swap_mb": intAt(a, "swap_mb", swap), "packages": arr(a["packages"]), "runcmd": arr(a["runcmd"]), "health_checks": arr(a["health_checks"]), "network_access": textAt(a, "network_access", "tenant"), "readiness_token": token, "guest_management": 1, "nics": []D{}})
	if boolean(a["ipv6"]) {
		if !e.siteHasIPv6(t, a) {
			fail("invalid", "This site has no IPv6", D{"recovery": "revise_request"})
		}
		if tenantImage {
			fail("invalid", "IPv6 is set up by cloud-init or pct; an imported image configures its own network", D{"recovery": "revise_request"})
		}
		// Only when asked: a machine record without IPv6 stays as it was.
		m["ipv6"] = true
	}
	if a["public_ssh"] == false || noPublic {
		// Reached through the jump host only (issue #98).
		m["public_ssh"] = false
	}
	if a["database"] != nil && tenantImage {
		fail("invalid", "A database is a Debian 13 VM; leave image unset", D{"recovery": "revise_request"})
	}
	m = withDatabase(m, a, e.databaseBranch(t, a))
	if tenantImage {
		m = e.ImportedMachineSpec(t, a, m)
	} else if a["user_data"] != nil {
		fail("invalid", "user_data applies only to an image imported with ports", D{"recovery": "revise_request"})
	}
	m = e.withSSHUserCA(t, m, a)
	return m
}
func machineDelta(m D) D {
	ports := 1
	if m["public_ssh"] == false {
		ports = 0
	}
	return D{"vcpu": m["cpu"], "memory_mb": m["memory_mb"], "disk_gb": diskGB(m), "machines": 1, "ips": 1, "public_ports": ports}
}
func plannedMachine(m D) D {
	req := []string{}
	if len(arr(m["ssh_keys"])) == 0 && !unmanaged(m) {
		req = append(req, "ssh_public_key")
	}
	return merge(pick(m, "name", "kind", "image", "cpu", "memory_mb", "disk_gb", "data_disk_gb", "swap_mb", "nested_virt", "packages", "health_checks", "network_access", "database"), D{"state": "planned", "reserved": false, "requirements": req})
}
func mutationResult(before, result D, dry bool) D {
	after := obj(fallback(result, "quota_after", before))
	delta, ld := D{}, D{}
	for k, v := range obj(before["used"]) {
		if n := num(obj(after["used"])[k]) - num(v); n != 0 {
			delta[k] = n
		}
	}
	for k, v := range obj(before["limit"]) {
		if n := num(obj(after["limit"])[k]) - num(v); n != 0 {
			ld[k] = n
		}
	}
	result = merge(result, D{"quota_before": before, "quota_after": after, "delta": delta, "dry_run": dry})
	if len(ld) > 0 {
		result["limit_delta"] = ld
	}
	if dry {
		result = merge(result, D{"state": "planned", "reserved": false, "resource_changes": false})
		result["requirements"] = fallback(result, "requirements", []any{})
		result["ready_to_apply"] = fallback(result, "ready_to_apply", len(arr(result["requirements"])) == 0)
	}
	return result
}
func (e *Execution) AllocatePort(t D) int {
	n := integer(t["n"])
	used := map[int]bool{}
	for _, p := range e.ports(n) {
		used[p.PublicPort] = true
	}
	for p := 20000 + n*10; p < 20010+n*10; p++ {
		if !used[p] {
			return p
		}
	}
	fail("quota_exceeded", "Public port block is full", D{"dimension": "public_ports"})
	return 0
}
func (e *Execution) PublicMachine(m D, ports []portGrant) D {
	safe := without(m, "ssh_keys", "runcmd", "user_data", "mac", "host", "tenant_n", "resize_from", "readiness_token", "report_base", "access_operation", "network_configured_at", "node", "disk_volume", "thaw_backup", "freeze_backup", "freeze_runs", "ca_grants", "ca_applied", "ca_sync", "ca_changed_at", "branch_of", "branch_copy")
	report := e.S.guestReport(m["vmid"])
	if m["kind"] == "ct" && m["state"] == "ready" {
		report.InitializationStatus, report.ApplicationStatus = "complete", "not_checked"
	}
	safe["readiness"] = D{"ssh_ready": boolean(m["ssh_ready"]), "initialization_status": or(report.InitializationStatus, "unknown"), "application_status": or(report.ApplicationStatus, "not_checked"), "checks": orEmpty(report.Checks), "reported_at": optional(report.ReportedAt), "private_interfaces": orEmpty(report.Interfaces), "failed_step": optional(report.FailedStep)}
	presentReadiness(safe, report)
	if access := e.caAccess(m); access != nil {
		safe["lab_ca"] = access
	}
	if m["imported"] == true {
		safe["owner_checks"] = importOwnerChecks()
	}
	if len(servicePortsOf(m)) > 0 {
		// No SSH and no guest reports (issue #125): machine_get fills in the
		// port check instead.
		r := obj(safe["readiness"])
		for _, k := range []string{"ssh_ready", "ssh_status", "ssh_checked_at", "initialization_status", "application_status", "checks", "freshness", "failed_step", "private_interfaces", "reported_at"} {
			delete(r, k)
		}
		delete(safe, "ssh_ready")
	}
	allowed := []D{}
	for _, p := range e.peers(integer(m["tenant_n"])) {
		if p.Target == m["ip"] && p.State != "deleting" {
			g := e.PublicGrant("peers", p.D(), integer(m["tenant_n"]))
			allowed = append(allowed, D{"id": p.ID, "from": fallback(g, "from_machine", p.Source), "from_tenant": g["from_tenant"], "port": p.Port, "protocol": p.protocol()})
		}
	}
	// network_access filters the primary NIC only; private NICs are the
	// member's own unfiltered segments (issue #75).
	st := e.P.siteOf(m)
	safe["site"] = st.Name
	if st.Kind == siteKindPrivate {
		safe["site_state"] = e.P.privateSiteState(st)
	}
	safe["access"] = D{"inbound": textAt(m, "network_access", "tenant"), "private_nics": "unfiltered_experiment_networks", "allowed_connections": allowed}
	if unmanaged(m) && len(servicePortsOf(m)) == 0 {
		safe["install"] = installInfo(m)
	}
	if v := e.machineIPv6(m); v != nil {
		safe["ipv6"] = v
	}
	if b := e.machinePublicIP(m); b != nil {
		safe["public_ip"] = b
	}
	if status := e.netboxStatus(m["vmid"]); status != nil {
		safe["netbox"] = status
	}
	nics := []D{}
	for _, nic := range dicts(m["nics"]) {
		entry := clone(nic)
		if network := e.S.Get("networks", str(nic["network"])); network != nil {
			entry["network_name"] = network["name"]
		}
		nics = append(nics, entry)
	}
	safe["nics"] = nics
	if ports := servicePortsOf(m); len(ports) > 0 {
		// No SSH (issue #94): its ports, forwarded through the jump host.
		if e.jumpEnabled() {
			forwards := ""
			for _, p := range ports {
				forwards += fmt.Sprintf(" -L %d:%s:%d", p, str(m["ip"]), p)
			}
			safe["tunnel"] = "ssh -N" + forwards + e.P.jumpPortFlag() + " jump@" + e.P.jumpHost()
		}
		return safe
	}
	var ssh *portGrant
	for i, p := range ports {
		if p.VMID == integer(m["vmid"]) && p.Port == 22 && p.Proto == "tcp" {
			ssh = &ports[i]
			break
		}
	}
	user := "user"
	if m["kind"] == "ct" {
		user = "root"
	}
	t := e.S.TenantN(integer(m["tenant_n"]))
	alias := str(m["name"]) + "." + str(t["slug"])
	if ssh != nil {
		safe["ssh"] = fmt.Sprintf("ssh -p %d %s@%s", ssh.PublicPort, user, publicHost)
		safe["ssh_short"] = "ssh " + alias
		safe["ssh_config"] = fmt.Sprintf("Host %s %s.%s\n  HostName %s\n  User %s\n  Port %d\n", alias, alias, specialZone, publicHost, user, ssh.PublicPort)
		safe["ssh_short_requires"] = "Install ssh_config on the connecting client once; this is an SSH alias, not a DNS route."
	}
	if e.jumpEnabled() {
		// Through the platform jump host (issue #98): no public port needed.
		jump := fmt.Sprintf("ssh -J %s %s@%s", e.P.jumpAt("jump"), user, str(m["ip"]))
		safe["ssh_jump"] = jump
		if ssh == nil {
			safe["ssh"] = jump
			safe["ssh_short"] = "ssh " + alias
			safe["ssh_config"] = fmt.Sprintf("Host %s %s.%s\n  HostName %s\n  User %s\n  ProxyJump %s\n", alias, alias, specialZone, str(m["ip"]), user, e.P.jumpAt("jump"))
			safe["ssh_short_requires"] = "Install ssh_config on the connecting client once; this is an SSH alias, not a DNS route."
		}
		// With a lab certificate (step ssh login) and no saved key: the
		// jump host's certificate user forwards to machines that trust it.
		if str(m["ssh_user_ca"]) != "" && len(servicePortsOf(m)) == 0 {
			safe["ssh_jump_certificate"] = fmt.Sprintf("ssh -J %s %s@%s", e.P.jumpAt("ca"), user, str(m["ip"]))
		}
	}
	return safe
}

// importOwnerChecks lists what carrel cannot fix from outside on an imported
// guest and the owner has to check (PLAN 10.6).
func importOwnerChecks() []D {
	return []D{
		{"id": "old_keys", "check": "Remove keys the old template left in authorized_keys"},
		{"id": "guest_exec", "check": "Turn off guest-exec in the guest agent if it is still allowed"},
		{"id": "host_key_change", "check": "Expect the SSH host keys to change once, because a new ipconfig0 changes the cloud-init instance id"},
		{"id": "old_addresses", "check": "Rebind applications that still listen on or connect to the old addresses"},
		{"id": "resolvers", "check": "Set the resolvers by hand if cloud-init does not rewrite them (Alpine)"},
	}
}

// siteHasIPv6 reports whether the site the machine a would create on has
// IPv6. A private site has none (PLAN 8.4); where the site is not yet
// decided, the home site answers, as before sites had names.
func (e *Execution) siteHasIPv6(t, a D) bool {
	at := e.P.home()
	_ = attempt(func() { at = e.siteFor(t, a) })
	return at.IPv6Prefix != ""
}

// noPublicAddress reports a lab site with no public address (#1252) for the
// machine a would create. Where the site is not yet decided, placement checks
// it later and AllocateMachine opens no port there either.
func (e *Execution) noPublicAddress(t, a D) bool {
	noPublic := false
	_ = attempt(func() {
		at := e.siteFor(t, a)
		noPublic = at.Kind != siteKindPrivate && at.PublicAddress == ""
	})
	return noPublic
}
