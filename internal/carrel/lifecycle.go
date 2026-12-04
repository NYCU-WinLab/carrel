package carrel

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

func machineIdentity(m D) []any { return []any{m["allocation_id"], m["created_at"], m["operation_id"]} }

// freeSlot is the first free machine slot of a tenant. It reserves nothing.
func (e *Execution) freeSlot(t D) int {
	n := integer(t["n"])
	used := map[int]bool{}
	for _, m := range append(e.S.Objects("machines", n), frozenRows(e.S, n)...) {
		used[integer(m["vmid"])] = true
	}
	// A plugin object that outlived its machine (one that holds delete, or a
	// gone machine) keeps its VMID: a new machine with that VMID would inherit
	// its record and holds (#680.2).
	for _, o := range rowsOf[pluginObject](e.S, pluginObjectRows, n) {
		used[o.VMID] = true
	}
	slot := 0
	for ; slot < 100; slot++ {
		if !used[10000+n*100+slot] {
			break
		}
	}
	if slot == 100 {
		fail("quota_exceeded", "No machine address slots remain")
	}
	return slot
}

// machineAddress is the address of tenant n's host on site st: 10.200.N.host
// on a lab site, 10.O.N.host on a private site (PLAN 8.4).
func machineAddress(st site, n, host int) string {
	if st.Kind == siteKindPrivate {
		if p := privateTenantPrefix(st.Prefix, n); p != "" {
			return strings.TrimSuffix(p, "0/24") + strconv.Itoa(host)
		}
		fail("backend_unavailable", "The private site has no address pool", D{"site": st.Name, "recovery": "contact_administrator"})
	}
	return fmt.Sprintf("10.200.%d.%d", n, host)
}

func (e *Execution) AllocateMachine(t, spec D) (D, portGrant) {
	n := integer(t["n"])
	slot := e.freeSlot(t)
	vmid := 10000 + n*100 + slot
	var op any
	if e.Op != nil {
		op = e.Op["id"]
	}
	at := e.P.siteOfNode(str(spec["node"]))
	m := merge(spec, D{"vmid": vmid, "tenant_n": n, "ip": machineAddress(at, n, 10+slot), "host": 10 + slot, "mac": fmt.Sprintf("02:ca:%02x:%02x:00:01", n, slot), "state": "provisioning", "created_at": time.Now().Unix(), "allocation_id": randomID(), "nics": []D{}, "operation_id": op})
	if at.Kind == siteKindPrivate {
		// The guest reports to its own gateway, where the site's agent
		// relays it (#1099); a lab guest reports to the control plane.
		m["report_base"] = "http://" + machineAddress(at, n, 1) + ":8080"
	}
	e.Put("machines", vmid, n, m)
	// A private site has no public entry yet (#1102): its machines get no
	// SSH port on the lab's address.
	if m["public_ssh"] == false || at.Kind == siteKindPrivate || at.PublicAddress == "" {
		return m, portGrant{}
	}
	port := e.AllocatePort(t)
	grant := portGrant{ID: fmt.Sprintf("%d-%d-tcp", n, port), TenantN: n, VMID: vmid, IP: str(m["ip"]), PublicPort: port, Port: 22, Proto: "tcp", Site: e.P.recordedSite(at)}
	e.Put("ports", grant.ID, n, grant)
	return m, grant
}
func (e *Execution) NetworkSpec(t, a D, existing []D) D {
	n := integer(t["n"])
	if existing == nil {
		existing = e.S.Objects("networks", n)
	}
	serial := 1
	for ; serial < 100; serial++ {
		if find(existing, func(v D) bool { return integer(v["serial"]) == serial }) == nil {
			break
		}
	}
	if serial == 100 {
		fail("quota_exceeded", "No network slots remain")
	}
	mode, cidr := textAt(a, "mode", "managed"), str(a["cidr"])
	if mode == "managed" {
		if cidr == "" {
			address := uint32(0x0a400000 + ((n-1)*128+serial-1)*128)
			ip := netip.AddrFrom4([4]byte{byte(address >> 24), byte(address >> 16), byte(address >> 8), byte(address)})
			cidr = netip.PrefixFrom(ip, 25).String()
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
			fail("invalid", "Invalid private network CIDR")
		}
		private := false
		for _, c := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
			p := netip.MustParsePrefix(c)
			private = private || p.Contains(prefix.Addr())
		}
		if (prefix.Bits() != 24 && prefix.Bits() != 25) || !private {
			fail("invalid", "Managed private networks require an RFC1918 /24 or /25")
		}
		for _, c := range []string{"10.200.0.0/16", "10.254.0.0/16", "192.168.13.0/24", "172.31.255.0/24"} {
			if prefix.Overlaps(netip.MustParsePrefix(c)) {
				fail("invalid", "Private subnet overlaps infrastructure")
			}
		}
		e.refusePrivatePool(n, prefix)
		for _, v := range existing {
			if v["mode"] == "managed" && str(v["cidr"]) != "" {
				p, err := netip.ParsePrefix(str(v["cidr"]))
				if err == nil && prefix.Overlaps(p) {
					fail("conflict", "Private subnet overlaps another managed network in this tenant")
				}
			}
		}
	} else if cidr != "" {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			fail("invalid", "Invalid network CIDR")
		}
	}
	var c any
	if cidr != "" {
		c = cidr
	}
	return D{"id": fmt.Sprintf("p%03d%02d", n, serial), "tenant_n": n, "serial": serial, "name": a["name"], "mode": mode, "cidr": c, "mtu": 1450, "gateway": nil, "dhcp": mode == "managed"}
}
func (e *Execution) NICSpec(m, network D, index int) D {
	managed := network["mode"] == "managed"
	if managed && m["kind"] == "vm" && num(m["guest_management"]) == 0 {
		fail("conflict", "This older VM lacks automatic private networking; use raw_l2 or a new VM")
	}
	n := integer(m["tenant_n"])
	slot := integer(m["vmid"]) - 10000 - n*100
	tag := "cc"
	if managed {
		tag = "cb"
	}
	var op any
	if e.Op != nil {
		op = e.Op["id"]
	}
	nic := D{"index": index, "network": network["id"], "mode": textAt(network, "mode", "raw_l2"), "mac": fmt.Sprintf("02:%s:%02x:%02x:%02x:01", tag, n, slot, index), "mtu": 1450, "operation_id": op}
	if managed {
		p := netip.MustParsePrefix(str(network["cidr"]))
		address := p.Addr()
		for i := 0; i < 10+slot; i++ {
			address = address.Next()
		}
		nic["ip"] = address.String()
		nic["prefix"] = p.Bits()
	}
	return nic
}
func (e *Execution) Provision(m D, reconciled bool) {
	e.RequireActive(integer(m["tenant_n"]))
	if e.Op != nil {
		e.Op["phase"] = "provisioning"
		e.Op["current_resource"] = m["name"]
		e.P.Operations.Save(e.Op)
	}
	err := attempt(func() {
		if !reconciled {
			e.Reconcile()
		}
		created := obj(e.Call(D{"op": "create", "machine": m}))
		e.keepCloudInit(m, created["cloud_init"])
		keepDiskVolume(m, created["disk_volume"])
		m["state"] = bootState(m)
		e.Put("machines", m["vmid"], integer(m["tenant_n"]), m)
	})
	if err != nil {
		m["state"] = "error"
		e.Put("machines", m["vmid"], integer(m["tenant_n"]), m)
		panic(err)
	}
}
func (p *Platform) reportSignal(vmid int) <-chan struct{} {
	p.reportMu.Lock()
	defer p.reportMu.Unlock()
	if p.reports[vmid] == nil {
		p.reports[vmid] = make(chan struct{})
	}
	return p.reports[vmid]
}
func (p *Platform) notifyReport(vmid int) {
	p.reportMu.Lock()
	defer p.reportMu.Unlock()
	if ch := p.reports[vmid]; ch != nil {
		close(ch)
	}
	p.reports[vmid] = make(chan struct{})
}
func (e *Execution) WaitReady(original D, previousBoot string) {
	if len(servicePortsOf(original)) > 0 {
		e.waitServicePort(original)
		return
	}
	id := str(original["vmid"])
	e.P.writer.Lock()
	deadline := e.readinessDeadline(id, "guest", e.P.Config.GuestReadyTimeout)
	e.P.writer.Unlock()
	identity := machineIdentity(original)
	appDeadline := num(obj(obj(e.Op)["readiness_deadlines"])[id+":application"])
	for now() < deadline {
		must(e.Ctx.Err())
		signal := e.P.reportSignal(integer(original["vmid"]))
		m := e.S.Get("machines", id)
		if m == nil || !equal(machineIdentity(m), identity) {
			fail("conflict", "Machine allocation changed while waiting for readiness")
		}
		e.RequireActive(integer(m["tenant_n"]))
		probe := e.sshProbe()
		ssh := probe(e.Ctx, m)
		r := e.S.guestReport(id)
		var reportedAt float64
		if r.ReportedAt != nil {
			reportedAt = *r.ReportedAt
		}
		current := r.ReportedAt != nil && fresh(reportedAt) && (previousBoot == "" || r.BootID != previousBoot)
		if e.Op != nil && (e.Op["tool"] == "machine_power" || e.Op["tool"] == "machine_reset_access") {
			current = current && reportedAt >= num(obj(e.Op["power_restore"])["reported_after"])
		}
		if e.Op != nil && e.Op["plugin"] != nil {
			current = current && reportedAt >= num(obj(obj(e.Op["plugin"])["power"])["reported_after"])
		}
		init, app := "", ""
		if current {
			init, app = r.InitializationStatus, r.ApplicationStatus
		}
		if m["kind"] == "ct" {
			init, app = "complete", "not_checked"
		}
		network := true
		for _, nic := range dicts(m["nics"]) {
			if nic["ip"] == nil || m["kind"] == "ct" {
				continue
			}
			if !current || reportedAt < num(m["network_configured_at"]) || find(r.Interfaces, func(i D) bool { return i["mac"] == nic["mac"] && i["ip"] == nic["ip"] && integer(i["mtu"]) == 1450 }) == nil {
				network = false
			}
		}
		// Re-read under the writer before persisting. A suspension or deletion cannot be overwritten by a stale probe.
		e.P.writer.Lock()
		problem := attempt(func() {
			latest := e.S.Get("machines", id)
			if latest == nil || !equal(machineIdentity(latest), identity) {
				fail("conflict", "Machine allocation changed while waiting for readiness")
			}
			e.RequireActive(integer(latest["tenant_n"]))
			latest["ssh_ready"], latest["ssh_checked_at"] = ssh, now()
			if init == "complete" && (app == "failed" || app == "pending") {
				if appDeadline == 0 {
					appDeadline = e.readinessDeadline(id, "application", e.P.Config.ApplicationReadyTimeout)
				}
			}
			appExpired := appDeadline > 0 && now() >= appDeadline && !contains([]string{"healthy", "not_checked"}, app)
			if init == "failed" || appExpired {
				latest["state"] = "needs_owner_fix"
				latest["reason"] = "Guest initialization or an application check failed"
			} else if ssh && init == "complete" && (app == "healthy" || app == "not_checked") && network {
				latest["state"] = "ready"
				latest["power_state"] = "running"
				latest["network_verification"] = "verified"
				delete(latest, "reason")
			} else {
				latest["state"] = "initializing"
				delete(latest, "reason")
			}
			e.Put("machines", latest["vmid"], integer(latest["tenant_n"]), latest)
			m = latest
		})
		e.P.writer.Unlock()
		if problem != nil {
			panic(problem)
		}
		if m["state"] == "needs_owner_fix" {
			fail("guest_not_ready", str(m["reason"]), D{"machine": m["name"], "initialization_status": init, "application_status": app, "checks": orEmpty(r.Checks), "failed_step": optional(r.FailedStep)})
		}
		if m["state"] == "ready" {
			return
		}
		timer := time.NewTimer(time.Duration(e.P.Config.GuestPollInterval) * time.Second)
		select {
		case <-e.Ctx.Done():
			timer.Stop()
			must(e.Ctx.Err())
		case <-signal:
			timer.Stop()
		case <-timer.C:
		}
	}
	e.P.writer.Lock()
	defer e.P.writer.Unlock()
	m := e.S.Get("machines", id)
	if m != nil && equal(machineIdentity(m), identity) {
		m["state"] = "needs_owner_fix"
		m["reason"] = "Timed out waiting for guest initialization and health checks"
		e.Put("machines", m["vmid"], integer(m["tenant_n"]), m)
	}
	last := e.S.guestReport(id)
	var checks any
	if last.Checks != nil {
		checks = last.Checks
	}
	fail("guest_not_ready", "Timed out waiting for guest initialization and health checks", D{"machine": original["name"], "checks": checks, "failed_step": optional(last.FailedStep)})
}

// waitServicePort waits until the first declared port of a machine without
// SSH answers (issue #125): until then the machine is initializing.
func (e *Execution) waitServicePort(original D) {
	id := str(original["vmid"])
	e.P.writer.Lock()
	deadline := e.readinessDeadline(id, "guest", e.P.Config.GuestReadyTimeout)
	e.P.writer.Unlock()
	identity := machineIdentity(original)
	probe := probeServicePort
	if e.P.serviceProbe != nil {
		probe = e.P.serviceProbe
	}
	settle := func(state, reason string) {
		e.P.writer.Lock()
		defer e.P.writer.Unlock()
		m := e.S.Get("machines", id)
		if m == nil || !equal(machineIdentity(m), identity) {
			fail("conflict", "Machine allocation changed while waiting for readiness")
		}
		e.RequireActive(integer(m["tenant_n"]))
		r := obj(m["readiness"])
		r["service_port"], r["service_checked_at"], r["service_status"] = servicePortsOf(m)[0], now(), "verified"
		if state != "ready" {
			r["service_status"] = "unavailable"
		}
		m["readiness"], m["state"] = r, state
		delete(m, "reason")
		if reason != "" {
			m["reason"] = reason
		}
		e.Put("machines", m["vmid"], integer(m["tenant_n"]), m)
	}
	for now() < deadline {
		must(e.Ctx.Err())
		m := e.S.Get("machines", id)
		if m == nil || !equal(machineIdentity(m), identity) {
			fail("conflict", "Machine allocation changed while waiting for readiness")
		}
		e.RequireActive(integer(m["tenant_n"]))
		if probe(e.Ctx, m) {
			settle("ready", "")
			return
		}
		timer := time.NewTimer(time.Duration(e.P.Config.GuestPollInterval) * time.Second)
		select {
		case <-e.Ctx.Done():
			timer.Stop()
			must(e.Ctx.Err())
		case <-timer.C:
		}
	}
	reason := fmt.Sprintf("Port %d did not answer; check the machine configuration on the console", servicePortsOf(original)[0])
	settle("needs_owner_fix", reason)
	fail("guest_not_ready", reason, D{"machine": original["name"]})
}

// probeServicePort connects to the first declared port of a machine
// without SSH; a completed TCP handshake is the readiness signal.
func probeServicePort(ctx context.Context, m D) bool {
	ports := servicePortsOf(m)
	if len(ports) == 0 {
		return false
	}
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(str(m["ip"]), strconv.Itoa(ports[0])))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// sshProbe is how carrel checks that a machine's SSH answers: dialed from
// the control plane on a lab site, and by the node on a private site, which
// sits behind its owner's NAT (#1099).
func (e *Execution) sshProbe() func(context.Context, D) bool {
	if e.P.sshProbe != nil {
		return e.P.sshProbe
	}
	return func(ctx context.Context, m D) bool {
		if e.P.siteOf(m).Kind != siteKindPrivate {
			return probeSSH(ctx, m)
		}
		var out any
		if attempt(func() {
			out = e.Call(D{"op": "probe_ssh", "machine": pick(m, "vmid", "ip")}, e.P.nodeOf(m).Target)
		}) != nil {
			return false
		}
		return obj(out)["open"] == true
	}
}

func probeSSH(ctx context.Context, m D) bool {
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(str(m["ip"]), "22"))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, _ := bufio.NewReaderSize(conn, 1024).ReadSlice('\n')
	return strings.HasPrefix(string(line), "SSH-")
}
func (e *Execution) GuestReport(body D, source string) D {
	m := e.guestMachine(body, source)
	init, app := str(body["initialization_status"]), str(body["application_status"])
	if !contains([]string{"running", "complete", "failed"}, init) || !contains([]string{"pending", "healthy", "failed", "not_checked"}, app) {
		fail("invalid", "Invalid guest status")
	}
	checks, ok := body["checks"].([]any)
	if body["checks"] == nil {
		ok = true
	}
	if !ok || len(checks) > 20 {
		fail("invalid", "Invalid health checks")
	}
	safe := []D{}
	for i, c := range checks {
		d := obj(c)
		if d["status"] == "healthy" || d["status"] == "failed" {
			safe = append(safe, D{"index": i, "status": d["status"]})
		}
	}
	if len(str(body["boot_id"])) != 36 {
		fail("invalid", "Invalid boot ID")
	}
	if f := body["failed_step"]; f != nil {
		_, number := f.(float64)
		if !number || num(f) < 0 || num(f) >= 100 || num(f) != float64(integer(f)) {
			fail("invalid", "Invalid failed step")
		}
	}
	interfaces, ok := body["interfaces"].([]any)
	if body["interfaces"] == nil {
		ok = true
	}
	if !ok || len(interfaces) > 7 {
		fail("invalid", "Invalid guest interface report")
	}
	ifs := []D{}
	for _, v := range interfaces {
		i := obj(v)
		if integer(i["mtu"]) == 1450 && find(dicts(m["nics"]), func(n D) bool { return n["mac"] == i["mac"] && n["ip"] == i["ip"] }) != nil {
			ifs = append(ifs, pick(i, "mac", "ip", "mtu"))
		}
	}
	e.S.Put("guest_reports", m["vmid"], integer(m["tenant_n"]), D{"vmid": m["vmid"], "initialization_status": init, "application_status": app, "checks": safe, "interfaces": ifs, "failed_step": body["failed_step"], "boot_id": body["boot_id"], "reported_at": now(), "principals": guestPrincipals(body["principals"]),
		"database_certificates": reporterFeature(body, "database_certificates") || body["database_csrs"] != nil})
	e.P.notifyReport(integer(m["vmid"]))
	answer := D{}
	// The VM's principals file (machine_access): the reporter writes it.
	if m["ca_sync"] == "pull" {
		answer["principals"] = caPrincipals(m)
	}
	for k, v := range e.databaseReport(m, body) {
		answer[k] = v
	}
	return answer
}

// reporterFeature is whether the guest reporter lists feature among the
// features it says it has.
func reporterFeature(body D, feature string) bool {
	list, _ := body["features"].([]any)
	return len(list) <= 20 && slices.Contains(list, any(feature))
}

// keepCloudInit stores the files a node reported for a VM, unchanged. Each
// file must be a string of at most maxStoredCloudInitFile bytes; otherwise
// nothing is stored and any earlier record stays. A private site's files are
// capped lower, at maxCloudInitFile, in badReport (#1212).
func (e *Execution) keepCloudInit(m D, files any) {
	f := obj(files)
	user, okUser := cloudInitFile(f["user"])
	network, okNetwork := cloudInitFile(f["network"])
	meta, okMeta := cloudInitFile(f["meta"])
	if !okUser || !okNetwork || !okMeta || user == "" || network == "" {
		return
	}
	r := cloudInitRecord{VMID: integer(m["vmid"]), User: user, UserSHA256: digest(user), Network: network, NetworkSHA256: digest(network)}
	if meta != "" {
		r.Meta, r.MetaSHA256 = meta, digest(meta)
	}
	e.S.Put("cloud_init", m["vmid"], integer(m["tenant_n"]), decode(string(encoded(r))))
}

// maxStoredCloudInitFile is the size node-agent's restore_cloud_init accepts
// for one file; a longer one could never be written back.
const maxStoredCloudInitFile = 4_000_000

// cloudInitFile reads one reported cloud-init file: absent is "", a string
// within maxStoredCloudInitFile is itself, anything else is refused.
func cloudInitFile(v any) (string, bool) {
	if v == nil {
		return "", true
	}
	s, ok := v.(string)
	return s, ok && len(s) <= maxStoredCloudInitFile
}

// cloudInitFiles returns the stored files of a VM, for a node to write back
// before it boots the VM.
func (e *Execution) cloudInitFiles(m D) D {
	r, ok := rowOf[cloudInitRecord](e.S, "cloud_init", str(m["vmid"]))
	if !ok || m["kind"] != "vm" || digest(r.User) != r.UserSHA256 || digest(r.Network) != r.NetworkSHA256 {
		return nil
	}
	files := D{"user": r.User, "network": r.Network}
	if r.Meta != "" {
		if digest(r.Meta) != r.MetaSHA256 {
			return nil
		}
		files["meta"] = r.Meta
	}
	return files
}

// keepDiskVolume records the root disk's Proxmox volume a node reported, the
// name NetBox shows for the disk (issue #175).
func keepDiskVolume(m D, volume any) {
	if v := str(volume); matches(`^[a-zA-Z][a-zA-Z0-9_.-]*:[a-zA-Z0-9_./-]+$`, v) {
		m["disk_volume"] = v
	}
}

// CollectDiskVolumes reads the root disk volume of machines created before
// carrel recorded it.
func (e *Execution) CollectDiskVolumes() int {
	added := 0
	for _, m := range e.S.Objects("machines") {
		if m["disk_volume"] != nil || m["state"] == "deleting" || m["state"] == "provisioning" {
			continue
		}
		var volume any
		if attempt(func() { volume = obj(e.Call(D{"op": "disk_volume", "machine": m}))["disk_volume"] }) != nil {
			continue
		}
		if keepDiskVolume(m, volume); m["disk_volume"] != nil {
			e.Put("machines", m["vmid"], integer(m["tenant_n"]), m)
			added++
		}
	}
	return added
}

// CollectCloudInit reads the files of VMs created before carrel kept them.
func (e *Execution) CollectCloudInit() int {
	added := 0
	for _, m := range e.S.Objects("machines") {
		if m["kind"] != "vm" || m["state"] == "deleting" {
			continue
		}
		if _, ok := rowOf[cloudInitRecord](e.S, "cloud_init", str(m["vmid"])); ok {
			continue
		}
		if err := attempt(func() { e.keepCloudInit(m, obj(e.Call(D{"op": "cloud_init_read", "machine": m}))["cloud_init"]) }); err != nil {
			continue
		}
		if _, ok := rowOf[cloudInitRecord](e.S, "cloud_init", str(m["vmid"])); ok {
			added++
		}
	}
	return added
}

// releaseMachineNames gives back the names approved for a private site's
// machine (#1213), through the grant release path so the DNS record goes
// too. It runs before the machine's transaction, as the release calls the
// DNS provider. A release that fails is left to the unused-grant timer: the
// machine's record must still go.
func (e *Execution) releaseMachineNames(n int, m D) {
	if m["allocation_id"] == nil || str(m["allocation_id"]) == "" {
		return
	}
	for _, g := range e.grants(n) {
		if g.Target == "" || g.Target != str(m["allocation_id"]) || g.VMID != integer(m["vmid"]) {
			continue
		}
		if err := attempt(func() { e.releaseGrant(g, "machine deleted") }); err != nil {
			slog.Warn("machine_name_not_released", "grant", g.ID, "vmid", m["vmid"], "error", describe(err))
		}
	}
}

// removeMachineRecord drops a deleted machine's apps, runners and record with
// everything that hangs off its VMID, which frees its quota and reservation.
func (e *Execution) removeMachineRecord(n int, m D) {
	e.removeApps(filter(e.S.Objects("apps", n), func(a D) bool { return integer(a["vmid"]) == integer(m["vmid"]) }))
	e.releaseMachineNames(n, m)
	e.Transaction(func(tx *Execution) {
		tx.removeRunners(n, m["vmid"])
		tx.forgetMachine(n, m)
		tx.S.Remove("machines", m["vmid"])
	})
}

// SweepDeletedMachines removes the records stuck in "deleting" whose VM is no
// longer on any node: a delete that stopped after the node call leaves one,
// and it keeps counting against admission and the tenant's quota. A node that
// does not answer, or a freeze that still holds the record, is left alone.
func (e *Execution) SweepDeletedMachines() []D {
	stuck := filter(e.S.Objects("machines"), func(m D) bool {
		return m["state"] == "deleting" && frozenRow(e.S, m["vmid"]) == nil
	})
	if len(stuck) == 0 {
		return nil
	}
	nodes := e.P.Nodes()
	inventories, _, failures := e.inventories(nodes, false)
	answered := map[string]bool{}
	present := map[int]bool{}
	for i, n := range nodes {
		inventory := obj(inventories[i])
		if failures[i] != nil || inventory["resources"] == nil {
			continue
		}
		answered[n.Name] = true
		// /cluster/resources is cluster-wide: a VMID listed on any node counts,
		// as a move may have left it somewhere other than the record's node.
		for _, g := range dicts(inventory["resources"]) {
			if g["type"] == "qemu" || g["type"] == "lxc" {
				present[integer(g["vmid"])] = true
			}
		}
	}
	// A per-VM ACL can hide a guest from the reader token's /cluster/resources,
	// so the node confirms absence from the cluster config files (#305).
	confirmed := map[string]map[int]bool{}
	for _, m := range stuck {
		name := str(m["node"])
		if !answered[name] || present[integer(m["vmid"])] || confirmed[name] != nil {
			continue
		}
		confirmed[name] = map[int]bool{}
		var vmids []any
		for _, c := range stuck {
			if str(c["node"]) == name && !present[integer(c["vmid"])] {
				vmids = append(vmids, c["vmid"])
			}
		}
		var target string
		for _, n := range nodes {
			if n.Name == name {
				target = n.Target
			}
		}
		if err := attempt(func() {
			// Anything but a list of requested VMIDs is a failed confirmation,
			// not an empty one: a malformed reply must keep the records.
			reply, ok := e.Call(D{"op": "vmids_present", "vmids": vmids}, target).([]any)
			if !ok {
				panic("vmids_present reply is not a list")
			}
			requested := map[int]bool{}
			for _, v := range vmids {
				requested[integer(v)] = true
			}
			for _, v := range reply {
				var id int
				switch x := v.(type) {
				case float64:
					id = int(x)
					if float64(id) != x {
						panic("vmids_present reply holds a non-integer")
					}
				case int:
					id = x
				default:
					panic("vmids_present reply holds a non-number")
				}
				if !requested[id] {
					panic("vmids_present reply holds a VMID that was not requested")
				}
				confirmed[name][id] = true
			}
		}); err != nil {
			slog.Warn("deleted_machine_absence_not_confirmed", "node", name, "error", describe(err))
			answered[name] = false
		}
	}
	removed := []D{}
	for _, m := range stuck {
		if !answered[str(m["node"])] || present[integer(m["vmid"])] || confirmed[str(m["node"])][integer(m["vmid"])] {
			continue
		}
		n := integer(m["tenant_n"])
		if err := attempt(func() { e.removeMachineRecord(n, m) }); err != nil {
			slog.Warn("deleted_machine_record_not_removed", "vmid", m["vmid"], "error", describe(err))
			continue
		}
		slog.Info("deleted_machine_record_removed", "vmid", m["vmid"], "tenant", n)
		removed = append(removed, D{"vmid": m["vmid"], "name": m["name"], "tenant_n": n, "node": m["node"]})
	}
	return removed
}
