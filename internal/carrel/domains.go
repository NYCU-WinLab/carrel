package carrel

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Waiting struct {
	Phase   string
	ReadyAt float64
}

// CF reads or writes a DNS record of the site's own zone.
func (e *Execution) CF(method, path string, body any) D {
	return e.cfIn(e.siteZone(), method, path, body)
}

// cfIn reads or writes a DNS record of zone z.
func (e *Execution) cfIn(z zoneAccess, method, path string, body any) D {
	requireProviderKeys(z)
	return e.cloudflare(z.Token, method, "/zones/"+z.ID+"/dns_records"+path, body)
}

// cloudflare calls the Cloudflare API with token.
func (e *Execution) cloudflare(token, method, path string, body any) D {
	base := e.P.Config.CloudflareAPI
	var data io.Reader
	if body != nil {
		data = bytes.NewReader(encoded(body))
	}
	req, err := http.NewRequestWithContext(e.Ctx, method, base+path, data)
	must(err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.P.HTTP.Do(req)
	if err != nil {
		fail("backend_unavailable", "Cloudflare DNS request could not complete", D{"component": "cloudflare", "backend_code": "dns_transport_failed", "recovery": "retry_infrastructure"})
	}
	defer resp.Body.Close()
	var d D
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&d); err != nil {
		fail("backend_unavailable", "Cloudflare returned an invalid response", D{"component": "cloudflare", "backend_code": "dns_response_invalid", "recovery": "retry_infrastructure"})
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !boolean(d["success"]) {
		fail("backend_unavailable", "Cloudflare DNS operation failed", D{"component": "cloudflare", "backend_code": "dns_request_failed", "http_status": resp.StatusCode, "recovery": "retry_infrastructure"})
	}
	return d
}
func (e *Execution) Reserved() map[string]bool {
	labels := map[string]bool{}
	for _, l := range reservedLabels {
		labels[l] = true
	}
	// A site with no DNS provider has no zone whose names a slug could
	// take: registration needs no check there (#990).
	if e.P.Config.dnsOff() {
		return labels
	}
	if e.P.Config.CloudflareToken == "" || e.P.Config.CloudflareZone == "" {
		fail("conflict", "DNS ownership checks are not configured; registration is paused")
	}
	data := e.CF("GET", "?per_page=5000", nil)
	if num(obj(data["result_info"])["total_pages"]) > 1 {
		fail("conflict", "Could not verify DNS namespace ownership")
	}
	for _, r := range dicts(data["result"]) {
		parts := strings.Split(strings.TrimSuffix(str(r["name"]), "."+specialZone), ".")
		labels[parts[len(parts)-1]] = true
	}
	return labels
}
func (e *Execution) DomainRecord(t D, remove bool) {
	name := "*." + str(t["slug"]) + "." + specialZone
	id := strconv.Itoa(integer(t["n"]))
	owner := e.P.dnsOwner("tenant", id)
	records := dicts(e.CF("GET", "?name="+url.QueryEscape(name), nil)["result"])
	if len(records) > 0 && (len(records) != 1 || records[0]["comment"] != owner) {
		fail("conflict", "Refusing DNS record owned outside carrel")
	}
	address := e.P.home().PublicAddress
	if remove && len(records) > 0 {
		e.CF("DELETE", "/"+str(records[0]["id"]), nil)
	} else if !remove && len(records) == 0 {
		e.CF("POST", "", D{"type": "A", "name": name, "content": address, "ttl": 120, "proxied": false, "comment": owner})
	} else if !remove && records[0]["content"] != address && e.tenantCertificateHeld(t) {
		// A record that points elsewhere moves here only once the gateway
		// confirmed the tenant's certificate.
		e.CF("PATCH", "/"+str(records[0]["id"]), D{"content": address})
	}
}

// dnsOwner is the comment carrel writes on a DNS record it owns, and the
// only one it takes as its own: the site, then what the record is for. A
// site with no name keeps the tag it always wrote, so its records stay as
// they are. Another site's tag is someone else's, even in a shared zone.
func (p *Platform) dnsOwner(kind, id string) string {
	return "carrel:" + p.home().Name + ":" + kind + ":" + id
}

func (e *Execution) tenantCertificateHeld(t D) bool {
	crt, _, ok := e.livePair(str(t["slug"]))
	return ok && e.gatewayHolds(str(t["slug"]), crt)
}

func (e *Execution) CertificateDir() string {
	return e.P.Config.CertificateDir
}
func (e *Execution) EnsureCertificate(t D) D {
	// The backstop comes first, so no path reaches a record or a queue on a
	// site with no gateway (#1006).
	e.P.requireNamed("domains")
	// One issuance at a time, apart from the infrastructure writer, so DNS
	// propagation cannot block power jobs.
	e.P.certificates.Lock()
	defer e.P.certificates.Unlock()
	if e.P.certificatePrepare != nil {
		return e.P.certificatePrepare(t)
	}
	n := integer(t["n"])
	_, has := certificateOf(e.S, n, str(t["slug"]))
	if !has {
		if readyAt, full := certificateBudgetFull(e.S, e.P.Config, str(t["slug"])+"."+specialZone); full {
			return D{"state": "queued", "ready_at": readyAt}
		}
	}
	e.DomainRecord(t, false)
	// A current pair is kept: each issuance of the same name counts against
	// Let's Encrypt's 5 per 7 days, and domain_add calls this every time.
	if crt, _, ok := e.livePair(str(t["slug"])); has && ok && !renewalDue(crt) {
		return D{"state": "ready"}
	}
	e.issueCertificate(str(t["slug"]), "*."+str(t["slug"])+"."+specialZone)
	if !has {
		e.Put("certificates", str(n), n, D{"id": str(n), "tenant_n": n, "slug": t["slug"], "issued_at": time.Now().Unix()})
	}
	return D{"state": "ready"}
}

func (e *Execution) CertificateBundles(domains []D) []D {
	wanted := map[int]bool{}
	for _, d := range domains {
		// A special domain uses its grant's pair (grantBundles).
		if d["state"] == "ready" && str(d["grant"]) == "" {
			wanted[integer(d["tenant_n"])] = true
		}
	}
	out := []D{}
	for _, c := range rowsOf[certificateRecord](e.S, "certificates") {
		if !wanted[c.TenantN] {
			continue
		}
		crt, key, ok := e.livePair(c.Slug)
		if !ok {
			fail("backend_unavailable", "A tenant certificate is missing", D{"component": "acme", "backend_code": "certificate_missing", "recovery": "retry_infrastructure"})
		}
		out = append(out, merge(D{"slug": c.Slug}, originPair(crt, key)))
	}
	return out
}
func (e *Execution) RenewCertificate(t D) {
	if len(filter(e.S.Objects("domains", integer(t["n"])), func(d D) bool { return str(d["grant"]) == "" })) == 0 {
		return
	}
	if crt, _, ok := e.livePair(str(t["slug"])); ok && renewalDue(crt) {
		e.P.renewWithBackoff(str(t["slug"]), func() { e.EnsureCertificate(t) })
	}
}

// renewWithBackoff renews one lineage unless its last failure is too
// recent (#1435). Let's Encrypt's integration guide asks for backoff up to
// once a day per certificate; a failure still reaches the caller's log.
func (p *Platform) renewWithBackoff(lineage string, renew func()) {
	p.renewalsMu.Lock()
	if p.renewals == nil {
		p.renewals = map[string]*backoff{}
	}
	b := p.renewals[lineage]
	if b == nil {
		b = &backoff{limit: 24 * time.Hour}
		p.renewals[lineage] = b
	}
	p.renewalsMu.Unlock()
	if f := b.try(time.Now(), renew); f != nil {
		panic(f)
	}
}

// DomainAction runs domain_list, domain_add and domain_remove.
func (e *Execution) DomainAction(tool string, a, t D) D {
	switch tool {
	case "domain_list":
		return e.domainList(t)
	case "domain_add":
		return e.domainAdd(a, t)
	}
	return e.domainRemove(a, t)
}

func (e *Execution) domainList(t D) D {
	n := integer(t["n"])
	domains := e.PublicGrants("domains", n)
	for _, d := range domains {
		// A name whose certificate has expired is left out of the gateway.
		lineage := str(t["slug"])
		if g := str(d["grant"]); g != "" {
			lineage = domainGrant{ID: g}.lineage()
		}
		if e.lineageExpired(lineage) {
			d["certificate"] = "expired"
		}
	}
	r := D{"domains": domains}
	if grants := e.publicGrants(n); len(grants) > 0 {
		r["special_domains"] = grants
	}
	return r
}

// lineageExpired reports whether the live certificate of a lineage has expired.
func (e *Execution) lineageExpired(lineage string) bool {
	crt, _, ok := e.livePair(lineage)
	if !ok {
		return false
	}
	b, err := os.ReadFile(crt)
	return err == nil && pairExpired(string(b))
}

// domainResult is the answer of domain_add and domain_remove: the domain and
// the quota after, or after the planned change on a dry run.
func (e *Execution) domainResult(t, domain, delta D, dry bool) D {
	q := e.Quota(t, "")
	if dry {
		q = e.Quota(t, "", delta)
	}
	return D{"domain": e.PublicGrant("domains", domain, integer(t["n"])), "dry_run": dry, "quota_after": q}
}

// domainTarget resolves what a domain points at: a service, or a machine or
// vip with a port.
func (e *Execution) domainTarget(a, t D) (vmid int, vip vipRecord, service string) {
	if a["service"] != nil {
		// A service has no machine and no port: the gateway sends the
		// request to its host's router (PLAN 7.11).
		if a["machine"] != nil || a["vip"] != nil || a["target_port"] != nil {
			fail("invalid", "Give service alone, without machine, vip or target_port", D{"recovery": "revise_request"})
		}
		return 0, vipRecord{}, str(e.Service(t, a["service"])["id"])
	}
	if a["target_port"] == nil {
		fail("invalid", "target_port is required with machine or vip", D{"recovery": "revise_request"})
	}
	// A private site's machine is checked against its grant (domainName).
	vmid, _, vip = e.publishTarget(t, a, true)
	return vmid, vip, ""
}

// domainName gives the domain's name and the grant it lives under, if any.
func (e *Execution) domainName(a, t D, vmid int, vip vipRecord, service string) (name, grant string) {
	n := integer(t["n"])
	if (a["sub"] == nil) == (a["name"] == nil) {
		fail("invalid", "Give exactly one of sub and name", D{"recovery": "revise_request"})
	}
	// sub names a domain in the tenant's subtree; name a special domain
	// under one of its grants (PLAN 6.10).
	name = str(a["sub"]) + "." + str(t["slug"]) + "." + specialZone
	if a["name"] == nil {
		e.P.requireNamed("domains")
		e.checkNameGrant(domainGrant{}, vmid, integer(a["target_port"]), false)
		e.requireSiteNames()
		return name, ""
	}
	name = strings.ToLower(strings.TrimSuffix(str(a["name"]), "."))
	// The gate let a name through on srv_names alone (srvCall): any other
	// kind, or no grant, is the gateway's, and a site with none says so first.
	var g domainGrant
	err := attempt(func() { g = e.grantCovering(n, name) })
	if err != nil || g.Kind != "srv" {
		e.P.requireNamed("domains")
	}
	if err != nil {
		panic(err)
	}
	e.checkNameGrant(g, vmid, integer(a["target_port"]), true)
	// A grant in the site's zone outlives a provider that was turned off.
	if g.zone() == specialZone {
		e.requireSiteNamesFor(g.Kind)
	}
	if g.Kind == "delegated" && service != "" {
		fail("invalid", "A delegated name asks its target before a certificate; publish a service under sub or an exact or wildcard grant", D{"recovery": "revise_request"})
	}
	if g.Kind == "srv" && service != "" {
		fail("invalid", "An SRV name points at a public port; a service has none", D{"recovery": "revise_request"})
	}
	// An SRV record names the public port that forwards to the target.
	if _, open := e.openPortFor(n, vmid, vip.ID, integer(a["target_port"]), srvProto(name)); g.Kind == "srv" && !open {
		fail("invalid", "Open a public port to this target with port_open first; the SRV record names it", D{"recovery": "resolve_prerequisite"})
	}
	return name, g.ID
}

// domainPlanned is the domain as a dry run shows it.
func (e *Execution) domainPlanned(a, t D, name string, vip vipRecord, service string) D {
	if service != "" {
		return D{"name": name, "service": a["service"], "state": "planned"}
	}
	domain := D{"name": name, "target_port": a["target_port"], "state": "planned"}
	if vip.ID != "" {
		domain["vip"] = vip.ID
	} else {
		domain["machine"] = e.Machine(t, a["machine"])["name"]
	}
	return domain
}

// domainClaim ties a queued domain_add to the record it first reached, so a
// retry after the domain was replaced is refused.
func (e *Execution) domainClaim(record domainRecord, found bool) {
	owner := e.Op["id"]
	if found {
		owner = orNil(record.OperationID)
	}
	identity := []any{record.ID, owner}
	if e.Op["domain_target"] != nil && !equal(e.Op["domain_target"], identity) {
		fail("conflict", "Domain was replaced; retry refused", D{"recovery": "revise_request"})
	}
	e.Op["domain_target"] = identity
	e.P.Operations.Save(e.Op)
}

// domainPublish brings a prepared domain record live and returns it.
func (e *Execution) domainPublish(t D, record domainRecord) D {
	n := integer(t["n"])
	if record.State != "ready" && record.State != "configuring" {
		if record.ReadyAt > now() {
			panic(Waiting{"waiting_for_certificate", record.ReadyAt})
		}
		fail("conflict", "Certificate preparation must complete before publishing")
	}
	if record.Grant == "" {
		e.DomainRecord(t, false)
	}
	e.Reconcile()
	record.State = "ready"
	e.Put("domains", record.ID, n, record)
	if record.Grant != "" {
		// The gateway was given the routes, so the record may move;
		// the grant is in use from now on.
		g, _ := rowOf[domainGrant](e.S, "domain_grants", record.Grant)
		// Publishing a name an import brought ends its hold (#898).
		if g.UnusedSince != 0 || g.Importing != "" {
			g.UnusedSince, g.Importing = 0, ""
			e.S.Put("domain_grants", g.ID, g.TenantN, g.D())
		}
		e.GrantRecord(g, false)
	}
	return record.D()
}

func (e *Execution) domainAdd(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	vmid, vip, service := e.domainTarget(a, t)
	name, grant := e.domainName(a, t, vmid, vip, service)
	record, found := domainNamed(e.domains(n), name)
	if found && record.State == "deleting" {
		fail("conflict", "Finish removing this domain before reusing it", D{"recovery": "finish_cleanup"})
	}
	if found && (record.VMID != vmid || record.VIP != vip.ID || record.Service != service || float64(record.TargetPort) != num(a["target_port"])) {
		fail("conflict", "Domain already targets a different service; remove it explicitly first", D{"recovery": "revise_request"})
	}
	delta := D{"domains": 0}
	if !found {
		requireHolder(vip)
		delta["domains"] = 1
		e.Quota(t, "", delta)
		record = domainRecord{ID: randomID()[:16], TenantN: n, VMID: vmid, VIP: vip.ID, Service: service, Sub: str(a["sub"]), Grant: grant, Slug: str(t["slug"]), Name: name, TargetPort: integer(a["target_port"]), State: "queued", ReadyAt: float64(time.Now().Unix()), Site: e.targetSite(t, vmid, vip)}
	}
	if dry {
		return e.domainResult(t, e.domainPlanned(a, t, name, vip, service), delta, dry)
	}
	if e.Op != nil && e.Op["tool"] == "domain_add" {
		e.domainClaim(record, found)
	}
	e.Put("domains", record.ID, n, record)
	if e.Op != nil && !e.publicationPrepared {
		return D{"domain": e.PublicGrant("domains", record.D(), n), "quota_after": e.Quota(t, "")}
	}
	return e.domainResult(t, e.domainPublish(t, record), delta, dry)
}

func (e *Execution) domainRemove(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	domains := e.domains(n)
	record, found := domainNamed(domains, str(a["name"]))
	if !found {
		fail("not_found", "Domain not found in this tenant")
	}
	if !dry {
		record.State = "deleting"
		e.Put("domains", record.ID, n, record)
		e.Reconcile()
		// The tenant's wildcard record goes with its last own domain;
		// a grant keeps its record until it is released.
		last := record.Grant == ""
		for _, d := range domains {
			if d.ID != record.ID && d.State != "deleting" && d.Grant == "" {
				last = false
			}
		}
		// With no DNS provider the record is not carrel's to remove.
		if last && !e.P.Config.dnsOff() {
			e.DomainRecord(t, true)
		}
		e.S.Remove("domains", record.ID)
		record.State = "deleted"
	}
	return e.domainResult(t, record.D(), D{"domains": -1}, dry)
}
