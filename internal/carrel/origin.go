package carrel

import (
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"time"
)

// carrel's own name on a site with its own public address (PLAN 15.15): the
// control plane issues the certificate through DNS-01, the gateway receives it
// on the next reconcile, and only then does the record move to the site.
//
// The live pair "_origin" is the state: it belongs to no tenant, so it has no
// database object, and no tenant slug can take its name. Which pairs the
// gateway holds is kept in memory and confirmed against the gateway's status
// before a record moves; after a restart the first reconcile delivers them
// again.

const originOwner = "carrel:origin"

const originLineage = "_origin"

// originFiles returns the current origin pair.
func (e *Execution) originFiles() (string, string, bool) {
	return e.livePair(originLineage)
}

// gatewayHolds reports whether the gateway holds the certificate in path under
// name. The fingerprint acknowledged on the last reconcile is only a first
// filter: a gateway restored from a snapshot has lost it, so the gateway's own
// status must agree before a record can move. An unreachable gateway or an
// older one that does not report certificates counts as not holding.
func (e *Execution) gatewayHolds(name, path string) bool {
	held, _ := e.P.delivered.Load().(map[string]any)
	b, err := os.ReadFile(path)
	if err != nil || held == nil || held[name] != fingerprint(string(b)) {
		return false
	}
	var status any
	if attempt(func() { status = e.Call(D{"op": "status"}, "carrel-gateway") }) != nil {
		return false
	}
	return obj(obj(status)["certificates"])[name] == fingerprint(string(b))
}

// EnsureOriginCertificate issues or renews carrel's own certificate. A first
// issuance waits while tenants have used the 7-day budget.
func (e *Execution) EnsureOriginCertificate() D {
	e.P.certificates.Lock()
	defer e.P.certificates.Unlock()
	host := e.P.Config.OriginHost()
	if host == "" {
		fail("conflict", "The control-plane origin is not configured")
	}
	crt, _, ok := e.originFiles()
	if ok && !renewalDue(crt) {
		return D{"state": "ready"}
	}
	if !ok {
		if _, full := certificateBudgetFull(e.S, e.P.Config, host); full {
			return D{"state": "queued"}
		}
	}
	e.issueCertificate(originLineage, host)
	// Only a maintenance pass sends the new pair to the gateway, and the
	// next one would come 5 minutes later: on a new install the origin
	// answered nothing until then (#1253).
	e.P.kickMaintenance()
	return D{"state": "ready"}
}

// originAwaitsGateway reports a live origin pair the gateway does not hold
// yet. Only a reconcile sends it, and on a site with no tenant nothing else
// reconciles, so carrel's record would never be written (#569). Without an
// origin host the gateway gets no origin site and never holds the pair.
func (e *Execution) originAwaitsGateway() bool {
	if e.P.Config.OriginHost() == "" || e.P.home().NoGateway {
		return false
	}
	crt, _, ok := e.originFiles()
	return ok && !e.gatewayHolds("_origin", crt)
}

// maintenanceReconciles reports whether the maintenance pass reconciles.
// A site with tenants always does. A site with none does only to send the
// gateway its origin pair, and only when the first node holds no state or
// the state this database sent (or, while a send is unacknowledged, the
// state it sent before): an empty database put in front of a
// working site must not reconcile its tenants' networks away.
func (e *Execution) maintenanceReconciles() bool {
	if len(e.S.Tenants()) > 0 {
		return true
	}
	if !e.originAwaitsGateway() {
		return false
	}
	// Every site's first node is asked: an empty database must not send its
	// empty state to a site another database configured (#1118).
	for _, st := range e.P.Sites() {
		if len(st.Nodes) == 0 {
			continue
		}
		var held any
		var inventory D
		if err := attempt(func() {
			inventory = obj(e.Call(D{"op": "inventory"}, st.first().Target))
			held = obj(inventory["desired"])["revision"]
		}); err != nil {
			return false
		}
		// No revision is a fresh node only while its cluster runs no tenant
		// guest: a live node that never wrote one still holds tenants (#806).
		if (held == nil || held == "") && holdsTenantGuests(inventory) {
			slog.Error("origin_reconcile_refused", "type", "maintenance", "site", st.Name, "reason", "the cluster runs tenant guests this empty database did not create")
			return false
		}
		// The revision sent, or while a send is unacknowledged the one the node
		// acknowledged before it (#806).
		sent := obj(e.S.SiteGet("reconcile", e.P.reconcileKey(st)))
		if held != nil && held != "" && str(held) != str(sent["revision"]) && (sent["previous"] == nil || str(held) != str(sent["previous"])) {
			slog.Error("origin_reconcile_refused", "type", "maintenance", "site", st.Name, "reason", "the first node holds state this database did not send")
			return false
		}
	}
	return true
}

// holdsTenantGuests says whether a node's inventory lists a guest carrel
// made for a tenant: tagged carrel and tenant-N, as node-agent tags them.
// The list is /cluster/resources, so it covers every node of the cluster.
func holdsTenantGuests(inventory D) bool {
	for _, g := range dicts(inventory["resources"]) {
		if g["type"] != "qemu" && g["type"] != "lxc" {
			continue
		}
		carrel, tenant := false, false
		for _, tag := range strings.Split(str(g["tags"]), ";") {
			carrel = carrel || tag == "carrel"
			tenant = tenant || tenantTag.MatchString(tag)
		}
		if carrel && tenant {
			return true
		}
	}
	return false
}

var tenantTag = regexp.MustCompile(`^tenant-[0-9]+$`)

// MaintainOrigin keeps the origin certificate fresh and moves carrel's record
// to the site's address once the gateway holds a valid certificate for it.
func (e *Execution) MaintainOrigin() {
	// With no DNS provider carrel can neither prove the name to the
	// certificate authority nor write its record: both are the operator's.
	// With no gateway nothing would hold the certificate either (#991).
	if e.P.Config.dnsOff() || e.P.home().NoGateway {
		if e.P.Config.dnsOff() && !e.P.home().NoGateway {
			e.warnPlacedOrigin(time.Now())
		}
		return
	}
	crt, _, ok := e.originFiles()
	if !ok || renewalDue(crt) {
		// A failed issuance waits longer each time (issue #51): Let's
		// Encrypt allows few failed validations per hostname and hour.
		if f := e.P.originRetry.try(time.Now(), func() { e.EnsureOriginCertificate() }); f != nil {
			panic(f)
		}
		return
	}
	if !e.gatewayHolds("_origin", crt) {
		return
	}
	host := e.P.Config.OriginHost()
	address := e.P.home().PublicAddress
	if address == "" {
		// A private name points at an address only the operator knows
		// (#1252): carrel gets the certificate and leaves the record alone.
		return
	}
	records := dicts(e.CF("GET", "?name="+host, nil)["result"])
	switch {
	case len(records) == 0:
		e.CF("POST", "", D{"type": "A", "name": host, "content": address, "ttl": 120, "proxied": false, "comment": originOwner})
	case len(records) == 1 && records[0]["comment"] == originOwner:
		if records[0]["content"] != address {
			e.CF("PATCH", "/"+str(records[0]["id"]), D{"content": address})
		}
	default:
		fail("conflict", "Refusing DNS record owned outside carrel")
	}
}

// originPair reads a pair for the gateway.
func originPair(crt, key string) D {
	c, err := os.ReadFile(crt)
	if err != nil {
		unreadablePair(err)
	}
	k, err := os.ReadFile(key)
	if err != nil {
		unreadablePair(err)
	}
	return D{"fullchain": string(c), "privkey": string(k)}
}

// unreadablePair reports a certificate or key that cannot be read as an
// infrastructure failure, not a bug.
func unreadablePair(err error) {
	slog.Warn("certificate_unreadable", "error", err.Error())
	fail("backend_unavailable", "A certificate or key could not be read", D{"component": "acme", "backend_code": "certificate_unreadable", "recovery": "retry_infrastructure"})
}

// fingerprint matches node-agent's confirmation of the pair the gateway holds.
func fingerprint(fullchain any) string {
	sum := sha256.Sum256([]byte(str(fullchain)))
	return hex.EncodeToString(sum[:])
}

// backoff spaces out retries of one failing action: 10 minutes after the
// first failure, doubling to at most limit (6 hours when zero); a success
// resets it.
type backoff struct {
	next  time.Time
	wait  time.Duration
	limit time.Duration
}

// try runs fn unless it is too soon, and returns what fn raised.
func (b *backoff) try(now time.Time, fn func()) any {
	if now.Before(b.next) {
		return nil
	}
	if f := attempt(fn); f != nil {
		b.wait = min(max(2*b.wait, 10*time.Minute), cmp.Or(b.limit, 6*time.Hour))
		b.next = now.Add(b.wait)
		return f
	}
	b.wait, b.next = 0, time.Time{}
	return nil
}

// warnPlacedOrigin reports, at most once a day, an origin pair the operator
// must place or replace on a site with no DNS provider (#994): carrel cannot
// renew it there. The gateway serves the pair in live/_origin as it is.
func (e *Execution) warnPlacedOrigin(now time.Time) {
	if !e.P.originWarned.IsZero() && now.Sub(e.P.originWarned) < 24*time.Hour {
		return
	}
	crt, _, ok := e.originFiles()
	if !ok {
		e.P.originWarned = now
		slog.Warn("origin_certificate_missing", "event", "origin_certificate_missing", "type", "maintenance", "host", e.P.Config.OriginHost())
		return
	}
	// 30 days, or a third of its lifetime: an operator replaces it by hand.
	notAfter, err := certificateNotAfter(crt)
	if err != nil || renewalDue(crt) || time.Until(notAfter) < 30*24*time.Hour {
		e.P.originWarned = now
		days := -1
		if err == nil {
			days = int(time.Until(notAfter).Hours() / 24)
		}
		slog.Warn("origin_certificate_expiring", "event", "origin_certificate_expiring", "type", "maintenance", "host", e.P.Config.OriginHost(), "days_left", days)
	}
}

// certificateNotAfter reads the end of the first certificate in path.
func certificateNotAfter(path string) (time.Time, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return time.Time{}, errors.New("no certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}
