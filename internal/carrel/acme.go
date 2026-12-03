package carrel

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"path/filepath"
	"time"

	"github.com/NYCU-WinLab/carrel/internal/acme"
)

// Certificates come from Let's Encrypt through DNS-01, inside the control
// plane (internal/acme): the challenge TXT record goes in Cloudflare, in the
// zone the name belongs to (zones.go), and every issued pair is kept under
// the certificate directory.

const acmeOwner = "carrel:acme"

// issueCertificate obtains a certificate for domain and makes it the live
// pair of name.
func (e *Execution) issueCertificate(name, domain string) {
	ctx, cancel := context.WithTimeout(e.Ctx, 300*time.Second)
	defer cancel()
	// The backstops, before the certificate authority hears of the name:
	// every certificate here is one the gateway serves, and a site with no
	// DNS provider cannot answer the challenge. Carrel's own name needs no
	// public address (#1252): only a gateway to serve it.
	if name == originLineage {
		if e.P.home().NoGateway {
			fail("unsupported", "The site has no HTTPS gateway (no_gateway), so it cannot serve carrel's name")
		}
	} else {
		e.P.requireNamed("domains")
	}
	if e.P.Config.dnsOff() {
		e.zoneFor(domain)
	}
	issue := e.P.issue
	if issue == nil {
		issue = e.obtainCertificate
	}
	fullchain, key, err := issue(ctx, domain)
	if err != nil {
		slog.Error("certificate_issuance_failed", "name", name, "error", err.Error())
		fail("backend_unavailable", "Certificate issuance failed; inspect the control-plane log", D{"component": "acme", "backend_code": "certificate_issuance_failed", "recovery": "retry_infrastructure"})
	}
	e.storeCertificate(name, fullchain, key)
}

// issuer is the ACME account of this control plane, answering challenges
// in Cloudflare.
func (e *Execution) issuer() acme.Issuer {
	return acme.Issuer{Directory: e.P.Config.ACMEDirectory, Email: e.P.Config.ACMEEmail, HTTP: e.P.HTTP,
		AccountKey: filepath.Join(e.CertificateDir(), "acme", "account.key"), DNS: cloudflareChallenges{e}, LookupTXT: e.P.lookupTXT}
}

// obtainCertificate runs one ACME order for domain with a fresh P-256 key.
func (e *Execution) obtainCertificate(ctx context.Context, domain string) ([]byte, []byte, error) {
	return e.issuer().Obtain(ctx, domain)
}

// cloudflareChallenges writes challenge records in the zone a name belongs to.
type cloudflareChallenges struct{ e *Execution }

func (c cloudflareChallenges) Present(name, record, value string) func() {
	e := c.e
	zone := e.zoneFor(name)
	e.removeChallenges(zone, record)
	created := e.cfIn(zone, "POST", "", D{"type": "TXT", "name": record, "content": value, "ttl": 60, "proxied": false, "comment": acmeOwner})
	return func() { _ = attempt(func() { e.cfIn(zone, "DELETE", "/"+str(obj(created["result"])["id"]), nil) }) }
}

func (e *Execution) removeChallenges(zone zoneAccess, record string) {
	for _, r := range dicts(e.cfIn(zone, "GET", "?type=TXT&name="+url.QueryEscape(record), nil)["result"]) {
		if r["comment"] == acmeOwner {
			e.cfIn(zone, "DELETE", "/"+str(r["id"]), nil)
		}
	}
}

// waitTXT polls the resolver until it serves the challenge value.
func (e *Execution) waitTXT(ctx context.Context, record, value string) error {
	return e.issuer().WaitTXT(ctx, record, value)
}

// storeCertificate writes a new generation of name and points live/<name> at
// it (acme.Store).
func (e *Execution) storeCertificate(name string, fullchain, key []byte) {
	err := acme.Store(e.CertificateDir(), name, fullchain, key)
	if errors.Is(err, acme.ErrInvalidPair) {
		fail("backend_unavailable", "Certificate files do not form a valid pair", D{"component": "acme", "backend_code": "certificate_pair_invalid", "recovery": "retry_infrastructure"})
	}
	must(err)
}

// livePair resolves the current pair of name.
func (e *Execution) livePair(name string) (string, string, bool) {
	return acme.LivePair(e.CertificateDir(), name)
}

// renewalDue is true once a third of the certificate's lifetime is left.
func renewalDue(path string) bool { return acme.RenewalDue(path) }
