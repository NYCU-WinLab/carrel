package carrel

import (
	"strings"
	"time"
)

// quotaSite is the site a quota_set or quota_request names (#1044): empty
// for the tenant-wide limit, else a configured site and a dimension that is
// held per site. Omitting it never needs a choice, so a call written before
// sites keeps working on a platform with several. A private site counts only
// when tenant t owns it: another tenant's private site is as unknown as a name
// that is no site at all, so its name does not leak.
func (e *Execution) quotaSite(t D, dim string, a D) string {
	name := str(a["site"])
	if name == "" {
		return ""
	}
	private := e.P.privateOwnedBy(name, integer(t["n"]))
	if _, ok := e.P.siteNamed(name); !ok && !private {
		names := []string{}
		for _, s := range e.P.Sites() {
			names = append(names, s.Name)
		}
		fail("invalid", "Unknown site "+name+"; the sites are "+strings.Join(names, ", "), D{"sites": names, "recovery": "revise_request"})
	}
	// The lab sites share one quota per tenant; only a private site holds
	// its own (#1406). With one lab site the name is accepted as before.
	if !private && len(e.P.Sites()) > 1 {
		fail("invalid", "The lab sites share one quota per tenant; omit site", D{"site": name, "recovery": "revise_request"})
	}
	if !SiteQuotaDimensions[dim] {
		fail("invalid", "Quota dimension "+dim+" counts once per tenant, over all sites; omit site", D{"dimension": dim, "recovery": "revise_request"})
	}
	return name
}

// limitAt is the limit of a dimension: the tenant's, or the site's when a
// site is named.
func (e *Execution) limitAt(t D, dim, site string) any {
	if site == "" {
		return obj(t["quota"])[dim]
	}
	return e.siteLimits(t, site)[dim]
}

// setSiteLimit overrides one dimension for one site, keeping the row's other
// dimensions. A nil amount drops the override, so the site follows the
// tenant limit again.
func (e *Execution) setSiteLimit(t D, site, dim string, amount any) {
	n := integer(t["n"])
	row := merge(e.S.Get(SiteQuotaKind, siteQuotaID(n, site)))
	if amount == nil {
		delete(row, dim)
	} else {
		row[dim] = amount
	}
	e.S.Put(SiteQuotaKind, siteQuotaID(n, site), n, row)
}

func (e *Execution) validateQuotaLimit(t D, dim string, amount any, increase bool, site string) {
	if _, plugin := e.pluginDims()[dim]; !plugin {
		validateDimension(dim)
	}
	hard := D{"public_ports": 10, "networks": 99, "machines": 100, "ips": 100}
	maximum := num(fallback(hard, dim, 1000000))
	if num(amount) < 0 || num(amount) > maximum {
		fail("invalid", "Quota exceeds the fixed address or resource limit", D{"dimension": dim, "maximum": maximum})
	}
	if current := e.limitAt(t, dim, site); increase && num(amount) <= num(current) {
		fail("invalid", "Request a total limit greater than the current limit", D{"dimension": dim, "current_limit": current})
	}
}

func validateGrantExpiry(value any) {
	if str(value) != "" && !parseExpiry(str(value)).After(time.Now()) {
		fail("invalid", "Expiry must be in the future")
	}
}

// quotaRequestKind is the request flow of a higher quota limit.
var quotaRequestKind = requestKind{
	name: "quota", quotaAfter: true,
	fingerprint: func(a D) D { return pick(a, "dimension", "amount", "reason", "until", "site") },
	check: func(e *Execution, a, t D) D {
		site := e.quotaSite(t, str(a["dimension"]), a)
		e.validateQuotaLimit(t, str(a["dimension"]), a["amount"], true, site)
		validateGrantExpiry(a["until"])
		fields := D{"dimension": a["dimension"], "amount": a["amount"], "until": a["until"]}
		if site != "" {
			fields["site"] = site
		}
		return fields
	},
	planned: func(e *Execution, out, a, t D) {
		out["current_limit"] = e.limitAt(t, str(a["dimension"]), str(a["site"]))
	},
}

func (e *Execution) QuotaRequest(a, w, t D) D { return e.FileRequest(quotaRequestKind, a, w, t) }

func publicRequests(requests []D) []D {
	out := []D{}
	for _, r := range requests {
		// A private site's CSR is long and only #1093's approval reads it;
		// key_sha256 names its key.
		out = append(out, without(r, "idempotency_key", "fingerprint", "csr", "pairing_sha256"))
	}
	return out
}
