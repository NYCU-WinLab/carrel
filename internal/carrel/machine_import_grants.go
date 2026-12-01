package carrel

import (
	"fmt"
	"time"
)

// Grants in the same machine_import call (PLAN 10.6, #898): an admin attaches
// the guest's existing names and public ports, which become approved special
// domains and ports of the tenant, as request_approve would make them. A
// name that already has records in the zone needs adopt: true, as an
// approval does. Each grant leaves an approved request in the tenant's
// history, so request_list shows where it came from.

// maxImportGrants bounds the names and the ports of one import.
const maxImportGrants = 10

// importGrant is one checked grant: its request fields, ready to write.
type importGrant struct {
	kind   string
	fields D
	adopt  bool
}

// importGrants checks the grants argument against the tenant now; the
// confirmed import checks it again. It returns the grants and what dry_run
// shows of them.
func (e *Execution) importGrants(a, t D) ([]importGrant, []D) {
	in := obj(a["grants"])
	domains, ports := dicts(in["domains"]), dicts(in["ports"])
	if len(domains) > maxImportGrants || len(ports) > maxImportGrants {
		fail("invalid", fmt.Sprintf("An import grants at most %d names and %d ports", maxImportGrants, maxImportGrants), D{"recovery": "revise_request"})
	}
	if len(domains) > 0 {
		e.P.requireNamed("domains")
	}
	out, shown, seen := []importGrant{}, []D{}, map[string]bool{}
	for _, d := range domains {
		fields := domainRequestKind.check(e, D{"name": d["name"], "kind": fallback(d, "kind", "exact")}, t)
		key := "domain " + str(fields["domain_kind"]) + " " + str(fields["name"])
		if seen[key] {
			fail("invalid", "A name is listed twice in grants", D{"name": fields["name"], "recovery": "revise_request"})
		}
		seen[key] = true
		existing := boolean(fields["existing_record"])
		if existing && !boolean(d["adopt"]) {
			fail("conflict", "The name already has records in the zone; give adopt: true to take it over", D{"name": fields["name"], "recovery": "revise_request"})
		}
		out = append(out, importGrant{kind: "domain", fields: without(fields, "existing_record"), adopt: boolean(d["adopt"])})
		shown = append(shown, D{"kind": "domain", "name": fields["name"], "domain_kind": fields["domain_kind"], "adopt": boolean(d["adopt"]), "existing_record": existing})
	}
	for _, p := range ports {
		fields := portRequestKind.check(e, D{"public_port": p["public_port"], "proto": fallback(p, "proto", "tcp")}, t)
		key := fmt.Sprintf("port %v %v", fields["public_port"], fields["proto"])
		if seen[key] {
			fail("invalid", "A port is listed twice in grants", D{"public_port": fields["public_port"], "recovery": "revise_request"})
		}
		seen[key] = true
		out = append(out, importGrant{kind: "port", fields: fields})
		shown = append(shown, D{"kind": "port", "public_port": fields["public_port"], "proto": fields["proto"]})
	}
	return out, shown
}

// grantImport writes the grants and their approved requests in one
// transaction: all of them or none.
func (e *Execution) grantImport(gs []importGrant, w, t D, why string) []D {
	n, at := integer(t["n"]), time.Now().Unix()
	out := []D{}
	e.Transaction(func(tx *Execution) {
		for _, g := range gs {
			r := merge(D{"id": randomID()[:16], "tenant_n": n, "kind": g.kind, "status": "approved", "reason": why, "actor": w["sub"], "decided_by": w["sub"], "created_at": at}, g.fields)
			if g.kind == "domain" {
				dg := domainGrant{ID: randomID()[:16], TenantN: n, Kind: str(r["domain_kind"]), Name: str(r["name"]), RequestID: str(r["id"]), Adopt: g.adopt, GrantedAt: at, UnusedSince: now()}
				if zone := str(r["zone"]); zone != specialZone {
					dg.Zone = zone
				}
				tx.Put("domain_grants", dg.ID, n, dg)
				r["grant"] = dg.ID
				out = append(out, D{"kind": "domain", "name": dg.Name, "domain_kind": dg.Kind, "adopt": dg.Adopt, "grant": dg.ID, "request": r["id"]})
			} else {
				sp := specialPort{ID: randomID()[:16], TenantN: n, PublicPort: integer(r["public_port"]), Proto: str(r["proto"]), RequestID: str(r["id"]), GrantedAt: at, UnusedSince: now()}
				tx.Put("port_grants", sp.ID, n, sp)
				r["grant"] = sp.ID
				out = append(out, D{"kind": "port", "public_port": sp.PublicPort, "proto": sp.Proto, "grant": sp.ID, "request": r["id"]})
			}
			tx.Put("requests", r["id"], n, r)
		}
	})
	return out
}
