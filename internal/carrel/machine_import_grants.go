package carrel

import (
	"fmt"
	"log/slog"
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
		// One grant per name, whatever its kind, as request_approve allows.
		key := "domain " + str(fields["name"])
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
	if len(ports) > 0 {
		e.P.requireNamed("public_entry")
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

// grantImport writes the grants and their approved requests, in the
// caller's transaction with the machine. A name stays held for the import:
// maintenance writes no record for it until the guest is on the target.
func (e *Execution) grantImport(gs []importGrant, w, t D, why string) []D {
	n, at := integer(t["n"]), time.Now().Unix()
	out := []D{}
	for _, g := range gs {
		r := merge(D{"id": randomID()[:16], "tenant_n": n, "kind": g.kind, "status": "approved", "reason": why, "actor": w["sub"], "decided_by": w["sub"], "created_at": at}, g.fields)
		if g.kind == "domain" {
			dg := domainGrant{ID: randomID()[:16], TenantN: n, Kind: str(r["domain_kind"]), Name: str(r["name"]), RequestID: str(r["id"]), Adopt: g.adopt, GrantedAt: at, UnusedSince: now(), Importing: str(e.Op["id"])}
			if zone := str(r["zone"]); zone != specialZone {
				dg.Zone = zone
			}
			e.Put("domain_grants", dg.ID, n, dg)
			r["grant"] = dg.ID
			out = append(out, D{"kind": "domain", "name": dg.Name, "domain_kind": dg.Kind, "adopt": dg.Adopt, "grant": dg.ID, "request": r["id"]})
		} else {
			sp := specialPort{ID: randomID()[:16], TenantN: n, PublicPort: integer(r["public_port"]), Proto: str(r["proto"]), RequestID: str(r["id"]), GrantedAt: at, UnusedSince: now()}
			e.Put("port_grants", sp.ID, n, sp)
			r["grant"] = sp.ID
			out = append(out, D{"kind": "port", "public_port": sp.PublicPort, "proto": sp.Proto, "grant": sp.ID, "request": r["id"]})
		}
		e.Put("requests", r["id"], n, r)
	}
	return out
}

// releaseImportGrants gives back the grants an import wrote, when the import
// failed before the source was changed and its machine record is removed.
// One the tenant already used meanwhile (a name published, a port open on
// another machine) stays theirs, as any grant in use does (#898 review).
func (e *Execution) releaseImportGrants(job D) {
	why := "machine_import failed before the source was changed"
	for _, g := range dicts(job["grants"]) {
		id := str(g["grant"])
		if g["kind"] == "domain" {
			if dg, ok := rowOf[domainGrant](e.S, "domain_grants", id); ok && dg.Importing != "" && len(e.grantDomains(dg)) == 0 {
				if err := attempt(func() { e.releaseGrant(dg, why) }); err != nil {
					slog.Warn("import_grant_release_failed", "grant", id, "error", describe(err))
				}
			}
			continue
		}
		sp, ok := rowOf[specialPort](e.S, "port_grants", id)
		if !ok || e.specialPortInUse(sp) {
			continue
		}
		e.Transaction(func(tx *Execution) {
			tx.S.Remove("port_grants", sp.ID)
			if r := tx.S.Get("requests", sp.RequestID); r != nil {
				r["status"], r["released_at"] = "released", time.Now().Unix()
				tx.S.Put("requests", sp.RequestID, sp.TenantN, r)
			}
		})
		e.S.Log("system", sp.TenantN, "port_grant_released", D{"grant": sp.ID, "public_port": sp.PublicPort, "proto": sp.Proto, "reason": why}, "ok")
	}
}

// settleImportGrants ends the hold on the import's names once the guest runs
// on the target, so maintenance may write their records.
func (e *Execution) settleImportGrants(job D) {
	for _, g := range dicts(job["grants"]) {
		if dg, ok := rowOf[domainGrant](e.S, "domain_grants", str(g["grant"])); ok && dg.Importing != "" {
			dg.Importing = ""
			e.Put("domain_grants", dg.ID, dg.TenantN, dg)
		}
	}
}

// specialPortInUse says whether a port of the tenant forwards on the grant's
// public port.
func (e *Execution) specialPortInUse(sp specialPort) bool {
	for _, p := range e.ports(sp.TenantN) {
		if p.Special && p.PublicPort == sp.PublicPort && p.Proto == sp.Proto {
			return true
		}
	}
	return false
}
