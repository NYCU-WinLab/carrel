package carrel

import (
	"fmt"
	"log/slog"
	"slices"
	"time"
)

// Special ports (PLAN 6.10): a public port outside the tenant's own block,
// such as TCP 25565 for Minecraft. A member files port_request, an admin
// approves it, and the approved port becomes a grant of the tenant that
// port_open with public_port forwards to a machine. A grant that forwards
// nothing is released after grantUnusedDays, like a special domain.

// specialPort is one approved public port.
type specialPort struct {
	GrantedAt int64  `json:"granted_at"`
	ID        string `json:"id"`
	// Machine, VMID and Port name the one target an approval for a private
	// site's machine covers (#1102); a PublicPort of 0 there means a port of
	// the tenant's block.
	Machine string `json:"machine,omitempty"`
	Port    int    `json:"port,omitempty"`
	// Target is the machine's allocation: a later machine with the same
	// name and VMID is another target.
	Target      string  `json:"target,omitempty"`
	Proto       string  `json:"proto"`
	PublicPort  int     `json:"public_port"`
	RequestID   string  `json:"request_id"`
	TenantN     int     `json:"tenant_n"`
	UnusedSince float64 `json:"unused_since,omitempty"`
	VMID        int     `json:"vmid,omitempty"`
}

func (g specialPort) D() D { return decode(string(encoded(g))) }

func (e *Execution) specialPorts(n ...int) []specialPort {
	return rowsOf[specialPort](e.S, "port_grants", n...)
}

// neverGranted reports whether a public port is never granted: well-known
// ports of the site, the tenant blocks (20000 + 10n to 20009 + 10n for n up
// to 254), the client VPN ports of the exit node and the pairing listener
// (8444, #1147) and the private sites' tunnel (31300, PLAN 8.4).
// scripts/node-agent.py keeps the same list.
func neverGranted(port int) bool {
	return slices.Contains([]int{22, 25, 53, 80, 111, 443, 3128, 8006, 8444}, port) ||
		(port >= 20000 && port <= 22549) || (port >= vpnPortBase && port <= vpnPortBase+254) || port == sitePort
}

// vpnPortBase is where the exit node's client VPN ports start (issue #103).
const vpnPortBase = 31000

// checkSpecialPort applies the rules of PLAN 6.10 step 2 to a port.
func (e *Execution) checkSpecialPort(port int, proto, ignore string) {
	if port < 1 || port > 65535 || (proto != "tcp" && proto != "udp") {
		fail("invalid", "Give a port from 1 to 65535 and tcp or udp", D{"recovery": "revise_request"})
	}
	if neverGranted(port) {
		fail("conflict", fmt.Sprintf("Public port %d is never granted", port), D{"recovery": "revise_request"})
	}
	for _, g := range e.specialPorts() {
		if g.PublicPort == port && g.Proto == proto {
			fail("conflict", "This public port is already granted", D{"recovery": "revise_request"})
		}
	}
	for _, r := range e.S.Objects("requests") {
		if r["kind"] == "port" && r["status"] == "pending" && r["id"] != ignore && integer(r["public_port"]) == port && r["proto"] == proto {
			fail("conflict", "A pending request already asks for this public port", D{"recovery": "revise_request"})
		}
	}
}

// portRequestKind is the request flow of a special public port.
var portRequestKind = requestKind{
	name: "port", noun: "port", quotaAfter: true,
	fingerprint: func(a D) D {
		f := D{"public_port": integer(a["public_port"]), "proto": str(fallback(a, "proto", "tcp")), "reason": a["reason"]}
		if a["machine"] != nil || a["port"] != nil {
			// A private site's target (#1102); absent, the old fingerprint holds.
			f["machine"], f["port"] = a["machine"], integer(a["port"])
		}
		return f
	},
	check: func(e *Execution, a, t D) D {
		port, proto := integer(a["public_port"]), str(fallback(a, "proto", "tcp"))
		if a["machine"] != nil || a["port"] != nil {
			return e.checkEntryRequest(a, t, port, proto, "")
		}
		if a["public_port"] == nil {
			fail("invalid", "Give public_port, or machine and port for a private site's machine", D{"recovery": "revise_request"})
		}
		e.checkSpecialPort(port, proto, "")
		return D{"public_port": port, "proto": proto}
	},
}

// PortRequest files a request for a special public port.
func (e *Execution) PortRequest(a, w, t D) D { return e.FileRequest(portRequestKind, a, w, t) }

// approvePort decides a port request; the rules are checked again.
func (e *Execution) approvePort(tool string, a, w, r, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	entry := r["vmid"] != nil
	if tool == "request_approve" {
		// No public port on a site without a public address (#1252); a
		// rejection stays open.
		e.P.requireNamed("public_entry")
		if entry {
			// The machine must still be the one asked for, on a private site.
			m := e.Machine(t, r["machine"])
			if integer(m["vmid"]) != integer(r["vmid"]) || str(m["allocation_id"]) != str(r["target"]) {
				fail("conflict", "The machine of this request is gone", D{"recovery": "revise_request"})
			}
			args := D{"machine": r["machine"], "port": r["port"]}
			if integer(r["public_port"]) != 0 {
				args["public_port"] = r["public_port"]
			}
			e.checkEntryRequest(args, t, integer(r["public_port"]), str(r["proto"]), str(r["id"]))
		} else {
			e.checkSpecialPort(integer(r["public_port"]), str(r["proto"]), str(r["id"]))
		}
	}
	g := specialPort{ID: randomID()[:16], TenantN: n, PublicPort: integer(r["public_port"]), Proto: str(r["proto"]), RequestID: str(r["id"]), GrantedAt: time.Now().Unix(), UnusedSince: now()}
	if entry {
		g.Machine, g.VMID, g.Port, g.Target = str(r["machine"]), integer(r["vmid"]), integer(r["port"]), str(r["target"])
	}
	e.decideRequest(tool, dry, w, r, func(tx *Execution) {
		tx.Put("port_grants", g.ID, n, g)
		r["grant"] = g.ID
	})
	return D{"request": without(r, "idempotency_key", "fingerprint"), "dry_run": dry, "quota_after": e.Quota(t, "")}
}

// specialPortFor finds the tenant's grant of a public port and proto.
func (e *Execution) specialPortFor(n, port int, proto string) specialPort {
	for _, g := range e.specialPorts(n) {
		if g.PublicPort == port && g.Proto == proto {
			if g.VMID != 0 {
				fail("conflict", "This public port was approved for "+g.Machine+" only", D{"recovery": "revise_request"})
			}
			return g
		}
	}
	fail("not_found", "No special port grant of this tenant covers this public port and protocol; file port_request first", D{"recovery": "resolve_prerequisite"})
	return specialPort{}
}

// publicSpecialPorts is the tenant's port grants as port_list shows them.
func (e *Execution) publicSpecialPorts(n int) []D {
	out := []D{}
	for _, g := range e.specialPorts(n) {
		p := D{"public_port": g.PublicPort, "proto": g.Proto, "state": "in_use"}
		if g.VMID != 0 {
			p["machine"], p["port"] = g.Machine, g.Port
		}
		if g.UnusedSince != 0 {
			p["state"] = "unused"
			p["release_at"] = time.Unix(int64(g.UnusedSince)+grantUnusedDays*86400, 0).UTC().Format(time.RFC3339)
		}
		out = append(out, p)
	}
	return out
}

// MaintainSpecialPorts marks port grants used or unused and releases those
// unused for grantUnusedDays.
func (e *Execution) MaintainSpecialPorts() {
	e.P.writer.Lock()
	defer e.P.writer.Unlock()
	for _, g := range e.specialPorts() {
		used := find(e.S.Objects("ports", g.TenantN), func(p D) bool {
			if g.VMID != 0 {
				return p["state"] != "deleting" && integer(p["vmid"]) == g.VMID && integer(p["port"]) == g.Port && p["proto"] == g.Proto &&
					(g.PublicPort == 0 || integer(p["public_port"]) == g.PublicPort)
			}
			return p["state"] != "deleting" && integer(p["public_port"]) == g.PublicPort && p["proto"] == g.Proto
		}) != nil
		switch {
		case used && g.UnusedSince != 0:
			g.UnusedSince = 0
			e.S.Put("port_grants", g.ID, g.TenantN, g.D())
		case !used && g.UnusedSince == 0:
			g.UnusedSince = now()
			e.S.Put("port_grants", g.ID, g.TenantN, g.D())
		case !used && now()-g.UnusedSince > grantUnusedDays*86400:
			e.Transaction(func(tx *Execution) {
				tx.S.Remove("port_grants", g.ID)
				if r := tx.S.Get("requests", g.RequestID); r != nil {
					r["status"] = "released"
					r["released_at"] = time.Now().Unix()
					tx.S.Put("requests", g.RequestID, g.TenantN, r)
				}
			})
			e.S.Log("system", g.TenantN, "port_grant_released", D{"grant": g.ID, "public_port": g.PublicPort, "proto": g.Proto}, "ok")
			slog.Info("port_grant_released", "grant", g.ID, "public_port", g.PublicPort)
		}
	}
}

// checkEntryRequest checks a request for a lab port to a private site's
// machine (#1102): the machine is the tenant's and on a private site, the
// target is not approved or asked for already, and a named public port
// follows the special port rules. 0 asks for a port of the tenant's block.
func (e *Execution) checkEntryRequest(a, t D, public int, proto, ignore string) D {
	if a["machine"] == nil || a["port"] == nil {
		fail("invalid", "Give both machine and port", D{"recovery": "revise_request"})
	}
	m := e.Machine(t, a["machine"])
	if e.P.siteOf(m).Kind != siteKindPrivate {
		fail("invalid", "machine and port are for a private site's machine; a lab machine opens its ports with port_open", D{"recovery": "revise_request"})
	}
	port, vmid := integer(a["port"]), integer(m["vmid"])
	if port < 1 || port > 65535 || (proto != "tcp" && proto != "udp") {
		fail("invalid", "Give a port from 1 to 65535 and tcp or udp", D{"recovery": "revise_request"})
	}
	if a["public_port"] != nil {
		e.checkSpecialPort(public, proto, ignore)
	}
	for _, g := range e.specialPorts(integer(t["n"])) {
		if g.VMID == vmid && g.Target == str(m["allocation_id"]) && g.Port == port && g.Proto == proto && g.PublicPort == public {
			fail("conflict", "This target is already approved", D{"recovery": "revise_request"})
		}
	}
	for _, r := range e.S.Objects("requests") {
		if r["kind"] == "port" && r["status"] == "pending" && r["id"] != ignore && integer(r["vmid"]) == vmid && integer(r["port"]) == port && r["proto"] == proto && integer(r["public_port"]) == public {
			fail("conflict", "A pending request already asks for this target", D{"recovery": "revise_request"})
		}
	}
	return D{"public_port": public, "proto": proto, "machine": m["name"], "vmid": vmid, "target": m["allocation_id"], "port": port, "site": e.P.siteOf(m).Name}
}
