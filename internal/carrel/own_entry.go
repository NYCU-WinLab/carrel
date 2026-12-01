package carrel

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// A private site's owner may open a machine to the internet on their own
// address, at their own router (PLAN 8.4, #1102). carrel does nothing on
// either site for it and asks no one: it only records the entry, so the
// owner, an agent and port_list know how the machine is reached. The lab's
// addresses and names are refused, as those go through approval.

// ownEntry is such a record. Its ID starts with "own-", which no lab port
// ID (n-public-proto) does.
type ownEntry struct {
	Address    string `json:"address"`
	CreatedAt  int64  `json:"created_at"`
	ID         string `json:"id"`
	Port       int    `json:"port"`
	Proto      string `json:"proto"`
	PublicPort int    `json:"public_port"`
	TenantN    int    `json:"tenant_n"`
	VMID       int    `json:"vmid"`
}

const ownEntryKind = "own_entries"

// ownEntryLimit bounds the records one tenant keeps on its own addresses.
const ownEntryLimit = 64

var hostnamePattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func (e *Execution) ownEntries(n int) []ownEntry { return rowsOf[ownEntry](e.S, ownEntryKind, n) }

// ownEntryOpen records an entry on the owner's own address.
func (e *Execution) ownEntryOpen(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	if a["vip"] != nil || a["machine"] == nil || a["public_port"] == nil {
		fail("invalid", "Give machine, port, proto and the public_port your router forwards with address", D{"recovery": "revise_request"})
	}
	m := e.Machine(t, a["machine"])
	if e.P.siteOf(m).Kind != siteKindPrivate {
		fail("invalid", "address is for a machine on your private site; a lab machine's port is on the lab's address", D{"recovery": "revise_request"})
	}
	address := e.checkOwnAddress(str(a["address"]))
	port, public, proto := integer(a["port"]), integer(a["public_port"]), str(a["proto"])
	if port < 1 || port > 65535 || public < 1 || public > 65535 || (proto != "tcp" && proto != "udp") {
		fail("invalid", "Give ports from 1 to 65535 and tcp or udp", D{"recovery": "revise_request"})
	}
	vmid := integer(m["vmid"])
	entry := ownEntry{ID: fmt.Sprintf("own-%d-%d-%s", vmid, public, proto), TenantN: n, VMID: vmid, Address: address, PublicPort: public, Port: port, Proto: proto, CreatedAt: time.Now().Unix()}
	for _, x := range e.ownEntries(n) {
		if x.ID == entry.ID {
			if x.Address != address || x.Port != port {
				fail("conflict", "This machine already records another target on this public port; close it with port_close first", D{"recovery": "resolve_prerequisite"})
			}
			return D{"port": e.publicOwnEntry(x, n), "quota_after": e.Quota(t, "")}
		}
	}
	if len(e.ownEntries(n)) >= ownEntryLimit {
		fail("quota_exceeded", fmt.Sprintf("At most %d records on your own addresses; close one with port_close first", ownEntryLimit), D{"recovery": "resolve_prerequisite"})
	}
	if !dry {
		e.Put(ownEntryKind, entry.ID, n, entry)
	}
	out := e.publicOwnEntry(entry, n)
	if dry {
		out["state"] = "planned"
	}
	return D{"port": out, "dry_run": dry, "quota_after": e.Quota(t, "")}
}

// ownEntryClose removes a record, when id names one.
func (e *Execution) ownEntryClose(a, t D) (D, bool) {
	n := integer(t["n"])
	for _, x := range e.ownEntries(n) {
		if x.ID == str(a["id"]) {
			if !boolean(a["dry_run"]) {
				e.S.Remove(ownEntryKind, x.ID)
			}
			out := e.publicOwnEntry(x, n)
			out["state"] = "deleted"
			return D{"port": out, "dry_run": boolean(a["dry_run"]), "quota_after": e.Quota(t, "")}, true
		}
	}
	return nil, false
}

// checkOwnAddress returns the owner's address in its plain form: a public
// IP or a host name, never one of the lab's.
func (e *Execution) checkOwnAddress(raw string) string {
	refuse := func() {
		fail("invalid", "address is your own public IP or host name; the lab's addresses and names take port_request or domain_request", D{"recovery": "revise_request"})
	}
	if ip, err := netip.ParseAddr(raw); err == nil {
		ip = ip.Unmap()
		if !publicAddr(ip) {
			refuse()
		}
		for _, s := range e.P.configSites() {
			if lab, err := netip.ParseAddr(s.PublicAddress); err == nil && lab == ip {
				refuse()
			}
		}
		if e.inPublicPool(ip) {
			refuse()
		}
		return ip.String()
	}
	name := strings.ToLower(strings.TrimSuffix(raw, "."))
	if !hostnamePattern.MatchString(name) || len(name) > 253 {
		refuse()
	}
	zones := []string{specialZone}
	for _, z := range e.zones() {
		zones = append(zones, z.Name)
	}
	for _, z := range zones {
		if z != "" && (name == z || strings.HasSuffix(name, "."+z)) {
			refuse()
		}
	}
	return name
}

// inPublicPool says whether ip lies in a range NetBox assigns to carrel, whole
// ranges, so held and free addresses are both the lab's.
func (e *Execution) inPublicPool(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	for _, r := range dicts(obj(e.S.SiteGet("public_pool", "netbox"))["ranges"]) {
		start, err1 := netip.ParsePrefix(str(r["start"]))
		end, err2 := netip.ParsePrefix(str(r["end"]))
		if err1 == nil && err2 == nil && start.Addr().Is4() && end.Addr().Is4() && start.Addr().Compare(ip) <= 0 && ip.Compare(end.Addr()) <= 0 {
			return true
		}
	}
	return false
}

// publicOwnEntry is a record as port_list shows it.
func (e *Execution) publicOwnEntry(x ownEntry, n int) D {
	out := D{"id": x.ID, "address": x.Address, "public_port": x.PublicPort, "port": x.Port, "proto": x.Proto, "own_address": true,
		"endpoint": fmt.Sprintf("%s:%d", x.Address, x.PublicPort), "verification": "not_checked"}
	if strings.Contains(x.Address, ":") {
		out["endpoint"] = fmt.Sprintf("[%s]:%d", x.Address, x.PublicPort)
	}
	for _, m := range e.S.Objects("machines", n) {
		if integer(m["vmid"]) == x.VMID {
			out["machine"] = m["name"]
		}
	}
	return out
}

// publicOwnEntries are the tenant's records, for port_list.
func (e *Execution) publicOwnEntries(n int) []D {
	out := []D{}
	for _, x := range e.ownEntries(n) {
		out = append(out, e.publicOwnEntry(x, n))
	}
	return out
}
