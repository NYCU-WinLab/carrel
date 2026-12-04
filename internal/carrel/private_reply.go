package carrel

import (
	"errors"
	"log/slog"
	"math"
	"strconv"
	"strings"
)

// The bounds on what an agent says of itself (#1097).
const (
	maxAgentRelease      = 64
	maxAgentCapabilities = 16
	// maxCloudInitFile bounds one cloud_init file kept from a site's reply (#1212).
	maxCloudInitFile = 64 << 10
)

// maxReportedNumber bounds every number a private site reports: larger
// than any byte count a host has, small enough to convert to int64.
const maxReportedNumber = 1e18

// privateVMIDs are the VMIDs of the machines carrel placed on a private
// site's node, the node named by its target.
func (p *Platform) privateVMIDs(target string) map[int]bool {
	out := map[int]bool{}
	for _, m := range p.Store.Objects("machines") {
		if str(m["node"]) == target {
			out[integer(m["vmid"])] = true
		}
	}
	return out
}

// checkPrivateReply treats a private site's reply as untrusted (PLAN 8.4,
// #1097). Its owner runs the node, so a reply may name only the VMIDs
// carrel placed there, and every number must be finite and bounded. An
// inventory keeps only those guests, and its capacity, which admits
// machines on that site alone, must not be negative. A reply that breaks a
// rule fails the call as a bad node answer, never a panic.
func checkPrivateReply(request D, reply any, own map[int]bool) (any, error) {
	if id := obj(request["machine"])["vmid"]; id != nil {
		own = mergeVMIDs(own, integer(id))
	}
	if why := badReport(reply, own, ""); why != "" {
		slog.Warn("private_reply_rejected", "op", str(request["op"]), "reason", why)
		return nil, Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "message": "The private site's node gave an answer carrel does not accept", "recovery": "retry_infrastructure"}}}
	}
	if request["op"] != "inventory" {
		return reply, nil
	}
	inv := obj(reply)
	guests := []any{}
	for _, g := range dicts(inv["resources"]) {
		if own[integer(g["vmid"])] {
			guests = append(guests, g)
		}
	}
	inv["resources"] = guests
	return inv, nil
}

func mergeVMIDs(own map[int]bool, id int) map[int]bool {
	out := map[int]bool{id: true}
	for k := range own {
		out[k] = true
	}
	return out
}

// badReport walks a reply and names the first rule it breaks, or "".
// Inside an inventory's resources a foreign VMID is dropped, not refused.
func badReport(v any, own map[int]bool, key string) string {
	if s, ok := v.(string); ok {
		if (key == "user" || key == "network" || key == "meta") && len(s) > maxCloudInitFile {
			return "cloud_init file too long: " + key
		}
		// num and integer read a numeric string as its number only under
		// these keys, so only there it gets the same checks; any other
		// string (a machine named "nan" or "inf") is left alone.
		if !numericKey(key) {
			return ""
		}
		n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if errors.Is(err, strconv.ErrRange) {
			return "number out of range: " + key
		}
		if err != nil {
			return "not a number: " + key
		}
		v = n
	}
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Abs(x) > maxReportedNumber {
			return "number out of range: " + key
		}
		if x < 0 && capacityKeys[key] {
			return "negative capacity: " + key
		}
		if key == "vmid" && (x != math.Trunc(x) || !own[int(x)]) {
			return "foreign vmid"
		}
	case map[string]any:
		for k, item := range x {
			if k == "resources" {
				for _, g := range arr(item) {
					if why := badReport(without(obj(g), "vmid"), own, k); why != "" {
						return why
					}
				}
				continue
			}
			if why := badReport(item, own, k); why != "" {
				return why
			}
		}
	case []any:
		for _, item := range x {
			if why := badReport(item, own, key); why != "" {
				return why
			}
		}
	}
	return ""
}

// capacityKeys are the inventory numbers admission adds up.
var capacityKeys = map[string]bool{"cpus": true, "cores": true, "sockets": true, "total": true, "used": true,
	"maxcpu": true, "maxmem": true, "maxdisk": true, "disk_committed_bytes": true, "free": true, "avail": true}

// numericKey reports whether num reads a string under key as a number.
func numericKey(key string) bool {
	switch key {
	case "vmid", "snapshot_bytes", "thin_metadata_fraction", "bytes":
		return true
	}
	return capacityKeys[key]
}
