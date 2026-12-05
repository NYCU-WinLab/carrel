package carrel

import (
	"fmt"
	"math"
	"strings"
)

// Compact only the MCP presentation. Durable results retain the full accounting
// and allocation identities for retries, diagnostics and detail=full clients.
func memberResponse(tool string, args, result D) D {
	if named("admin_tools", tool) || args["detail"] == "full" || boolean(args["dry_run"]) || !boolean(result["ok"]) {
		return result
	}
	r := clone(result)
	if op, ok := r["operation"]; ok {
		r["operation"] = operationSummary(obj(op))
		if obj(op)["state"] == "succeeded" {
			r = without(r, "quota_before", "quota_after", "dry_run")
			if len(obj(r["delta"])) == 0 {
				delete(r, "delta")
			}
		}
	}
	if ops, ok := r["operations"]; ok {
		out := []D{}
		for _, op := range dicts(ops) {
			out = append(out, operationSummary(op))
		}
		r["operations"] = out
	}
	if tool == "machine_get" || tool == "machine_list" {
		out := []D{}
		for _, m := range dicts(r["machines"]) {
			summary := machineSummary(m)
			if tool == "machine_list" {
				delete(summary, "ssh_config")
				summary["state_source"] = "recorded"
			}
			out = append(out, summary)
		}
		r["machines"] = out
	}
	if tool == "ssh_key_add" || tool == "ssh_key_remove" {
		return without(r, "quota_before", "quota_after", "delta", "dry_run")
	}
	for _, kind := range []string{"ports", "domains", "peers", "networks", "vips"} {
		if values, exists := r[kind]; exists {
			out := []D{}
			for _, g := range dicts(values) {
				out = append(out, grantSummary(kind, g))
			}
			r[kind] = out
		}
	}
	return r
}

func operationSummary(op D) D {
	// Failures, partial cleanup and recovery instructions must stay intact.
	if op["state"] != "succeeded" {
		return op
	}
	r := pick(op, "id", "tool", "state", "done", "next_action", "resource_changes")
	if op["created_at"] != nil && op["updated_at"] != nil {
		r["duration_seconds"] = math.Round((num(op["updated_at"])-num(op["created_at"]))*1000) / 1000
	}
	result := without(obj(op["result"]), "quota_before", "quota_after", "dry_run", "deployment")
	if len(obj(result["delta"])) == 0 {
		delete(result, "delta")
	}
	if m, ok := result["machine"]; ok {
		result["machine"] = machineSummary(obj(m))
		delete(result, "nics") // Named NICs are already included in the machine summary.
	}
	for _, key := range []string{"machines", "updated_machines"} {
		if ms, ok := result[key]; ok {
			out := []D{}
			for _, m := range dicts(ms) {
				out = append(out, machineSummary(m))
			}
			result[key] = out
		}
	}
	if snapshot, ok := result["snapshot"]; ok {
		result["snapshot"] = pick(obj(snapshot), "name", "state", "disk_gb")
		delete(result, "snapshot_storage")
	}
	if port, ok := result["port"]; ok && boolean(obj(port)["own_address"]) {
		// A record of the owner's own address (#1102): its endpoint is theirs.
		result["port"] = pick(obj(port), "id", "machine", "address", "public_port", "port", "proto", "endpoint", "state", "verification", "own_address")
	} else if ok {
		pub := grantSummary("ports", obj(port))
		if op["tool"] == "port_open" {
			pub["endpoint"] = fmt.Sprintf("%s:%d", publicHost, integer(pub["public_port"]))
			pub["verification"] = "routing_configured"
		}
		result["port"] = pub
	}
	if domain, ok := result["domain"]; ok {
		pub := grantSummary("domains", obj(domain))
		if op["tool"] == "domain_add" {
			if pub["sub"] != "*" && !strings.HasPrefix(str(pub["name"]), "*.") && !strings.HasPrefix(str(pub["name"]), "_") {
				pub["url"] = "https://" + str(pub["name"])
			}
			pub["verification"] = "routing_configured"
		}
		result["domain"] = pub
	}
	for singular, plural := range map[string]string{"peer": "peers", "network": "networks", "vip": "vips"} {
		if value, ok := result[singular]; ok {
			result[singular] = grantSummary(plural, obj(value))
		}
	}
	r["result"] = result
	return r
}

func machineSummary(m D) D {
	r := pick(m, "name", "site", "kind", "image", "cpu", "memory_mb", "disk_gb", "data_disk_gb", "state", "power_state", "ssh_ready", "runtime", "reason", "ssh", "ssh_short", "ssh_config", "ssh_short_requires", "ssh_jump", "install", "ip", "access", "network_verification", "resize", "netbox", "public_ip", "ipv6", "lab_ca", "database")
	// A machine from before #182 is shown with the spelling of today.
	r["image"] = imageName(str(m["image"]))
	if len(arr(m["nics"])) > 0 {
		out := []D{}
		for _, nic := range dicts(m["nics"]) {
			out = append(out, pick(nic, "index", "network_name", "mode", "ip", "prefix", "mtu"))
		}
		r["nics"] = out
	}
	if readiness, ok := m["readiness"]; ok {
		r["readiness"] = pick(obj(readiness), "ssh_ready", "initialization_status", "application_status", "reported_at", "failed_step", "freshness", "ssh_status", "ssh_checked_at")
		if len(arr(obj(readiness)["checks"])) > 0 {
			obj(r["readiness"])["checks"] = obj(readiness)["checks"]
		}
	}
	return r
}
