package carrel

import (
	"slices"
	"time"
)

const GiB = 1024 * 1024 * 1024
const MiB = 1024 * 1024

// Disk watermarks: the share of a node's guest storage that holds data.
// Above the ceiling nothing on the node may grow; the other two report.
const (
	diskWarning  = 0.7
	diskCeiling  = 0.8
	diskCritical = 0.85
)

// watermarks, from the emptiest to the fullest.
var watermarks = []string{"ok", "warning", "blocked", "critical"}

// watermark names how full a node's guest storage is.
func watermark(used, total float64) string {
	switch {
	case used > total*diskCritical:
		return "critical"
	case used > total*diskCeiling:
		return "blocked"
	case used > total*diskWarning:
		return "warning"
	}
	return "ok"
}

// memoryReserve is the RAM admission keeps back for the node itself. A lab
// node keeps 8 GiB. A private site's host belongs to its owner and is often
// small, so it keeps a quarter of its RAM, at least 1 GiB and at most 8 GiB
// (#1200).
func memoryReserve(total float64, private bool) (float64, string) {
	if !private {
		return 8 * GiB, "fixed_8_gib"
	}
	return min(8*GiB, max(1*GiB, total*0.25)), "private_site_quarter_of_ram_1_to_8_gib"
}

// diskHold is an object that may hold up to DiskGB of its node's storage: a
// snapshot, or a plugin object of a disk kind.
type diskHold struct {
	DiskGB int
	State  string
	// VMID and Name say which snapshot of which machine a record is.
	VMID int
	Name string
}

func summarize(inventory D, reservations []D, snapshots []diskHold, at time.Time, private bool) D {
	status, storage := obj(inventory["status"]), obj(inventory["storage"])
	byID := map[int]D{}
	cpu, memory := 0.0, 0.0
	for _, g := range dicts(inventory["resources"]) {
		if (g["type"] != "qemu" && g["type"] != "lxc") || boolean(g["template"]) || num(g["template"]) == 1 {
			continue
		}
		if inventory["node"] != nil && g["node"] != inventory["node"] {
			continue
		}
		byID[integer(g["vmid"])] = g
		if g["status"] == "running" {
			cpu += num(g["maxcpu"])
			memory += num(g["maxmem"])
		}
	}
	disk := num(inventory["disk_committed_bytes"])
	for _, m := range reservations {
		g := byID[integer(m["vmid"])]
		running := D{}
		if g["status"] == "running" {
			running = g
		}
		cpu += max(0, num(m["cpu"])-num(running["maxcpu"]))
		memory += max(0, num(m["memory_mb"])*MiB-num(running["maxmem"]))
		disk += max(0, num(m["disk_gb"])*GiB-num(g["maxdisk"]))
	}
	info := obj(status["cpuinfo"])
	mem := obj(status["memory"])
	totalMem, totalDisk, usedDisk := num(mem["total"]), num(storage["total"]), num(storage["used"])
	declared := 0.0
	for _, s := range snapshots {
		declared += float64(s.DiskGB) * GiB
	}
	// Snapshots count like thin disks: at what they hold now. The node
	// measures it, and its storage use already includes it. A node that
	// does not report it counts every snapshot at the full size of its disk.
	held, accounting, headroom := declared, "declared", totalDisk*diskCeiling-usedDisk-declared
	if v := inventory["snapshot_bytes"]; v != nil {
		held, accounting, headroom = num(v), "held", totalDisk*diskCeiling-usedDisk
		// A snapshot being taken holds nothing yet, but its disk is claimed:
		// a second request must see the headroom the first one used.
		for _, s := range snapshots {
			if s.State == "creating" {
				headroom -= float64(s.DiskGB) * GiB
			}
		}
	}
	disk += held
	// A thin pool does not list its snapshot LVs as volumes: one Carrel has
	// no record of counts at its declared size, once. A recorded one is
	// already in held. The pool's usage includes all of them, so headroom
	// needs no change (#1026).
	untracked := 0.0
	for _, s := range dicts(inventory["thin_snapshots"]) {
		if !slices.ContainsFunc(snapshots, func(h diskHold) bool { return h.VMID == integer(s["vmid"]) && h.Name == str(s["name"]) }) {
			untracked += num(s["bytes"])
		}
	}
	disk += untracked
	cpuLimit := num(info["cpus"]) * 4
	reserve, basis := memoryReserve(totalMem, private)
	memLimit := max(0, (totalMem-reserve)*0.9)
	diskLimit := totalDisk * 1.5
	level := watermark(usedDisk, totalDisk)
	// A thin pool whose metadata is full stops every write, however much
	// data space is left (#993): the fuller of the two decides.
	metadata := inventory["thin_metadata_fraction"]
	if metadata != nil && slices.Index(watermarks, watermark(num(metadata), 1)) > slices.Index(watermarks, level) {
		level = watermark(num(metadata), 1)
	}
	blocked := level == "blocked" || level == "critical"
	diskRemaining := max(0, diskLimit-disk) / GiB
	if blocked {
		diskRemaining = 0
	}
	var cores, usedMem, freeMem any
	if num(info["cores"]) > 0 {
		cores = num(info["cores"]) * num(fallback(info, "sockets", 1))
	}
	if mem["used"] != nil {
		usedMem = num(mem["used"]) / GiB
		freeMem = (totalMem - num(mem["used"])) / GiB
	}
	physicalDisk := D{"storage": storageID(inventory), "total": totalDisk / GiB, "used": usedDisk / GiB, "free": (totalDisk - usedDisk) / GiB, "snapshot_gib": held / GiB, "snapshot_declared_gib": declared / GiB}
	if inventory["thin_snapshots"] != nil {
		physicalDisk["snapshot_untracked_gib"] = untracked / GiB
	}
	if metadata != nil {
		// An unreadable reading blocks growth as a full pool does, but is
		// reported as unreadable rather than as a full pool (#1028).
		if inventory["thin_metadata_readable"] == false {
			physicalDisk["thin_metadata_readable"] = false
		} else {
			physicalDisk["thin_metadata_used"] = num(metadata)
			physicalDisk["thin_metadata_readable"] = true
		}
	}
	return D{"checked_at": at.UTC().Format(time.RFC3339Nano), "scope": scope(inventory), "units": D{"memory": "GiB", "disk": "GiB", "cpu_utilization": "fraction"}, "physical": D{"cpu": D{"logical_cpus": info["cpus"], "cores": cores, "utilization": status["cpu"]}, "memory": D{"total": totalMem / GiB, "used": usedMem, "free": freeMem}, "disk": physicalDisk}, "allocatable": D{"vcpu": D{"limit": cpuLimit, "committed": cpu, "remaining": max(0, cpuLimit-cpu)}, "memory_gib": D{"limit": memLimit / GiB, "committed": memory / GiB, "remaining": max(0, memLimit-memory) / GiB}, "disk_gib": D{"limit": diskLimit / GiB, "committed": disk / GiB, "remaining": diskRemaining}}, "policy": D{"cpu_overcommit": 4, "memory_reserve_gib": reserve / GiB, "memory_reserve_basis": basis, "memory_fraction": 0.9, "disk_overcommit": 1.5, "disk_usage_warning": diskWarning, "disk_usage_ceiling": diskCeiling, "disk_usage_critical": diskCritical, "storage_watermark": level, "snapshot_accounting": accounting, "snapshot_headroom_gib": max(0, headroom) / GiB, "storage_admission_blocked": blocked, "disk_accounting": "all_guest_storage_volumes", "cpu_memory_accounting": "running unmanaged guests plus all allocated Carrel machines (including stopped)", "tenant_quotas_apply_separately": true, "stopped_machines_retain_capacity": true, "cpu_is_shared": true, "quota_is_a_ceiling_not_a_capacity_reservation": true, "reserves_capacity": false}, "gpu": D{"allocation_supported": false, "inventory": "unknown"}}
}

// Capacity sums the given sites, or every site when none is given.
func (e *Execution) Capacity(proposed D, cached bool, sites ...site) D {
	if len(sites) == 0 {
		sites = e.P.Sites()
	}
	nodes, unavailable := []D{}, 0
	for _, s := range sites {
		n, u := e.nodeCapacities(s, proposed, cached)
		nodes, unavailable = append(nodes, n...), unavailable+u
	}
	c := combine(nodes)
	if unavailable > 0 {
		c = merge(c, D{"unavailable_nodes": unavailable})
	}
	return c
}

// Admission checks one node of a site: the node of the machine that grows. New
// machines get their node from Place first.
func (e *Execution) Admission(s site, node nodeRef, cpu, memory, disk float64, proposed D, snapshot bool) D {
	if !s.has(node.Name) {
		fail("backend_unavailable", "The machine's node is not in its site", D{"recovery": "retry_infrastructure"})
	}
	admission, _ := e.admitOn(node, cpu, memory, disk, proposed, snapshot)
	return admission
}

// scope names the node a summary covers.
func scope(inventory D) string {
	return str(inventory["node"]) + "; shared with infrastructure and other tenants"
}

// storageID names the node's guest storage.
func storageID(inventory D) string { return str(inventory["storage_id"]) }
