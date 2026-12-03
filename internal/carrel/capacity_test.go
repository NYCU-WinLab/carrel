package carrel

import (
	"context"
	"math"
	"testing"
	"time"
)

func TestCapacityCountsSnapshotsAtWhatTheyHold(t *testing.T) {
	snapshots := []diskHold{{DiskGB: 80}, {DiskGB: 80}}
	summary := func(inventory D) (disk, policy, committed D) {
		c := summarize(inventory, nil, snapshots, time.Now(), false)
		return obj(obj(c["physical"])["disk"]), obj(c["policy"]), obj(obj(c["allocatable"])["disk_gib"])
	}
	// baseInventory: a 1500 GiB pool with 10 GiB used and 20 GiB of volumes.
	held := baseInventory()
	held["snapshot_bytes"] = 3 * GiB
	disk, policy, committed := summary(held)
	if num(committed["committed"]) != 23 || num(disk["snapshot_gib"]) != 3 || num(disk["snapshot_declared_gib"]) != 160 {
		t.Fatal(disk, committed)
	}
	// The pool's used space already includes what snapshots hold.
	if policy["snapshot_accounting"] != "held" || num(policy["snapshot_headroom_gib"]) != 1500*0.8-10 {
		t.Fatal(policy)
	}

	// Measured as nothing is still a measurement.
	held["snapshot_bytes"] = 0
	if _, policy, committed := summary(held); num(committed["committed"]) != 20 || policy["snapshot_accounting"] != "held" {
		t.Fatal(policy, committed)
	}

	// A node that does not report it: every snapshot at its disk's full size.
	disk, policy, committed = summary(baseInventory())
	if num(committed["committed"]) != 180 || num(disk["snapshot_gib"]) != 160 {
		t.Fatal(disk, committed)
	}
	if policy["snapshot_accounting"] != "declared" || num(policy["snapshot_headroom_gib"]) != 1500*0.8-10-160 {
		t.Fatal(policy)
	}
}

func TestStorageWatermark(t *testing.T) {
	for used, want := range map[float64]string{0: "ok", 70: "ok", 71: "warning", 80: "warning", 81: "blocked", 85: "blocked", 86: "critical", 100: "critical"} {
		inventory := baseInventory()
		inventory["storage"] = D{"total": 100 * GiB, "used": used * GiB}
		policy := obj(summarize(inventory, nil, nil, time.Now(), false)["policy"])
		if policy["storage_watermark"] != want || boolean(policy["storage_admission_blocked"]) != (used > 80) {
			t.Fatalf("%v GiB of 100: %v, blocked %v", used, policy["storage_watermark"], policy["storage_admission_blocked"])
		}
	}
}

// A thin pool's metadata area fills up apart from its data, and a full one
// stops every write: the fuller of the two sets the watermark (#993).
func TestThinPoolMetadataWatermark(t *testing.T) {
	for _, c := range []struct {
		used, metadata float64
		want           string
	}{{10, 0.5, "ok"}, {10, 0.75, "warning"}, {10, 0.81, "blocked"}, {10, 0.9, "critical"}, {82, 0.1, "blocked"}, {90, 0.75, "critical"}} {
		inventory := baseInventory()
		inventory["storage"] = D{"total": 100 * GiB, "used": c.used * GiB}
		inventory["thin_metadata_fraction"] = c.metadata
		summary := summarize(inventory, nil, nil, time.Now(), false)
		policy := obj(summary["policy"])
		if policy["storage_watermark"] != c.want || boolean(policy["storage_admission_blocked"]) != (c.want == "blocked" || c.want == "critical") {
			t.Errorf("%v GiB used, metadata %v: %v", c.used, c.metadata, policy["storage_watermark"])
		}
		if obj(obj(summary["physical"])["disk"])["thin_metadata_used"] != c.metadata {
			t.Errorf("metadata %v not reported", c.metadata)
		}
	}
	if _, ok := obj(obj(summarize(baseInventory(), nil, nil, time.Now(), false)["physical"])["disk"])["thin_metadata_used"]; ok {
		t.Error("a ZFS node reports thin metadata")
	}
	// A site reports its fullest thin pool's metadata, in any node order.
	thin := func(metadata float64) D {
		inventory := baseInventory()
		inventory["thin_metadata_fraction"] = metadata
		return summarize(inventory, nil, nil, time.Now(), false)
	}
	zfs := summarize(baseInventory(), nil, nil, time.Now(), false)
	for _, nodes := range [][]D{{thin(0.2), thin(0.92)}, {thin(0.92), thin(0.2)}, {zfs, thin(0.92)}} {
		if got := obj(obj(combine(nodes)["physical"])["disk"])["thin_metadata_used"]; got != 0.92 {
			t.Errorf("combined metadata %v", got)
		}
	}
}

// A blank metadata reading blocks growth but is reported as unreadable, not
// as a full pool (#1028).
func TestUnreadableThinMetadataIsNotReportedFull(t *testing.T) {
	inventory := baseInventory()
	inventory["thin_metadata_fraction"] = 1.0
	inventory["thin_metadata_readable"] = false
	summary := summarize(inventory, nil, nil, time.Now(), false)
	disk := obj(obj(summary["physical"])["disk"])
	if !boolean(obj(summary["policy"])["storage_admission_blocked"]) {
		t.Error("growth is not blocked")
	}
	if _, ok := disk["thin_metadata_used"]; ok || disk["thin_metadata_readable"] != false {
		t.Errorf("disk %v", disk)
	}
	good := baseInventory()
	good["thin_metadata_fraction"] = 0.2
	good["thin_metadata_readable"] = true
	for _, nodes := range [][]D{{summarize(good, nil, nil, time.Now(), false), summary}, {summary, summarize(good, nil, nil, time.Now(), false)}} {
		if got := obj(obj(combine(nodes)["physical"])["disk"])["thin_metadata_readable"]; got != false {
			t.Errorf("combined readable %v", got)
		}
	}
}

// A machine that moves writes its whole disk into the new node's pool, so a
// node whose pool is past the ceiling refuses it like any other growth.
func TestMoveIntoAFullPoolIsGrowth(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	m := seedMachine(p, "dev", 10100)
	limits := D{"limit": 1e9, "committed": 0}
	full := D{"allocatable": D{"vcpu": limits, "memory_gib": limits, "disk_gib": limits}, "policy": D{"storage_admission_blocked": true}}
	if attempt(func() { e.admits(full, 0, 0, 0, merge(m, D{"node": "elsewhere"}), false) }) == nil {
		t.Fatal("a move into a full pool was admitted")
	}
	if err := attempt(func() { e.admits(full, 0, 0, 0, m, false) }); err != nil {
		t.Fatalf("a change that keeps the node and the disk was refused: %v", err)
	}
}

// A snapshot is admitted against what the node holds now: other snapshots
// no longer reserve their full size, but one disk that could outgrow the
// headroom on its own is still refused.
func TestSnapshotAdmissionUsesHeldBytes(t *testing.T) {
	p, b := fixture(t)
	putSnapshotRecord(p, 1, 10100, "old", 900, "ready", nil)
	e := p.execution(context.Background())
	node := p.Nodes()[0]
	admit := func(gb float64) any {
		return attempt(func() { e.Admission(p.home(), node, 0, 0, gb, nil, true) })
	}
	// Declared: 0.8 * 1500 - 10 - 900 leaves 290 GiB.
	if admit(290) != nil || admit(300) == nil {
		t.Fatal("declared accounting")
	}
	b.mu.Lock()
	b.inventory["snapshot_bytes"] = 5 * GiB
	b.mu.Unlock()
	// Held: 0.8 * 1500 - 10 leaves 1190 GiB.
	if admit(300) != nil || admit(1190) != nil || admit(1200) == nil {
		t.Fatal("held accounting")
	}
	// Above the ceiling nothing grows, a snapshot included.
	b.mu.Lock()
	b.inventory["storage"] = D{"total": 1500 * GiB, "used": 1300 * GiB}
	b.mu.Unlock()
	if admit(1) == nil {
		t.Fatal("snapshot admitted above the ceiling")
	}
}

func TestCombinedCapacityNamesTheFullestNode(t *testing.T) {
	node := func(used float64, held any) D {
		inventory := baseInventory()
		inventory["storage"] = D{"total": 100 * GiB, "used": used * GiB}
		if held != nil {
			inventory["snapshot_bytes"] = held
		}
		return summarize(inventory, nil, []diskHold{{DiskGB: 10}}, time.Now(), false)
	}
	c := combine([]D{node(10, 1*GiB), node(90, 2*GiB), node(75, 3*GiB)})
	policy, disk := obj(c["policy"]), obj(obj(c["physical"])["disk"])
	if policy["storage_watermark"] != "critical" || policy["snapshot_accounting"] != "held" || boolean(policy["storage_admission_blocked"]) {
		t.Fatal(policy)
	}
	if num(disk["snapshot_gib"]) != 6 || num(disk["snapshot_declared_gib"]) != 30 {
		t.Fatal(disk)
	}
	// One node that does not measure makes the sum declared.
	if policy := obj(combine([]D{node(10, 1*GiB), node(10, nil)})["policy"]); policy["snapshot_accounting"] != "declared" || policy["storage_watermark"] != "ok" {
		t.Fatal(policy)
	}
}

// A snapshot still being taken holds nothing, but a second request on the
// node must see its disk taken out of the headroom.
func TestSnapshotAdmissionCountsSnapshotsBeingTaken(t *testing.T) {
	p, b := fixture(t)
	b.mu.Lock()
	b.inventory["snapshot_bytes"] = 0.0
	b.mu.Unlock()
	e := p.execution(context.Background())
	node := p.Nodes()[0]
	admit := func(gb float64) any {
		return attempt(func() { e.Admission(p.home(), node, 0, 0, gb, nil, true) })
	}
	if admit(1000) != nil {
		t.Fatal("headroom before")
	}
	putSnapshotRecord(p, 1, 10100, "new", 600, "creating", nil)
	if admit(590) != nil || admit(600) == nil {
		t.Fatal("snapshot being taken not counted")
	}
	putSnapshotRecord(p, 1, 10100, "new", 600, "ready", nil)
	if admit(1000) != nil {
		t.Fatal("ready snapshot counted twice")
	}
}

// A thin pool does not list its snapshot LVs as volumes: one Carrel has no
// record of raises the committed disk count, a recorded one counts once (#1026).
func TestCapacityCountsThinSnapshotsCarrelDidNotRecord(t *testing.T) {
	inventory := baseInventory()
	inventory["thin_snapshots"] = []D{{"vmid": 10100, "name": "mine", "bytes": 40 * GiB}, {"vmid": 10100, "name": "byhand", "bytes": 40 * GiB}}
	recorded := []diskHold{{DiskGB: 40, VMID: 10100, Name: "mine"}}
	c := summarize(inventory, nil, recorded, time.Now(), false)
	disk, committed := obj(obj(c["physical"])["disk"]), obj(obj(c["allocatable"])["disk_gib"])
	// 20 of volumes, 40 recorded at its declared size, 40 untracked.
	if num(committed["committed"]) != 100 || num(disk["snapshot_untracked_gib"]) != 40 {
		t.Fatal(disk, committed)
	}
	// Both recorded: nothing is counted twice.
	both := append(recorded, diskHold{DiskGB: 40, VMID: 10100, Name: "byhand"})
	if committed := obj(obj(summarize(inventory, nil, both, time.Now(), false)["allocatable"])["disk_gib"]); num(committed["committed"]) != 100 {
		t.Fatal(committed)
	}
	// The same snapshot name on another machine is another snapshot.
	if committed := obj(obj(summarize(inventory, nil, []diskHold{{DiskGB: 40, VMID: 10101, Name: "mine"}}, time.Now(), false)["allocatable"])["disk_gib"]); num(committed["committed"]) != 140 {
		t.Fatal(committed)
	}
}

// A private site's host is the owner's and often small: its reserve is a
// quarter of its RAM within 1 to 8 GiB, and capacity says so (#1200).
func TestMemoryReserveScalesOnPrivateSites(t *testing.T) {
	for _, c := range []struct {
		total, reserve, limit float64
		private               bool
		basis                 string
	}{
		{8, 2, 5.4, true, "private_site_quarter_of_ram_1_to_8_gib"},
		{2, 1, 0.9, true, "private_site_quarter_of_ram_1_to_8_gib"},
		{64, 8, 50.4, true, "private_site_quarter_of_ram_1_to_8_gib"},
		{8, 8, 0, false, "fixed_8_gib"},
		{16, 8, 7.2, false, "fixed_8_gib"},
	} {
		inventory := baseInventory()
		inventory["status"] = D{"memory": D{"total": c.total * GiB, "used": 0.0}, "cpuinfo": obj(obj(inventory["status"])["cpuinfo"])}
		out := summarize(inventory, nil, nil, time.Now(), c.private)
		policy, memory := obj(out["policy"]), obj(obj(out["allocatable"])["memory_gib"])
		if num(policy["memory_reserve_gib"]) != c.reserve || policy["memory_reserve_basis"] != c.basis || math.Abs(num(memory["limit"])-c.limit) > 1e-9 {
			t.Fatalf("%v GiB private=%v: %v, %v", c.total, c.private, policy, memory)
		}
	}
}
