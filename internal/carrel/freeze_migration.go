package carrel

import (
	"encoding/json"
	"fmt"
	"strings"
)

// frozenMigration is the site row that marks the move of the core frozen
// rows into frozen machine records as done (#719).
const frozenMigration = "frozen_plugin_records"

// frozenFreezeTools are the tools whose operations hold a frozen row.
var frozenFreezeTools = []string{"machine_freeze", "machine_thaw"}

// MigrateFrozen moves every core frozen row into a frozen machine record
// (freeze_records.go), in one transaction, at each start before any
// operation is recovered. A move, not a copy: a row a release before #720
// writes after a rollback is moved at the next start, and nothing is counted
// twice. Anything the move cannot carry stops the start, changing nothing: a
// freeze or a thaw still running, or a delete of a frozen machine; a thaw
// begun (thaw_node); a row whose backup is not named or not carrel's; or a
// machine row still deleting beside its frozen row, which a freeze before
// #720 left half done. A row under a VMID the records hold, alike, is
// dropped and named in the result; one that differs stops it.
func MigrateFrozen(s *Store) (result D, err error) {
	defer func() {
		if r := recover(); r != nil {
			result, err = nil, fmt.Errorf("frozen migration: %v", r)
		}
	}()
	moved, dropped := 0, []any{}
	s.Transaction(func(tx *Store) {
		rows := tx.Rows("SELECT id, tenant, data FROM objects WHERE kind='frozen' ORDER BY id")
		done := tx.SiteGet("migration", frozenMigration)
		if len(rows) == 0 && done != nil {
			return
		}
		frozen := map[string]D{}
		for _, r := range rows {
			frozen[str(r["id"])] = decode(str(r["data"]))
		}
		// A freeze or a thaw an older release began is finished by that
		// release, frozen rows or none: its saved plan does not say whether
		// the machine was removed. The first start of this release, and each
		// start that finds rows an older one wrote, checks.
		for _, op := range tx.ActiveOperations() {
			ref := str(obj(op["args"])["machine"])
			named := false
			for _, f := range frozen {
				named = named || ref != "" && integer(op["tenant_n"]) == integer(f["tenant_n"]) && (ref == str(f["name"]) || ref == str(f["vmid"]))
			}
			if contains(frozenFreezeTools, op["tool"]) || op["tool"] == "machine_delete" && named {
				panic(fmt.Sprintf("operation %s (%s) is still %s: let it end first", op["id"], op["tool"], op["state"]))
			}
		}
		if len(rows) == 0 {
			tx.SitePut("migration", frozenMigration, D{"moved": 0, "at": now()})
			return
		}
		for _, r := range rows {
			f := frozen[str(r["id"])]
			vmid := f["vmid"]
			switch {
			case str(f["thaw_node"]) != "":
				panic(fmt.Sprintf("frozen machine %v has a thaw begun on node %v: finish or delete it with the release that began it", vmid, f["thaw_node"]))
			case str(f["backup_volid"]) == "" || !strings.HasPrefix(str(f["backup_note"]), "carrel-freeze"):
				panic(fmt.Sprintf("frozen machine %v has no carrel backup named", vmid))
			}
			if m := tx.Get("machines", str(vmid)); m != nil {
				panic(fmt.Sprintf("frozen machine %v still has a machine row (%v): finish its freeze with the release that began it", vmid, m["state"]))
			}
			n := integer(r["tenant"])
			if old, ok := rowOf[pluginObject](tx, pluginObjectRows, frozenRecordID(vmid)); ok {
				if !isFrozenRecord(old) || !equal(old.Machine, f) {
					panic(fmt.Sprintf("frozen machine %v has a core row and a record that differ: compare them, then remove the wrong one", vmid))
				}
				tx.Remove("frozen", r["id"])
				dropped = append(dropped, r["id"])
				continue
			}
			putFrozen(tx, n, f)
			tx.Remove("frozen", r["id"])
			moved++
		}
		total := moved
		if done != nil {
			total += integer(done["moved"])
		}
		tx.SitePut("migration", frozenMigration, D{"moved": total, "at": now()})
	})
	out := D{"moved": moved}
	if len(dropped) > 0 {
		out["dropped"] = dropped
	}
	return out, nil
}

// MoveFrozenBack is the reverse move, for a binary rollback to a release
// before #720: run it with this binary, carrel stopped, before the older one
// starts. That release reads only frozen rows: without them it would count
// a frozen machine as gone and could give its VMID, name and address away.
// It refuses, changing nothing, while a freeze or a thaw runs, while a thaw
// is begun, or while a machine names a backup the older release's sweep
// would not keep (freeze_backup).
func MoveFrozenBack(s *Store) (result D, err error) {
	defer func() {
		if r := recover(); r != nil {
			result, err = nil, fmt.Errorf("frozen move back: %v", r)
		}
	}()
	moved := 0
	s.Transaction(func(tx *Store) {
		frozen := map[string]bool{}
		for _, f := range frozenRows(tx) {
			frozen[fmt.Sprint(integer(f["tenant_n"]), "/", f["name"])] = true
			frozen[fmt.Sprint(integer(f["tenant_n"]), "/", integer(f["vmid"]))] = true
		}
		for _, op := range tx.ActiveOperations() {
			ref := fmt.Sprint(integer(op["tenant_n"]), "/", obj(op["args"])["machine"])
			if contains(frozenFreezeTools, op["tool"]) || op["tool"] == "machine_delete" && frozen[ref] {
				panic(fmt.Sprintf("operation %s (%s) is still %s: let it end first", op["id"], op["tool"], op["state"]))
			}
		}
		for _, m := range tx.Objects("machines") {
			if b := obj(m["freeze_backup"]); len(b) > 0 {
				panic(fmt.Sprintf("machine %v names a backup a failed freeze kept (%v): delete or freeze the machine first, or remove that backup by hand", m["vmid"], b["volid"]))
			}
			// The older release's sweep keeps only a running freeze's backup.
			if runs := arr(m["freeze_runs"]); len(runs) > 0 {
				panic(fmt.Sprintf("machine %v has a freeze run whose end carrel has not heard (%v): retry or delete the freeze first", m["vmid"], runs[0]))
			}
		}
		for _, r := range tx.Rows("SELECT tenant, data FROM objects WHERE kind=? ORDER BY id", pluginObjectRows) {
			var o pluginObject
			must(json.Unmarshal([]byte(str(r["data"])), &o))
			if !isFrozenRecord(o) {
				continue
			}
			f := clone(o.Machine)
			if b := obj(f["freeze_backup"]); len(b) > 0 {
				panic(fmt.Sprintf("frozen machine %v names a backup a failed freeze kept (%v): remove it with frozen_delete or keep it by hand first", o.VMID, b["volid"]))
			}
			if str(f["thaw_node"]) != "" {
				panic(fmt.Sprintf("frozen machine %v has a thaw begun on node %v: let it finish first", o.VMID, f["thaw_node"]))
			}
			if m := tx.Get("machines", str(o.VMID)); m != nil {
				panic(fmt.Sprintf("frozen machine %v still has a machine row (%v): let its freeze finish first", o.VMID, m["state"]))
			}
			if tx.Get("frozen", str(o.VMID)) != nil {
				panic(fmt.Sprintf("frozen machine %v has a core row already: compare it with the record, then remove the wrong one", o.VMID))
			}
			tx.Put("frozen", o.VMID, integer(r["tenant"]), f)
			tx.Remove(pluginObjectRows, o.ID)
			moved++
		}
		tx.SiteRemove("migration", frozenMigration)
	})
	return D{"moved_back": moved}, nil
}
