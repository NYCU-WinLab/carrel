package carrel

// A frozen machine is a record of the freeze plugin's gone kind (#719,
// #720). carrel keeps the machine row it had when it froze in the record's
// Machine, with the backup's volume and note, and moves it back into
// "machines" on a thaw. The record keeps the VMID, the name and the address
// taken, as the frozen rows of releases before #720 did.

// frozenPlugin and frozenKind name the freeze plugin's records.
const (
	frozenPlugin = "freeze"
	frozenKind   = "frozen"
)

// frozenRecordID is the record of the frozen machine with this VMID. The
// VMID, not the name: a frozen machine keeps its VMID across a rename.
func frozenRecordID(vmid any) string {
	return pluginObjectID(frozenPlugin, frozenKind, vmid, str(integer(vmid)))
}

// isFrozenRecord tells a frozen machine record, which the core reads as a
// frozen row, from another plugin's gone records.
func isFrozenRecord(o pluginObject) bool {
	return o.Plugin == frozenPlugin && o.Kind == frozenKind && o.Machine != nil
}

// frozenRows are the frozen machines, of tenant n when given, as the rows
// the core reads: the machine row each froze with.
func frozenRows(s *Store, tenant ...int) []D {
	out := []D{}
	for _, o := range rowsOf[pluginObject](s, pluginObjectRows, tenant...) {
		if isFrozenRecord(o) {
			out = append(out, clone(o.Machine))
		}
	}
	return out
}

// frozenRow is the frozen machine with this VMID, or nil.
func frozenRow(s *Store, vmid any) D {
	o, ok := rowOf[pluginObject](s, pluginObjectRows, frozenRecordID(vmid))
	if !ok || !isFrozenRecord(o) {
		return nil
	}
	return clone(o.Machine)
}

// frozenRecord is the record that keeps frozen machine f of tenant n. It
// charges nothing itself: Usage counts a frozen machine's address and
// frozen_gb from its row, as before #720.
func frozenRecord(n int, f D) pluginObject {
	return pluginObject{ID: frozenRecordID(f["vmid"]), Plugin: frozenPlugin, Kind: frozenKind, Name: str(f["name"]),
		VMID: integer(f["vmid"]), State: "ready", OperationID: str(f["frozen_by"]), Gone: true, TenantN: n, IP: str(f["ip"]),
		Machine: clone(f), Site: str(f["site"])}
}

// putFrozen writes frozen machine f of tenant n.
func putFrozen(s *Store, n int, f D) {
	rec := frozenRecord(n, f)
	s.Put(pluginObjectRows, rec.ID, n, decode(string(encoded(rec))))
}

// removeFrozen drops the frozen machine with this VMID.
func removeFrozen(s *Store, vmid any) { s.Remove(pluginObjectRows, frozenRecordID(vmid)) }
