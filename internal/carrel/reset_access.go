package carrel

import (
	"fmt"
	"log/slog"
	"strings"
)

// machine_reset_access (issue #820, PLAN 7.9) lets a tenant back into a VM
// that accepts none of its keys any more. The node rewrites the VM's
// cloud-init user file from the one it booted with: the new keys in the
// login user's entry, and none of the steps that ran at creation (member
// commands, packages, apt sources, written files, swap), with the SSH host
// keys kept. A new cloud-init instance id makes the next boot run the user and
// SSH modules again and add the keys. A VM with a pinned id (a meta file,
// #1372) gets the new id in that file, derived from the reset id; an older VM
// gets new user-data bytes, whose SHA-1 is its id. Keys already in
// authorized_keys stay. This is the one action that stores new cloud-init
// bytes (PLAN 7.10): the record, the node's file and the machine's keys change
// together, and a running VM is shut down and started for the change to take.

// ResetAccess adds keys to machine a["machine"] of tenant t through cloud-init.
func (e *Execution) ResetAccess(a, w, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	m := e.Machine(t, a["machine"])
	if a["confirm"] != m["name"] {
		fail("invalid", "confirm must equal the machine name", D{"recovery": "revise_request"})
	}
	refuseUnnormalizedImport(m)
	if m["kind"] != "vm" || unmanaged(m) || len(servicePortsOf(m)) > 0 {
		fail("invalid", "Only a VM that Carrel configures through cloud-init takes new keys; a CT, a machine installed from an ISO and one that serves its own ports do not", D{"recovery": "revise_request"})
	}
	if state := str(m["state"]); contains([]string{"provisioning", "deleting", "migrating"}, state) {
		fail("conflict", "The machine is "+state+"; reset its access once that has finished", D{"recovery": "resolve_prerequisite"})
	}
	// A retry resumes the reset it started: the same keys and the same
	// restart, even after the first attempt left the VM shut down, and even
	// if the tenant has since changed its saved keys.
	var keys []any
	var restart, resumed bool
	var ca D
	if e.Op != nil && e.Op["reset"] != nil {
		saved := obj(e.Op["reset"])
		keys, restart, resumed = arr(saved["keys"]), boolean(saved["restart"]), true
		if str(saved["ssh_user_ca"]) != "" {
			ca = D{"ssh_user_ca": saved["ssh_user_ca"], "readiness_token": saved["readiness_token"], "ca_principal": saved["ca_principal"]}
		}
	}
	if !resumed {
		keys = arr(a["ssh_keys"])
		if len(keys) == 0 {
			for _, k := range rowsOf[sshKey](e.S, "keys", n) {
				keys = append(keys, k.Key)
			}
			if len(keys) > 20 {
				fail("invalid", "The tenant has more than 20 saved keys; pass the ones to add as ssh_keys", D{"recovery": "revise_request"})
			}
		}
		if len(keys) == 0 {
			fail("invalid", "Pass ssh_keys, or save a key with ssh_key_add first", D{"recovery": "revise_request", "requirements": []any{"ssh_public_key"}})
		}
		validateKeys(keys)
		ca = e.resetCA(t, m, w)
	}
	power := powerState(obj(e.Call(D{"op": "status", "machine": m})))
	if !resumed {
		restart = power == "running"
		// The node's file holds only the last reset's keys. While no boot has
		// consumed an earlier reset, the new one carries its keys too.
		if power == "stopped" {
			for _, k := range arr(m["pending_reset_keys"]) {
				if !containsKey(keys, k) {
					keys = append(keys, k)
				}
			}
			// The same for the CA an earlier reset installed (#1453): the
			// node rebuilds the file from the current one without its
			// written files, so the CA must go again or the boot misses it.
			if ca == nil && boolean(m["pending_reset_ca"]) && len(arr(m["pending_reset_keys"])) > 0 && str(m["ssh_user_ca"]) != "" {
				if principals := arr(m["ca_principals"]); len(principals) > 0 {
					ca = D{"ssh_user_ca": m["ssh_user_ca"], "readiness_token": m["readiness_token"], "ca_principal": principals[0]}
				}
			}
		}
	}
	if power != "running" && power != "stopped" {
		fail("conflict", "The machine is "+power+"; resume it or shut it down first", D{"recovery": "resolve_prerequisite"})
	}
	have := arr(m["ssh_keys"])
	for _, k := range keys {
		if !containsKey(have, k) {
			have = append(have, k)
		}
	}
	if len(have) > maxMachineKeys {
		fail("invalid", "The machine already holds 50 keys; recreate it to start a new list", D{"recovery": "revise_request"})
	}
	plan := D{"machine": m["name"], "keys_added": len(keys), "restart": restart, "host_keys": "kept",
		"note": "Keys already on the machine stay; remove any you no longer trust from ~/.ssh/authorized_keys. A key already there with command= or from= is rewritten without its options; re-add them by hand after the reset. A reset reruns the per-instance modules lock_passwd, timezone and ssh_pwauth with their creation values, so settings you changed in the guest return to the old values."}
	if ca != nil {
		plan["ca"] = "installed"
	}
	if dry {
		return merge(plan, D{"dry_run": true, "requirements": []any{}, "ready_to_apply": true})
	}
	resetID := randomID()
	if e.Op != nil {
		if saved := obj(e.Op["reset"]); e.Op["reset"] != nil {
			resetID = str(saved["id"])
		} else {
			e.Op["reset"] = merge(D{"id": resetID, "keys": keys, "restart": restart}, ca)
			e.P.Operations.Save(e.Op)
		}
	}
	// The node first: it writes the file and returns the exact bytes, which
	// the record must hold for every later start and migration. A retry
	// writes the same bytes again, and a reply the node replays from its
	// journal carries no files, so they are read back instead.
	var files D
	err := attempt(func() {
		files = obj(obj(e.Call(merge(D{"op": "action", "machine": m, "action": "reset_access", "ssh_keys": keys, "reset_id": resetID, "cloud_init": e.cloudInitFiles(m)}, ca)))["cloud_init"])
	})
	if str(files["user"]) == "" || str(files["network"]) == "" {
		_ = attempt(func() { files = obj(obj(e.Call(D{"op": "cloud_init_read", "machine": m}))["cloud_init"]) })
	}
	if str(files["user"]) != "" && str(files["network"]) != "" {
		e.Transaction(func(tx *Execution) {
			cur := tx.Machine(t, a["machine"])
			if cur["vmid"] != m["vmid"] {
				fail("conflict", "The machine changed meanwhile; try again", D{"recovery": "retry"})
			}
			tx.keepCloudInit(cur, files)
			if err == nil {
				cur["ssh_keys"] = have
				if ca != nil && str(cur["ssh_user_ca"]) == "" {
					cur["ssh_user_ca"], cur["ca_principals"], cur["ca_sync"] = ca["ssh_user_ca"], []any{ca["ca_principal"]}, "pull"
				}
				if restart {
					delete(cur, "pending_reset_keys")
					delete(cur, "pending_reset_ca")
				} else {
					cur["pending_reset_keys"] = keys
					if ca != nil {
						cur["pending_reset_ca"] = true
					}
				}
			}
			tx.S.Put("machines", cur["vmid"], n, cur)
			m = cur
		})
	}
	if err != nil {
		panic(err)
	}
	if str(files["user"]) == "" {
		fail("unavailable", "The node did not return the machine's cloud-init files", D{"recovery": "retry"})
	}
	e.S.Log(str(w["sub"]), n, "machine_reset_access", D{"vmid": m["vmid"], "keys_added": len(keys), "restart": restart}, "ok")
	// The notice (issue #821): a WARN record the alerting service sends on
	// (PLAN 9.3), so a reset made with a stolen session does not pass unseen.
	// golem titles and keys an incident on the message alone, so the facts
	// go in it too: each machine gets its own alert, naming who did it.
	slog.Warn(resetNotice(n, str(m["name"]), str(w["username"]), len(keys), restart), "event", "machine_access_reset", "tenant", n, "vmid", m["vmid"], "machine", m["name"], "actor", w["username"], "keys_added", len(keys), "restart", restart)
	// The jump host admits a machine's keys.
	e.syncJumpNow()
	if restart {
		if powerState(obj(e.Call(D{"op": "status", "machine": m}))) == "running" {
			if attempt(func() { e.PowerMachine(m, D{"action": "shutdown"}, t) }) != nil {
				// Never forced: the owner chooses whether to stop it.
				fail("conflict", "The new keys are saved, but the machine did not shut down; stop it with machine_power, then start it", D{"recovery": "resolve_prerequisite"})
			}
		}
		e.PowerMachine(e.Machine(t, a["machine"]), D{"action": "start"}, t)
	}
	return merge(plan, D{"machine": e.PublicMachine(e.Machine(t, a["machine"]), e.ports(n)), "dry_run": false})
}

// resetCA is the lab CA fields a reset sends to the node for a VM that has no
// CA yet (#1445): the CA, the readiness token the node needs to write
// guest.json, and the caller's principal. Any other machine gets nil and
// resets as before.
func (e *Execution) resetCA(t, m, w D) D {
	ca, user := e.P.Config.SSHUserCA, str(w["username"])
	if ca == "" || str(m["ssh_user_ca"]) != "" || str(m["readiness_token"]) == "" || m["iso"] != nil || len(servicePortsOf(m)) > 0 || !portalUsername.MatchString(user) {
		return nil
	}
	return D{"ssh_user_ca": ca, "readiness_token": m["readiness_token"], "ca_principal": tenantPrincipal(t, user)}
}

// resetNotice is the WARN message of a reset (#821), for example
// "machine_access_reset: tenant 1 machine dev1 by alice, 1 key added, restarted".
func resetNotice(tenant int, machine, actor string, keys int, restart bool) string {
	plural, after := "s", "restart pending"
	if keys == 1 {
		plural = ""
	}
	if restart {
		after = "restarted"
	}
	return fmt.Sprintf("machine_access_reset: tenant %d machine %s by %s, %d key%s added, %s", tenant, machine, actor, keys, plural, after)
}

const maxMachineKeys = 50

// containsKey compares public keys by type and key, not comment.
func containsKey(keys []any, key any) bool {
	id := func(k any) string {
		f := strings.Fields(str(k))
		if len(f) < 2 {
			return str(k)
		}
		return f[0] + " " + f[1]
	}
	for _, k := range keys {
		if id(k) == id(key) {
			return true
		}
	}
	return false
}
