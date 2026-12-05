package carrel

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// The SSH jump host (issue #98) lets a member reach machines that have no
// public port: `ssh -J jump@<origin> user@<machine address>`. It runs in CT 102
// as a forwarder only. Each saved or installed public key may open port 22 of
// the machines in the tenants that hold it, and nothing else; the session
// itself stays end to end between the member and the machine.

var jumpKey = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]+={0,3}`)

// jumpAuthorizedKeys renders the jump user's authorized_keys lines; the jump
// access endpoint answers a login from them.
func jumpAuthorizedKeys(s *Store) string {
	reach := map[string]map[string]bool{}
	for _, t := range s.Tenants() {
		if t["status"] != "active" {
			continue
		}
		n := integer(t["n"])
		machines := filter(s.Objects("machines", n), func(m D) bool { return m["state"] != "deleting" })
		// A saved key opens every machine of the tenant. A key copied into a
		// machine record opens only the machines whose record holds it, so
		// removing the saved copy does not leave a tenant wide forward.
		// Type and key only: a comment never reaches the options line.
		keys := map[string][]D{}
		saved := map[string]bool{}
		for _, k := range rowsOf[sshKey](s, "keys", n) {
			if key := jumpKey.FindString(strings.TrimSpace(k.Key)); key != "" {
				keys[key], saved[key] = machines, true
			}
		}
		for _, m := range machines {
			for _, k := range arr(m["ssh_keys"]) {
				if key := jumpKey.FindString(strings.TrimSpace(str(k))); key != "" && !saved[key] {
					keys[key] = append(keys[key], m)
				}
			}
		}
		for key, opens := range keys {
			if reach[key] == nil {
				reach[key] = map[string]bool{}
			}
			for _, m := range opens {
				// A machine without SSH forwards its declared ports (#94).
				ports := servicePortsOf(m)
				if len(ports) == 0 {
					ports = []int{22}
				}
				for _, p := range ports {
					reach[key][fmt.Sprintf("%s:%d", str(m["ip"]), p)] = true
				}
			}
		}
	}
	keys := make([]string, 0, len(reach))
	for k := range reach {
		if len(reach[k]) > 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		targets := make([]string, 0, len(reach[k]))
		for t := range reach[k] {
			targets = append(targets, fmt.Sprintf("permitopen=%q", t))
		}
		sort.Strings(targets)
		fmt.Fprintf(&b, "restrict,port-forwarding,command=\"/usr/sbin/nologin\",%s %s\n", strings.Join(targets, ","), k)
	}
	return b.String()
}

func (e *Execution) jumpEnabled() bool { return e.P.Config.SSHJump }

// maxSavedKeys bounds ssh_key_add, which also keeps the jump answer small.
const maxSavedKeys = 50

// jumpCertificates maps each principal a lab certificate may carry to the
// SSH address of every machine whose principals file names it: the creator
// or project:<name>, then the machine_access grants. jumpCertLine joins the
// addresses of all the principals in one certificate into a single line,
// because sshd uses only the first line that matches. Only machines that
// trust the site's CA and serve SSH count. Without a CA it is nil.
func jumpCertificates(s *Store, ca string) D {
	if ca == "" {
		return nil
	}
	reach := map[string]map[string]bool{}
	for _, t := range s.Tenants() {
		if t["status"] != "active" {
			continue
		}
		for _, m := range s.Objects("machines", integer(t["n"])) {
			if m["state"] == "deleting" || str(m["ssh_user_ca"]) != ca || str(m["ip"]) == "" || len(arr(m["service_ports"])) > 0 {
				continue
			}
			for _, p := range caPrincipals(m) {
				name := str(p)
				if !caPrincipal.MatchString(name) {
					continue
				}
				if reach[name] == nil {
					reach[name] = map[string]bool{}
				}
				reach[name][str(m["ip"])+":22"] = true
			}
		}
	}
	principals := D{}
	for name, targets := range reach {
		list := make([]string, 0, len(targets))
		for t := range targets {
			list = append(list, t)
		}
		sort.Strings(list)
		principals[name] = list
	}
	return D{"ca": ca, "principals": principals}
}

// privateJumpPort is where the jump host answers on a site with no public
// address (#1252): the node's own address, whose port 22 is the node's SSH.
const privateJumpPort = 2222

// jumpHost is the name members reach the jump host at: on a site with no
// public address, carrel's own name, which the operator's DNS points at the
// private entry (#1252).
func (p *Platform) jumpHost() string {
	if p.home().PublicAddress == "" {
		return p.Config.OriginHost()
	}
	return publicHost
}

// jumpAt is the jump host as ssh -J and ProxyJump take it, for user.
func (p *Platform) jumpAt(user string) string {
	if p.home().PublicAddress == "" {
		return fmt.Sprintf("%s@%s:%d", user, p.jumpHost(), privateJumpPort)
	}
	return user + "@" + publicHost
}

// jumpPortFlag is the port option of a plain ssh to the jump host.
func (p *Platform) jumpPortFlag() string {
	if p.home().PublicAddress == "" {
		return fmt.Sprintf(" -p %d", privateJumpPort)
	}
	return ""
}
