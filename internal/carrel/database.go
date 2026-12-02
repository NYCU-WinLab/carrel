package carrel

import (
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A database machine (#644) is a VM that installs PostgreSQL at its first
// boot. It is an ordinary machine otherwise: get, list, resize, delete and
// backups act on it as on any other.

var databaseName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// databaseReserved are names pg_hba reads as keywords, or that Postgres or
// the guest keeps for itself: never a database or a role.
var databaseReserved = map[string]bool{"all": true, "replication": true, "samerole": true, "samegroup": true, "sameuser": true, "public": true, "none": true, "postgres": true, "user": true, "template0": true, "template1": true}

// databaseNameOK is a database or role name carrel writes into pg_hba and
// SQL on the guest.
func databaseNameOK(name string) bool {
	return databaseName.MatchString(name) && !databaseReserved[name] && !strings.HasPrefix(name, "pg_")
}

// maxDatabaseSigned is how many certificates one report answer signs: the
// guest reads at most 64 KiB of it, and asks again for the rest.
const maxDatabaseSigned = 8

// maxDatabaseClientGrants is how many grants, over every database, one
// machine may hold, so its answers stay small.
const maxDatabaseClientGrants = 40

// databaseCredentials is where first boot writes DATABASE_URL, 0600 and
// owned by the guest's user. The password is made in the guest and never
// reaches carrel: an operation's result is kept in carrel's database.
const databaseCredentials = "/home/user/database.env"

// databaseSetup is the first-boot step. $1 is the database name, already
// checked against databaseName; it is also the role's name. Postgres listens
// on localhost and the primary address; carrel's firewall decides who
// reaches 5432.
const databaseSetup = `set -eu
name="$1"
dir=$(ls -d /etc/postgresql/*/main | sort -V | tail -n 1)
ip=$(hostname -I | cut -d' ' -f1)
printf "listen_addresses = 'localhost,%s'\npassword_encryption = 'scram-sha-256'\n" "$ip" > "$dir/conf.d/carrel.conf"
printf 'include_if_exists /etc/postgresql/carrel/hba.conf\nhost all all 0.0.0.0/0 scram-sha-256\nhost all all ::/0 scram-sha-256\n' >> "$dir/pg_hba.conf"
systemctl restart postgresql
if [ -z "$(runuser -u postgres -- psql -tAc "select 1 from pg_roles where rolname = '$name'")" ]; then
  pw=$(openssl rand -hex 24)
  runuser -u postgres -- psql -q -v ON_ERROR_STOP=1 -c "create role $name login password '$pw'"
  runuser -u postgres -- createdb -O "$name" "$name"
  umask 077
  printf 'DATABASE_URL=postgresql://%s:%s@%s:5432/%s\n' "$name" "$pw" "$ip" "$name" > ` + databaseCredentials + `
  chown user:user ` + databaseCredentials + `
fi
`

// withDatabase adds what a database machine installs at first boot, from
// machine_create's database argument.
func withDatabase(m, a D) D {
	db := obj(a["database"])
	if a["database"] == nil {
		return m
	}
	name := textAt(db, "name", "app")
	if !databaseNameOK(name) {
		fail("invalid", "database.name must match ^[a-z][a-z0-9_]{0,31}$, not start with pg_ and not be a reserved name such as all, public or postgres", D{"recovery": "revise_request"})
	}
	if m["kind"] != "vm" || m["image"] != "debian-13-minimal" && m["image"] != "debian-13" {
		fail("invalid", "A database is a Debian 13 VM; leave kind and image unset", D{"recovery": "revise_request"})
	}
	m["packages"] = append(arr(m["packages"]), "postgresql")
	m["runcmd"] = append(arr(m["runcmd"]), []any{"sh", "-c", databaseSetup, "carrel-database", name})
	m["health_checks"] = append(arr(m["health_checks"]), D{"type": "tcp", "port": 5432})
	// certificates: first boot includes the certificate rules (#644); an
	// older database does not, so database_access refuses it.
	m["database"] = D{"engine": "postgresql", "name": name, "user": name, "port": 5432, "credentials": databaseCredentials, "certificates": true}
	return m
}

// maxDatabaseGrants is how many machines and roles one database lets in.
const maxDatabaseGrants = 50

// databaseGrant lets one machine in as one role, with a client certificate
// from the database CA. The allocation id ties it to that machine: a later
// machine on its VMID is not let in.
type databaseGrant struct {
	VMID         int    `json:"vmid"`
	AllocationID string `json:"allocation_id"`
	Role         string `json:"role"`
	By           string `json:"by"`
	At           any    `json:"at"`
}

func databaseGrants(m D) []databaseGrant {
	out := []databaseGrant{}
	for _, g := range dicts(obj(m["database"])["access"]) {
		out = append(out, databaseGrant{VMID: integer(g["vmid"]), AllocationID: str(g["allocation_id"]), Role: str(g["role"]), By: str(g["by"]), At: g["at"]})
	}
	return out
}

// grantedMachine is the live machine a grant names, or nil.
func (e *Execution) grantedMachine(n int, g databaseGrant) D {
	c := e.S.Get("machines", strconv.Itoa(g.VMID))
	if c == nil || integer(c["tenant_n"]) != n || str(c["allocation_id"]) != g.AllocationID || c["state"] == "deleting" {
		return nil
	}
	return c
}

// databaseAccessView is the grants as a member reads them.
func (e *Execution) databaseAccessView(n int, m D) []D {
	out := []D{}
	for _, g := range databaseGrants(m) {
		v := D{"role": g.Role, "by": g.By, "at": g.At}
		if c := e.grantedMachine(n, g); c != nil {
			v["machine"] = c["name"]
		} else {
			v["machine"], v["state"] = nil, "machine_gone"
		}
		out = append(out, v)
	}
	return out
}

// DatabaseAccess lets machines of the tenant in to a database machine with
// a client certificate, or takes them out (#644). grant and revoke take
// {machine, role}; the role defaults to the database's own user. With
// neither, it shows the list.
func (e *Execution) DatabaseAccess(a, w, t D) D {
	n := integer(t["n"])
	dry := boolean(a["dry_run"])
	m := e.Machine(t, a["machine"])
	db := obj(m["database"])
	if m["database"] == nil {
		fail("invalid", "This machine is not a database; create one with machine_create database", D{"recovery": "revise_request"})
	}
	if db["certificates"] != true {
		fail("invalid", "This database predates certificate access; connect with the password in "+databaseCredentials, D{"recovery": "revise_request"})
	}
	if e.P.databaseCA() == nil {
		fail("unsupported", "This site has no database CA; connect with the password in "+databaseCredentials, D{"recovery": "resolve_prerequisite"})
	}
	pair := func(v any) (D, string) {
		d := obj(v)
		role := textAt(d, "role", str(db["user"]))
		if !databaseNameOK(role) {
			fail("invalid", "role must match ^[a-z][a-z0-9_]{0,31}$, not start with pg_ and not be a reserved name such as all, public or postgres", D{"recovery": "revise_request"})
		}
		c := e.Machine(t, d["machine"])
		if c["kind"] != "vm" {
			fail("invalid", "Only a VM takes a database certificate", D{"recovery": "revise_request", "machine": c["name"]})
		}
		return c, role
	}
	// A grant whose machine is gone is dropped on any change: it lets
	// nothing in, and would hold a place under the limit.
	grants := []databaseGrant{}
	for _, g := range databaseGrants(m) {
		if e.grantedMachine(n, g) != nil {
			grants = append(grants, g)
		}
	}
	for _, v := range arr(a["revoke"]) {
		c, role := pair(v)
		kept := grants[:0]
		for _, g := range grants {
			if !(g.VMID == integer(c["vmid"]) && g.Role == role) {
				kept = append(kept, g)
			}
		}
		grants = kept
	}
	by := str(w["sub"])
	if name := str(w["name"]); name != "" {
		by = name
	}
	for _, v := range arr(a["grant"]) {
		c, role := pair(v)
		if str(c["allocation_id"]) == "" {
			fail("invalid", "This machine predates database certificates", D{"recovery": "revise_request", "machine": c["name"]})
		}
		if slices.ContainsFunc(grants, func(g databaseGrant) bool {
			return g.VMID == integer(c["vmid"]) && g.AllocationID == str(c["allocation_id"]) && g.Role == role
		}) {
			continue
		}
		held := 0
		for _, d := range e.S.Objects("machines", n) {
			if d["vmid"] == m["vmid"] {
				continue
			}
			for _, g := range databaseGrants(d) {
				if g.VMID == integer(c["vmid"]) && g.AllocationID == str(c["allocation_id"]) {
					held++
				}
			}
		}
		for _, g := range grants {
			if g.VMID == integer(c["vmid"]) {
				held++
			}
		}
		if held >= maxDatabaseClientGrants {
			fail("invalid", "A machine holds at most 40 database grants over all databases", D{"recovery": "revise_request", "machine": c["name"]})
		}
		grants = append(grants, databaseGrant{VMID: integer(c["vmid"]), AllocationID: str(c["allocation_id"]), Role: role, By: by, At: now()})
	}
	if len(grants) > maxDatabaseGrants {
		fail("invalid", "A database takes at most 50 grants", D{"recovery": "revise_request"})
	}
	stored := []any{}
	for _, g := range grants {
		stored = append(stored, D{"vmid": g.VMID, "allocation_id": g.AllocationID, "role": g.Role, "by": g.By, "at": g.At})
	}
	planned := merge(m, D{"database": merge(db, D{"access": stored})})
	if dry || a["grant"] == nil && a["revoke"] == nil {
		return D{"machine": m["name"], "access": e.databaseAccessView(n, planned), "dry_run": dry}
	}
	e.Transaction(func(tx *Execution) {
		cur := tx.Machine(t, a["machine"])
		if cur["vmid"] != m["vmid"] || !equal(obj(cur["database"])["access"], db["access"]) {
			fail("conflict", "Access to this database changed meanwhile; try again", D{"recovery": "retry"})
		}
		cur["database"] = obj(planned["database"])
		tx.S.Put("machines", cur["vmid"], n, cur)
		m = cur
	})
	e.S.Log(by, n, "database_access", D{"vmid": m["vmid"], "grant": a["grant"], "revoke": a["revoke"]}, "ok")
	return D{"machine": m["name"], "access": e.databaseAccessView(n, m), "dry_run": false,
		"connect": "A machine let in finds ~/database-" + str(m["name"]) + "-<role>.env within a minute; a revoke takes effect on the database within 15 seconds."}
}

// databaseReport is the database part of the answer to a guest's report:
// for a database machine, the CA, its server certificate and the rules of
// who may log in with a certificate; for a machine let in to databases,
// a client certificate for each. A certificate is signed only for a request
// the guest sent, so a report signs at most what the guest asked for.
func (e *Execution) databaseReport(m, body D) D {
	ca := e.P.databaseCA()
	n := integer(m["tenant_n"])
	if ca == nil || e.S.TenantN(n)["status"] != "active" || m["state"] == "deleting" {
		return nil
	}
	at := time.Now()
	out := D{}
	asked := obj(body["database_csrs"])
	signed := 0
	sign := func(csr, role string, server net.IP) string {
		if csr == "" || signed >= maxDatabaseSigned {
			return ""
		}
		cert, err := ca.databaseCert(csr, role, server, at)
		if err != nil {
			return ""
		}
		signed++
		return cert
	}
	if db := obj(m["database"]); m["database"] != nil {
		rules := []any{}
		for _, g := range databaseGrants(m) {
			if c := e.grantedMachine(n, g); c != nil && str(c["ip"]) != "" {
				rules = append(rules, D{"role": g.Role, "ip": c["ip"]})
			}
		}
		server := D{"name": db["name"], "rules": rules}
		if ip := net.ParseIP(str(m["ip"])); ip != nil {
			if cert := sign(str(asked["server"]), "", ip); cert != "" {
				server["cert"] = cert
			}
		}
		out["database"] = server
	}
	clients := []any{}
	for _, d := range e.S.Objects("machines", n) {
		if d["database"] == nil || d["state"] == "deleting" {
			continue
		}
		for _, g := range databaseGrants(d) {
			if g.VMID != integer(m["vmid"]) || g.AllocationID != str(m["allocation_id"]) {
				continue
			}
			db := obj(d["database"])
			key := str(d["name"]) + "/" + g.Role
			c := D{"key": key, "machine": d["name"], "host": d["ip"], "port": db["port"], "database": db["name"], "role": g.Role}
			if cert := sign(str(obj(asked["clients"])[key]), g.Role, nil); cert != "" {
				c["cert"] = cert
			}
			clients = append(clients, c)
		}
	}
	if len(clients) > 0 {
		out["database_clients"] = clients
	}
	if len(out) > 0 {
		// Once per answer: a guest reads at most 64 KiB of it.
		out["database_ca"] = ca.pem()
	}
	return out
}
