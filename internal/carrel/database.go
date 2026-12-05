package carrel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
// checked against databaseName; it is also the role's name. $2, on a
// branch, is its parent's VMID (#1260). $3 is "data" for a machine with a
// data disk. Postgres listens on localhost and the primary address; carrel's
// firewall decides who reaches 5432.
//
// With both $2 and $3 the machine is a clean one holding a copy of its
// parent's data disk (#1378, #1381). The step then only mounts that copy,
// gives the role a new password and writes the credentials: it never makes a
// filesystem and never fills the disk, because an empty database would pass
// for the branch.
const databaseSetup = `set -eu
name="$1"
dir=$(ls -d /etc/postgresql/*/main | sort -V | tail -n 1)
# The primary address: the source of the default route, not the first of
# hostname -I, which a docker bridge may come before.
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
[ -n "$ip" ]
# The address the database last listened on: another one means this is a
# branch booting its parent's disk (a branch never keeps the parent's IP).
# It is noted before carrel.conf changes, so a run that fails halfway
# still finishes the branch next time.
was=$(sed -n "s/^listen_addresses = 'localhost,\(.*\)'$/\1/p" "$dir/conf.d/carrel.conf" 2>/dev/null || true)
# Also the VMID it last ran as, and the address in its credentials, in case
# carrel.conf was edited: any one that differs means a branch.
vmid=$(sed -n 's/.*"vmid": *\([0-9]*\).*/\1/p' /etc/carrel/guest.json 2>/dev/null || true)
seen=$(cat /etc/postgresql/carrel-vmid 2>/dev/null || true)
cred=$(sed -n 's/.*@\([0-9.]*\):5432.*/\1/p' ` + databaseCredentials + ` 2>/dev/null || true)
other=
case ",$was," in
  ,,|*",$ip,"*) ;;
  *) other=1 ;;
esac
if [ -n "$seen" ] && [ "$seen" != "$vmid" ]; then other=1; fi
if [ -n "$cred" ] && [ "$cred" != "$ip" ]; then other=1; fi
# carrel says so itself: a parent made before carrel-vmid, whose member
# edited both carrel.conf and the credentials, still reads as a branch.
if [ -n "${2:-}" ]; then other=1; fi
if [ -n "$other" ]; then
  touch /etc/postgresql/carrel-branch
fi
if [ -n "$vmid" ]; then
  echo "$vmid" > /etc/postgresql/carrel-vmid
fi
printf "listen_addresses = 'localhost,%s'\npassword_encryption = 'scram-sha-256'\n" "$ip" > "$dir/conf.d/carrel.conf"
if ! grep -qxF 'include_if_exists /etc/postgresql/carrel/hba.conf' "$dir/pg_hba.conf"; then
  printf 'include_if_exists /etc/postgresql/carrel/hba.conf\nhost all all 0.0.0.0/0 scram-sha-256\nhost all all ::/0 scram-sha-256\n' >> "$dir/pg_hba.conf"
fi
branch=
if [ -e /etc/postgresql/carrel-branch ]; then
  # The parent's certificates, rules and client files are not the
  # branch's, and the branch gets a password of its own.
  branch=1
  rm -f /etc/postgresql/carrel/hba.conf /etc/postgresql/carrel/server.crt /etc/postgresql/carrel/server.key /etc/postgresql/carrel/ca.pem "$dir/conf.d/carrel-tls.conf"
  # Only the client files guest-report.py wrote: an entry of its index
  # ("machine/role") whose file is a regular file in the reporter's own
  # format. A member's database-*.env stays (#1260).
  python3 -c '
import json, os, re, stat
def read(path, limit):
    # Never a link, a FIFO or a device: a regular file, read with a bound.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.read(fd, limit).decode()
    finally:
        os.close(fd)
try:
    known = json.loads(read("/home/user/.postgresql/carrel/index.json", 65536) or "[]")
except Exception:
    known = []
dir = "/home/user/.postgresql/carrel"
for key in known if isinstance(known, list) else []:
    m = re.fullmatch(r"([a-z][a-z0-9-]{0,31})/([a-z][a-z0-9_]{0,31})", key) if isinstance(key, str) else None
    if not m:
        continue
    path = "/home/user/database-%s-%s.env" % (m[1], m[2])
    base = re.escape("%s/%s-%s" % (dir, m[1], m[2]))
    # Exactly the line guest-report.py writes for this grant, nothing more.
    line = (chr(39).join(["DATABASE_URL=", "postgresql://%s@[^/@?&]+/[a-z][a-z0-9_]{0,31}" % m[2]
            + r"\?sslmode=verify-full&sslrootcert=" + re.escape(dir + "/root.crt") + "&sslcert="
            + base + r"\.crt&sslkey=" + base + r"\.key", ""]) + "\n")
    try:
        text = read(path, 4096)
        if text is not None and re.fullmatch(line, text):
            os.unlink(path)
    except (OSError, UnicodeDecodeError):
        pass
' || true
  rm -rf /home/user/.postgresql/carrel
fi
if [ -n "${3:-}" ] && ! mountpoint -q /var/lib/postgresql; then
  # The data disk: the one whole disk with no partitions and no filesystem
  # (the cloud-init drive is a rom). It is labelled and mounted at
  # /var/lib/postgresql before Postgres starts; the cluster the package made
  # on the boot disk moves onto it.
  dev=$(blkid -L carrel-pgdata 2>/dev/null || true)
  if [ -z "$dev" ] && [ -n "${2:-}" ]; then
    echo "carrel-database: this branch has no copy of its parent's data disk" >&2
    exit 1
  fi
  if [ -z "$dev" ]; then
    for d in $(lsblk -dnpo NAME,TYPE | awk '$2 == "disk" {print $1}'); do
      if [ -z "$(lsblk -nro NAME "$d" | sed 1d)" ] && [ -z "$(blkid -o value -s TYPE "$d" 2>/dev/null || true)" ]; then
        dev="$d"
        break
      fi
    done
    [ -n "$dev" ]
    mkfs.ext4 -q -L carrel-pgdata "$dev"
  fi
  # postgresql.service only groups the clusters: stopping it alone returns
  # while a cluster is still shutting down, and the copy below then reads a
  # directory that changes under it. Naming the clusters waits for them.
  systemctl stop postgresql 'postgresql@*.service'
  tmp=$(mktemp -d)
  mount "$dev" "$tmp"
  if [ ! -e "$tmp/.carrel-pgdata" ] && [ -n "${2:-}" ]; then
    umount "$tmp"
    rmdir "$tmp"
    echo "carrel-database: the copy of the parent's data disk holds no database" >&2
    exit 1
  fi
  if [ ! -e "$tmp/.carrel-pgdata" ]; then
    cp -a /var/lib/postgresql/. "$tmp/"
    touch "$tmp/.carrel-pgdata"
  fi
  umount "$tmp"
  rmdir "$tmp"
  grep -q '^LABEL=carrel-pgdata ' /etc/fstab || echo 'LABEL=carrel-pgdata /var/lib/postgresql ext4 defaults,nofail 0 2' >> /etc/fstab
  mount /var/lib/postgresql
  if [ -n "${2:-}" ]; then
    # The copy keeps what its parent wrote: the data of the parent's
    # PostgreSQL version, under the parent's numeric owner.
    version=$(basename "$(dirname "$dir")")
    if [ ! -e "/var/lib/postgresql/$version/main/PG_VERSION" ]; then
      echo "carrel-database: the parent's data is not for PostgreSQL $version" >&2
      exit 1
    fi
    if [ "$(stat -c %u:%g "/var/lib/postgresql/$version/main")" != "$(id -u postgres):$(id -g postgres)" ]; then
      find /var/lib/postgresql -mindepth 1 -maxdepth 1 ! -name lost+found -exec chown -R postgres:postgres {} +
    fi
  fi
  chown postgres:postgres /var/lib/postgresql
  chmod 755 /var/lib/postgresql
fi
systemctl restart postgresql
pw=$(openssl rand -hex 24)
if [ -z "$(runuser -u postgres -- psql -tAc "select 1 from pg_roles where rolname = '$name'")" ]; then
  runuser -u postgres -- psql -q -v ON_ERROR_STOP=1 -c "create role $name login password '$pw'"
  runuser -u postgres -- createdb -O "$name" "$name"
elif [ -n "$branch" ]; then
  runuser -u postgres -- psql -q -v ON_ERROR_STOP=1 -c "alter role $name password '$pw'"
else
  exit 0
fi
umask 077
printf 'DATABASE_URL=postgresql://%s:%s@%s:5432/%s\n' "$name" "$pw" "$ip" "$name" > ` + databaseCredentials + `
chown user:user ` + databaseCredentials + `
rm -f /etc/postgresql/carrel-branch
`

// The data disk of a new database, in GiB (database.data_disk_gb).
const (
	minDataDiskGB = 5
	maxDataDiskGB = 1000
)

// diskGB is every virtual disk of a machine that counts in quota and
// placement: the boot disk and a database's data disk.
func diskGB(m D) float64 { return num(m["disk_gb"]) + num(m["data_disk_gb"]) }

// maxBranchDisk is the largest parent disk a branch copies, in GiB.
const maxBranchDisk = 100

// dataDiskDatabase reports whether a database machine keeps its data
// directory on a disk of its own (#1374). A branch of one is a clean VM from
// the template with a copy of that disk (#1378); a database made before the
// data disk is still branched by copying its whole disk.
func dataDiskDatabase(m D) bool { return obj(m["database"])["data_disk"] == true }

// databaseBranch resolves database.branch_of (#644): the parent database
// machine whose disk the new machine copies. The branch is the parent's
// database under its own identity: same name, on the parent's node, where
// the copy is made. It copies the parent's data disk, or the whole disk of
// a parent without one, and is then at least as large as the parent.
func (e *Execution) databaseBranch(t, a D) D {
	db := obj(a["database"])
	if db["branch_of"] == nil {
		return nil
	}
	parent := e.Machine(t, db["branch_of"])
	pdb := obj(parent["database"])
	if pdb["certificates"] != true || parent["kind"] != "vm" {
		fail("invalid", "database.branch_of must name a database machine made with machine_create database", D{"recovery": "revise_request", "machine": parent["name"]})
	}
	// The copy is a full copy on the node's own storage: at most
	// maxBranchDisk copies in minutes. It is the data disk alone where the
	// parent has one, the whole disk where it does not.
	if dataDiskDatabase(parent) {
		if integer(parent["data_disk_gb"]) > maxBranchDisk {
			fail("invalid", "A database branch copies at most 100 GiB of data disk", D{"recovery": "revise_request", "machine": parent["name"], "data_disk_gb": parent["data_disk_gb"]})
		}
		if db["data_disk_gb"] != nil && integer(db["data_disk_gb"]) != integer(parent["data_disk_gb"]) {
			fail("invalid", "A branch keeps the size of its parent's data disk; leave database.data_disk_gb unset", D{"recovery": "revise_request", "data_disk_gb": parent["data_disk_gb"]})
		}
	} else if integer(parent["disk_gb"]) > maxBranchDisk {
		fail("invalid", "A database branch copies at most 100 GiB of disk", D{"recovery": "revise_request", "machine": parent["name"], "disk_gb": parent["disk_gb"]})
	}
	if parent["state"] != "ready" {
		fail("conflict", "The parent database is not ready; branch it once it is", D{"recovery": "retry_later", "machine": parent["name"], "state": parent["state"]})
	}
	// The parent's disk holds the agent credentials of an app or runner on
	// it: a copy would act as the parent's app agent or CI runner.
	for _, kind := range []string{"apps", "runners"} {
		if find(e.S.Objects(kind, integer(t["n"])), func(o D) bool { return integer(o["vmid"]) == integer(parent["vmid"]) }) != nil {
			fail("conflict", "The parent database runs an app or a CI runner, whose credentials a copy would share; unlink it first (app_unlink or runner_remove)", D{"recovery": "resolve_prerequisite", "machine": parent["name"]})
		}
	}
	if name, ok := db["name"].(string); ok && name != str(pdb["name"]) {
		fail("invalid", "A branch keeps its parent's database name; leave database.name unset", D{"recovery": "revise_request"})
	}
	if a["kind"] != nil && a["kind"] != "vm" || a["image"] != nil && a["image"] != parent["image"] {
		fail("invalid", "A branch is a copy of its parent; leave kind and image unset", D{"recovery": "revise_request"})
	}
	return parent
}

// provisionMarker is the description the node agent gives a machine it
// makes (provision_marker in scripts/node-agent.py).
func provisionMarker(m D) string {
	token := str(m["name"])
	if m["readiness_token"] != nil {
		token = str(m["readiness_token"])
	}
	sum := sha256.Sum256([]byte(token))
	return "carrel-provision-" + hex.EncodeToString(sum[:])
}

// withDatabase adds what a database machine installs at first boot, from
// machine_create's database argument. A branch's first boot runs the same
// setup: on a copy of its parent's whole disk, which then takes its own
// identity, or on a clean machine with a copy of its parent's data disk.
func withDatabase(m, a D, parent D) D {
	db := obj(a["database"])
	if a["database"] == nil {
		return m
	}
	name := textAt(db, "name", "app")
	if parent != nil {
		name = str(obj(parent["database"])["name"])
		m["image"] = parent["image"]
		// marker is the parent's provisioning marker, its Proxmox description:
		// the node copies the VMID only while it is still this machine.
		m["branch_of"] = D{"vmid": parent["vmid"], "allocation_id": parent["allocation_id"], "node": parent["node"], "name": parent["name"], "marker": provisionMarker(parent)}
		if dataDiskDatabase(parent) {
			// The node makes the boot disk from the template and copies the
			// parent's data disk alone (#1378).
			obj(m["branch_of"])["data_disk"] = true
		} else {
			m["disk_gb"] = max(integer(m["disk_gb"]), integer(parent["disk_gb"]))
		}
	}
	if !databaseNameOK(name) {
		fail("invalid", "database.name must match ^[a-z][a-z0-9_]{0,31}$, not start with pg_ and not be a reserved name such as all, public or postgres", D{"recovery": "revise_request"})
	}
	if m["kind"] != "vm" || m["image"] != "debian-13-minimal" && m["image"] != "debian-13" {
		fail("invalid", "A database is a Debian 13 VM; leave kind and image unset", D{"recovery": "revise_request"})
	}
	m["packages"] = append(arr(m["packages"]), "postgresql")
	// First of the member's commands: they find the database set up, and on
	// a branch they never reach the parent with its credentials.
	setup := []any{"sh", "-c", databaseSetup, "carrel-database", name}
	if parent != nil {
		setup = append(setup, strconv.Itoa(integer(parent["vmid"])))
	}
	record := D{"engine": "postgresql", "name": name, "user": name, "port": 5432, "credentials": databaseCredentials, "certificates": true}
	if parent == nil {
		// A new database keeps its data directory on a disk of its own, so a
		// branch can later copy only that disk. A branch keeps its parent's layout.
		size := 20
		if db["data_disk_gb"] != nil {
			size = integer(db["data_disk_gb"])
		}
		if size < minDataDiskGB || size > maxDataDiskGB {
			fail("invalid", fmt.Sprintf("database.data_disk_gb must be from %d to %d", minDataDiskGB, maxDataDiskGB), D{"recovery": "revise_request"})
		}
		m["data_disk_gb"] = size
		record["data_disk"] = true
		setup = append(setup, "", "data")
	} else if dataDiskDatabase(parent) {
		// The copy of the parent's data disk, at its size. First boot finds
		// the filesystem by its label and mounts it; it never makes one.
		m["data_disk_gb"] = integer(parent["data_disk_gb"])
		record["data_disk"] = true
		setup = append(setup, "data")
	}
	m["runcmd"] = append([]any{setup}, arr(m["runcmd"])...)
	m["health_checks"] = append(arr(m["health_checks"]), D{"type": "tcp", "port": 5432})
	// certificates: first boot includes the certificate rules (#644); an
	// older database does not, so database_access refuses it.
	m["database"] = record
	if parent != nil {
		obj(m["database"])["branch_of"] = parent["name"]
	}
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
		// Its reporter was copied when it was made: one from before #1257
		// never asks for a certificate, so the grant would never work. A
		// machine that has not reported yet runs the current one.
		if r := e.S.guestReport(c["vmid"]); r.ReportedAt != nil && !r.DatabaseCertificates {
			fail("invalid", "This machine's guest reporter predates database certificates and would never fetch one; recreate the machine, or connect with the password in "+databaseCredentials, D{"recovery": "revise_request", "machine": c["name"]})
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

// PerformBranchCopy copies a database branch's disk with the writer released
// (#1260): the copy of a large disk takes minutes, and every other tenant's
// operations would wait behind it. machine_create already took the record
// and its quota; the node copies the disk under that machine's lock only,
// then the writer provisions the copy as a retried create would, and the
// branch is waited for like any new machine. A restarted job copies again,
// which the node answers at once once the copy is there. For a parent with a
// data disk (#1378) there are two steps: branch_copy makes a clean boot disk
// from the template, and branch_data_copy copies the parent's data disk.
func (e *Execution) PerformBranchCopy() {
	m := find(e.S.Objects("machines"), func(m D) bool { return m["operation_id"] == e.Op["id"] && m["branch_copy"] != nil })
	if m == nil {
		return
	}
	func() {
		e.P.writer.Lock()
		defer e.P.writer.Unlock()
		e.Op["phase"] = "copying_database"
		e.P.Operations.Save(e.Op)
	}()
	identity := machineIdentity(m)
	current := func() D {
		c := e.S.Get("machines", str(m["vmid"]))
		if c == nil || !equal(machineIdentity(c), identity) {
			fail("conflict", "The branch was deleted while its disk was copied")
		}
		return c
	}
	copyDisks := func() {
		e.Call(D{"op": "branch_copy", "machine": m})
		if obj(m["branch_of"])["data_disk"] == true {
			e.Call(D{"op": "branch_data_copy", "machine": m})
		}
	}
	if err := attempt(copyDisks); err != nil {
		if e.Ctx.Err() != nil {
			// A shutdown cut the call: the restarted job copies again.
			panic(err)
		}
		e.P.writer.Lock()
		defer e.P.writer.Unlock()
		if c := e.S.Get("machines", str(m["vmid"])); c != nil && equal(machineIdentity(c), identity) {
			c["state"] = "error"
			e.Put("machines", c["vmid"], integer(c["tenant_n"]), c)
		}
		panic(err)
	}
	func() {
		e.P.writer.Lock()
		defer e.P.writer.Unlock()
		m = current()
		// The mark stays until create has configured the copy: a restart
		// or a retry after a failed create comes back here, not to a
		// record that looks provisioned.
		m["branch_copy"] = "copied"
		e.Provision(m, false)
		delete(m, "branch_copy")
		e.Put("machines", m["vmid"], integer(m["tenant_n"]), m)
		// Jobs on the branch wait for its readiness, as for any new machine.
		e.Op["phase"] = "waiting_for_guest"
		e.P.Operations.Save(e.Op)
	}()
	e.WaitReady(m, "")
}

func init() {
	registerPhases(Phases{Perform: (*Execution).PerformBranchCopy}, "machine_create")
}
