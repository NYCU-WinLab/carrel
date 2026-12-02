package carrel

import "regexp"

// A database machine (#644) is a VM that installs PostgreSQL at its first
// boot. It is an ordinary machine otherwise: get, list, resize, delete and
// backups act on it as on any other.

var databaseName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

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
printf 'host all all 0.0.0.0/0 scram-sha-256\nhost all all ::/0 scram-sha-256\n' >> "$dir/pg_hba.conf"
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
	if !databaseName.MatchString(name) {
		fail("invalid", "database.name must match ^[a-z][a-z0-9_]{0,31}$", D{"recovery": "revise_request"})
	}
	if name == "postgres" || name == "user" {
		fail("invalid", "database.name cannot be "+name, D{"recovery": "revise_request"})
	}
	if m["kind"] != "vm" || m["image"] != "debian-13-minimal" && m["image"] != "debian-13" {
		fail("invalid", "A database is a Debian 13 VM; leave kind and image unset", D{"recovery": "revise_request"})
	}
	m["packages"] = append(arr(m["packages"]), "postgresql")
	m["runcmd"] = append(arr(m["runcmd"]), []any{"sh", "-c", databaseSetup, "carrel-database", name})
	m["health_checks"] = append(arr(m["health_checks"]), D{"type": "tcp", "port": 5432})
	m["database"] = D{"engine": "postgresql", "name": name, "user": name, "port": 5432, "credentials": databaseCredentials}
	return m
}
