package carrel

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// A feature is a group of tools a site may lack (PLAN 8.5). check names why
// this site lacks it, or returns "" when it has it. Every site has the core.
type feature struct {
	name  string
	tools []string
	check func(p *Platform, s site) string
	// onMachine is a feature used on the site of the machine a call names:
	// the tool's handler checks that site (requireAt), and the gate before
	// it only needs some site to have the feature.
	onMachine bool
	// row is the row of "Turn a feature on" in docs/operator-handbook.md
	// that switches the feature on, or "" for one no setting switches.
	row string
}

// features are decided from the configuration and the plugins the nodes
// last reported, so catalog_get and the gate never call a node.
var features = []feature{
	// Guest storage is a ZFS pool or an LVM thin pool (node-agent.py), and
	// both take snapshots, so every site has it.
	{"snapshot", []string{"snapshot_create", "snapshot_list", "snapshot_delete", "snapshot_rollback"}, func(*Platform, site) string { return "" }, true, ""},
	// Freezing runs in the freeze plugin (#720): its Probe says why a node
	// cannot, such as no backup storage or a token that lacks a privilege.
	{"machine_freeze", []string{"machine_freeze", "machine_thaw"}, func(p *Platform, s site) string { return p.freezeProblem(s) }, true, "Freeze"},
	// node_undrain stays open: it undoes a drain made when there were more nodes.
	{"machine_migrate", []string{"machine_migrate", "node_drain"}, func(p *Platform, s site) string {
		if len(s.Nodes) < 2 {
			return "The site has one node, so there is nowhere to move a machine"
		}
		return ""
	}, true, ""},
	{"image_import", []string{"image_import", "iso_import"}, func(p *Platform, s site) string {
		if !s.Fetch {
			return "The site has no image fetcher (fetch)"
		}
		return ""
	}, false, ""},
	// Every published name is served by the HTTPS gateway, a name in an
	// added zone too. Listing and removing stay open.
	{"domains", []string{"domain_add", "domain_request", "domain_transfer", "domain_proxy", "zone_add"}, func(p *Platform, s site) string {
		if s.PublicAddress == "" {
			return noPublicAddress
		}
		if s.NoGateway {
			return "The site has no HTTPS gateway (no_gateway), so it cannot serve a name; SRV names still work (srv_names)"
		}
		return ""
	}, false, "Public entry"},
	// An SRV name points at a public port the node forwards: it needs the
	// public address and DNS, not the gateway (#1005). domain_request with
	// kind srv and domain_add of a name under an SRV grant use this one
	// instead of domains (srvCall).
	{"srv_names", []string{}, func(p *Platform, s site) string {
		if s.PublicAddress == "" {
			return noPublicAddress
		}
		return ""
	}, false, "Public entry"},
	// No tool is closed by this one: a name in a zone an admin added
	// (zone_add) needs no site zone, and a name that does fails where it
	// is refused where it is planned (requireSiteNames).
	{"site_names", []string{}, func(p *Platform, s site) string {
		if p.Config.dnsOff() {
			return noDNSProvider
		}
		return ""
	}, false, "DNS provider and ACME"},
	{"services", []string{"service_deploy"}, func(p *Platform, s site) string {
		if len(s.ServiceHosts) == 0 {
			return "The site has no service host (service_hosts)"
		}
		return ""
	}, false, "Services"},
	// machine_create ipv6=true refuses on its own; this says so up front.
	{"ipv6", []string{}, func(p *Platform, s site) string {
		if s.IPv6Prefix == "" {
			return "The site has no routed IPv6 prefix (ipv6_prefix)"
		}
		return ""
	}, false, "IPv6"},
	// Every site with a public address serves client VPNs: there is no
	// setting, only the UDP ports an upstream firewall may drop.
	{"client_vpn", []string{"vpn_client_add"}, func(p *Platform, s site) string {
		if s.PublicAddress == "" {
			return noPublicAddress
		}
		return ""
	}, false, "Client VPN"},
	// Ports and public addresses forward from the public address (#1252).
	// Listing and closing stay open.
	{"public_entry", []string{"port_open", "port_request", "public_ip_request", "public_ip_bind"}, func(p *Platform, s site) string {
		if s.PublicAddress == "" {
			return noPublicAddress
		}
		return ""
	}, false, "Public entry"},
}

// reason is why site s lacks f, or "". A private site has none of these
// yet (PLAN 8.4, #1098): each needs a node plugin, a gateway or a fetcher
// that only the lab runs, and its host is its owner's.
func (f feature) reason(p *Platform, s site) string {
	if s.Kind == siteKindPrivate {
		return "A private site does not offer this"
	}
	return f.check(p, s)
}

// noPublicAddress is why a site reached on its private network alone offers
// no public entry (#1252).
const noPublicAddress = "The site has no public address (public_address), so nothing reaches it from the internet"

// noDNSProvider is why a site cannot publish names under its own domain.
const noDNSProvider = "The site has no DNS provider (cloudflare_zone, cloudflare_token), so it cannot publish a name under its own domain"

// turnOn names the handbook row that switches a feature on, for an
// operator who reads catalog_get after the minimal install (#1254).
func turnOn(row string) string {
	return "Operator handbook, Turn a feature on: " + row
}

// sites is what catalog_get shows: each site and, for every feature, whether
// it has it and why not.
func (p *Platform) sites() []D {
	list := []D{}
	for _, s := range p.Sites() {
		out := D{}
		for _, f := range features {
			if reason := f.reason(p, s); reason != "" {
				off := D{"available": false, "reason": reason, "tools": f.tools}
				if f.row != "" && s.Kind != siteKindPrivate {
					off["turn_on"] = turnOn(f.row)
				}
				out[f.name] = off
			} else {
				out[f.name] = D{"available": true, "tools": f.tools}
			}
		}
		list = append(list, D{"name": s.Name, "features": out, "plugins": p.pluginCatalog(s)})
	}
	return list
}

// A module is an optional part of the control plane itself, not of a site
// (core boundary, 2026-11-29): one answer whatever the site.
type module struct {
	name  string
	check func(p *Platform) string
	row   string
}

var modules = []module{
	{"agent_certificates", func(p *Platform) string {
		if p.Config.AgentClientCAFile == "" {
			return "Node agents sign in with a token, not a step-ca certificate (agent_identity in the site file)"
		}
		return ""
	}, "Agent certificates"},
	{"backup_host", func(p *Platform) string { return p.backupHostProblem() }, "Control plane backup host"},
	{"netbox", func(p *Platform) string {
		switch _, on, err := p.netboxConfig(); {
		case err != nil:
			return "NetBox sync is misconfigured: " + err.Error()
		case !on:
			return "NetBox sync is off (netbox.enabled), so no public IP pool either"
		}
		return ""
	}, "NetBox"},
	{"telemetry", func(p *Platform) string {
		if p.Config.TelemetryURL == "" {
			return "No telemetry collector (telemetry_url)"
		}
		return ""
	}, "Telemetry"},
	{"ssh_user_ca", func(p *Platform) string {
		if p.Config.SSHUserCA == "" {
			return "New machines trust no lab SSH user CA (ssh_user_ca)"
		}
		return ""
	}, "Lab SSH user CA"},
	{"portal_keys", func(p *Platform) string {
		if p.Config.PortalKeysURL == "" {
			return "Creation does not fetch members' keys from a portal (portal_keys_url)"
		}
		return ""
	}, "Portal keys"},
	{"alumni_schedule", func(p *Platform) string {
		if p.Config.KeycloakURL == "" {
			return "Departed members' tenants are not suspended on a schedule (keycloak_url and its 3 keys)"
		}
		return ""
	}, "Alumni schedule"},
}

// controlPlane is what catalog_get shows for the modules. Each check reads
// the configuration or a file as it is now: a deploy that changes the site
// file need not restart carrel.
func (p *Platform) controlPlane() D {
	out := D{}
	for _, m := range modules {
		if reason := m.check(p); reason != "" {
			out[m.name] = D{"available": false, "reason": reason, "turn_on": turnOn(m.row)}
		} else {
			out[m.name] = D{"available": true}
		}
	}
	return out
}

// backupHostProblem is why the nightly backup has nowhere to go: no
// HostName for the alias carrel-backup in the control plane's ssh_config,
// which configure-nodes.py writes from the site file's backup_target or an
// operator writes by hand.
func (p *Platform) backupHostProblem() string {
	const none = "The control plane has no backup host (backup_target in the site file)"
	b := p.Backend
	if r, ok := b.(*RoutedBackend); ok {
		b = r.SSH
	}
	ssh, ok := b.(*SSHBackend)
	if !ok || ssh.Config == "" {
		return none
	}
	f, err := os.Open(ssh.Config)
	if err != nil {
		return none
	}
	defer f.Close()
	if sshHostHasName(bufio.NewScanner(f), "carrel-backup") {
		return ""
	}
	return none
}

// sshHostHasName reports whether a Host section naming alias sets HostName.
func sshHostHasName(lines *bufio.Scanner, alias string) bool {
	in := false
	for lines.Scan() {
		fields := strings.Fields(strings.ReplaceAll(lines.Text(), "=", " "))
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "host":
			in = false
			for _, pattern := range fields[1:] {
				in = in || pattern == alias
			}
		case "match":
			in = false
		case "hostname":
			if in && len(fields) > 1 {
				return true
			}
		}
	}
	return false
}

// siteChoices are the features a site lacks because its operator chose so,
// not because something broke: a refusal for one is the member's to act on
// and stays out of the alerts (failureLevel).
var siteChoices = map[string]bool{"domains": true, "srv_names": true, "site_names": true, "public_entry": true, "client_vpn": true}

// srvCall is a call the gate checks against srv_names, not domains: a
// domain_request of kind srv, or a domain_add by name, whose grant's kind
// domainName checks once the tenant is known (#1005).
func srvCall(tool string, a D) bool {
	switch tool {
	case "domain_request":
		return str(a["kind"]) == "srv"
	case "domain_add":
		return a["name"] != nil && a["sub"] == nil
	}
	return false
}

// requireFeature fails a tool whose feature the site lacks, naming the
// sites that have it.
func (p *Platform) requireFeature(tool string, at ...site) {
	for _, f := range features {
		for _, t := range f.tools {
			if t == tool {
				p.require(f, at...)
			}
		}
	}
}

// requireNamed is requireFeature for what no tool name decides: a request
// that reaches the feature through another tool or an HTTP endpoint.
func (p *Platform) requireNamed(name string, at ...site) {
	for _, f := range features {
		if f.name == name {
			p.require(f, at...)
		}
	}
}

// requireAt fails when site s lacks the named feature: the check a
// handler makes once it knows the machine's site.
func (p *Platform) requireAt(name string, s site) { p.requireNamed(name, s) }

// require checks f on the site given; with none, on the home site, or for a
// feature used on a machine's site, on any site, since the handler checks
// the machine's own.
func (p *Platform) require(f feature, at ...site) {
	s := p.home()
	if len(at) > 0 {
		s = at[0]
	} else if f.onMachine {
		for _, each := range p.Sites() {
			if f.reason(p, each) == "" {
				return
			}
		}
	}
	reason := f.reason(p, s)
	if reason == "" {
		return
	}
	have := []string{}
	for _, s := range p.sites() {
		if obj(obj(s["features"])[f.name])["available"] == true {
			have = append(have, str(s["name"]))
		}
	}
	fail("unsupported", fmt.Sprintf("This site does not support %s: %s", f.name, reason),
		D{"feature": f.name, "site": s.Name, "sites_with_feature": have, "recovery": "revise_request"})
}

// GatewayConflict names what a site configured with no gateway still holds
// that only a gateway serves. The service does not start with it: a name
// nobody serves would stay listed as published (#991). Grants and the names
// a delegated grant agreed to are not counted: no tool removes them, nothing
// serves or publishes them with no gateway, and they lapse with their grant.
func GatewayConflict(s *Store, c Config) string {
	if !c.NoGateway {
		return ""
	}
	// An SRV name needs no gateway (#1005): only the others count.
	srv := map[string]bool{}
	for _, g := range s.Objects("domain_grants") {
		if g["kind"] == "srv" {
			srv[str(g["id"])] = true
		}
	}
	if n := len(filter(s.Objects("domains"), func(d D) bool { return !srv[str(d["grant"])] })); n > 0 {
		return fmt.Sprintf("no_gateway is set and %d published names remain; remove them with domain_remove first, or unset no_gateway", n)
	}
	return ""
}
