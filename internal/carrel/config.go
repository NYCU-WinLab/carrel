package carrel

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/crypto/acme"
)

// Config is the control plane's configuration, /etc/carrel/config.json.
// It is decoded once at startup; an unknown key or a missing required value
// is a startup error, not an empty string at run time (#189). Sections that
// an integration reads on its own (netbox, vm_environment) stay maps until
// that integration moves to its own package.
type Config struct {
	Origin string `json:"origin"`
	Issuer string `json:"issuer"`
	// OIDC names the claims and groups of the provider at Issuer (#654).
	OIDC          OIDCConfig `json:"oidc,omitempty"`
	Database      string     `json:"database"`
	PublicAddress string     `json:"public_address"`
	// SkillsHidden lists skills that skills_list and skill_get do not show,
	// so a bench can hide one for its control arm. It is server config, not a
	// tool argument, so the agent under test cannot see or change its arm.
	SkillsHidden []string `json:"skills_hidden,omitempty"`
	// Site names this control plane's site in catalog_get and in the owner
	// tag of its DNS records, such as b09.
	Site string `json:"site,omitempty"`
	// Domain is the site's own DNS zone: tenants get *.<slug>.<domain>.
	// Required (#1251).
	Domain string `json:"domain,omitempty"`
	// DomainIsPublicSuffix says domain is on the Public Suffix List, so each
	// tenant's <slug>.<domain> is its own registered domain at Let's Encrypt
	// and has its own certificate limits. Default false.
	DomainIsPublicSuffix bool `json:"domain_is_public_suffix,omitempty"`
	// PublicHost is the name members reach SSH ports and the jump host
	// at. Empty: carrel.<domain>.
	PublicHost string       `json:"public_host,omitempty"`
	Nodes      []NodeConfig `json:"nodes"`
	SSHConfig  string       `json:"ssh_config,omitempty"`

	CloudflareZone  string `json:"cloudflare_zone,omitempty"`
	CloudflareToken string `json:"cloudflare_token,omitempty"`
	CloudflareAPI   string `json:"cloudflare_api,omitempty"`
	CertificateDir  string `json:"certificate_dir,omitempty"`
	ZoneDir         string `json:"zone_dir,omitempty"`
	SourceDir       string `json:"source_dir,omitempty"`
	// Import* tell a source's Proxmox where machine_import moves a guest to
	// (PLAN 10.6): the target node's API address (host or host:port), the
	// configured node behind that address (remote migration lands the guest
	// there, so the import is admitted only on it), an API token on the
	// target (its secret is the file _target.secret in SourceDir), the
	// node's certificate fingerprint and the directory storage offline
	// volumes land on before they move to the guest storage. The guest
	// joins its tenant's bridge.
	ImportTargetEndpoint    string `json:"import_target_endpoint,omitempty"`
	ImportTargetNode        string `json:"import_target_node,omitempty"`
	ImportTargetTokenID     string `json:"import_target_token_id,omitempty"`
	ImportTargetFingerprint string `json:"import_target_fingerprint,omitempty"`
	ImportHopStorage        string `json:"import_hop_storage,omitempty"`
	ACMEDirectory           string `json:"acme_directory,omitempty"`
	ACMEEmail               string `json:"acme_email,omitempty"`

	// PortalKeysURL is the portal service that serves members' SSH keys,
	// e.g. https://portal.winlab.tw/api/ssh-keys/services/carrel, and
	// PortalKeysTokenFile holds its read key. Empty: creation never asks
	// the portal.
	PortalKeysURL       string `json:"portal_keys_url,omitempty"`
	PortalKeysTokenFile string `json:"portal_keys_token_file,omitempty"`

	// SSHUserCA is the lab SSH user CA public key, one authorized_keys line
	// (ca.winlab.tw). Set: every new VM and CT also trusts certificates it
	// signs for the creator's Keycloak username. Empty: keys only.
	SSHUserCA string `json:"ssh_user_ca,omitempty"`

	// KeycloakURL is the Keycloak base URL, e.g. https://sso.winlab.tw, and
	// KeycloakRealm, KeycloakClientID and KeycloakClientSecretFile name the
	// service client that may view users. All empty: no username resolves to
	// a sub. Partly set is a startup error.
	KeycloakURL              string `json:"keycloak_url,omitempty"`
	KeycloakRealm            string `json:"keycloak_realm,omitempty"`
	KeycloakClientID         string `json:"keycloak_client_id,omitempty"`
	KeycloakClientSecretFile string `json:"keycloak_client_secret_file,omitempty"`
	// AlumniGroup is the group that ends a membership in the alumni check
	// (#1268); any other group beside it under the same parent keeps it.
	// Default lab-member/alumni, WinLab's.
	AlumniGroup string `json:"alumni_group,omitempty"`

	// TelemetryURL is any OTLP/HTTP collector, e.g. https://otel.example:4318:
	// WARN and ERROR log records, each node's capacity and one span per tool
	// call go to its /v1/logs, /v1/metrics and /v1/traces. TelemetryTokenFile
	// holds a bearer token, optional. Empty URL: nothing leaves the control plane.
	TelemetryURL       string `json:"telemetry_url,omitempty"`
	TelemetryTokenFile string `json:"telemetry_token_file,omitempty"`

	// IPv6Prefix is the site's tenant pool (issue #142, sites/<site>/cluster.json
	// ipv6.tenants, by default the first /48 of ipv6.prefix). Empty: machines
	// have IPv4 only and machine_create refuses ipv6.
	IPv6Prefix string `json:"ipv6_prefix,omitempty"`

	HostedRedirects []string `json:"hosted_redirects,omitempty"`
	SSHJump         bool     `json:"ssh_jump,omitempty"`
	// JumpAccessTokenFile holds the shared token the jump host's sshd helper
	// sends to POST /internal/jump-access. Empty: the endpoint refuses every call.
	JumpAccessTokenFile string `json:"jump_access_token_file,omitempty"`
	Fetch               bool   `json:"fetch,omitempty"`
	// NoGateway is a site whose CT 101 runs the tenant resolver alone, with
	// no HTTPS gateway (#991): the sync carries the hosts file only, and
	// nothing that publishes a name is offered. Absent means a gateway.
	NoGateway bool `json:"no_gateway,omitempty"`

	// BackupStorage and FreezeVerifyWait are read and ignored since #720:
	// the freeze plugin's environment names the storage and the wait. A
	// config that still sets them loads, so a rollback needs no edit.
	BackupStorage    string   `json:"backup_storage,omitempty"`
	FreezeRelease    []string `json:"freeze_release,omitempty"` // nil: the default list
	FreezeVerifyWait int      `json:"freeze_verify_wait,omitempty"`
	FrozenTotalGB    float64  `json:"frozen_total_gb,omitempty"`

	GuestReadyTimeout         int     `json:"guest_ready_timeout,omitempty"`
	ApplicationReadyTimeout   int     `json:"application_ready_timeout,omitempty"`
	GuestPollInterval         int     `json:"guest_poll_interval,omitempty"`
	MigrationSlotRetrySeconds float64 `json:"migration_slot_retry_seconds,omitempty"`
	MigrationBwlimitKiB       int     `json:"migration_bwlimit_kib,omitempty"`

	MaxPendingOperations int `json:"max_pending_operations,omitempty"`
	// AlumniGraceDays is how long machines of an alumni tenant keep
	// running after the grace starts, before they are stopped. 0: 30.
	AlumniGraceDays int `json:"alumni_grace_days,omitempty"`
	// CertificateBudget stops new certificates once this many were issued
	// in the last 7 days. 0: 30. Valid values are 1 to 50.
	CertificateBudget          int `json:"certificate_budget,omitempty"`
	MaxTenantPendingOperations int `json:"max_tenant_pending_operations,omitempty"`

	AppsDir               string `json:"apps_dir,omitempty"`
	AppsDiskHeadroomBytes *int64 `json:"apps_disk_headroom_bytes,omitempty"` // nil: diskHeadroom
	DeploydBinary         string `json:"deployd_binary,omitempty"`
	// GitLabIssuers are the GitLab instances whose CI tokens can deploy an
	// app, as https origins. nil: gitlab.com only; [] turns GitLab off.
	GitLabIssuers []string `json:"gitlab_issuers,omitempty"`

	ServiceHosts []ServiceHostConfig `json:"service_hosts,omitempty"`
	// AgentListen is the address of the TLS listener node agents connect
	// to, such as 10.200.0.3:8443, with the certificate and key it serves.
	// Agents pin the CA of that certificate.
	AgentListen   string `json:"agent_listen,omitempty"`
	AgentCertFile string `json:"agent_cert_file,omitempty"`
	AgentKeyFile  string `json:"agent_key_file,omitempty"`
	// AgentClientCAFile is the lab root that agents' client certificates
	// chain to, and AgentProvisioner the credential id (key id) of the
	// step-ca provisioner that issues them (#601).
	AgentClientCAFile string `json:"agent_client_ca_file,omitempty"`
	AgentProvisioner  string `json:"agent_provisioner,omitempty"`
	// PairingListen is the public pairing listener (#1092): the agent of a
	// member's private site redeems its pairing token there, reached through
	// a DNAT from the lab public address, never through the gateway.
	// PairingURL is what that agent dials, such as https://140.113.60.184:8444.
	// The listener serves PairingCertFile, which must chain to PairingCAFile
	// and name PairingURL's host; the pairing code pins that CA by its
	// SHA-256. All 5 are set together or not at all.
	PairingListen   string `json:"pairing_listen,omitempty"`
	PairingURL      string `json:"pairing_url,omitempty"`
	PairingCertFile string `json:"pairing_cert_file,omitempty"`
	PairingKeyFile  string `json:"pairing_key_file,omitempty"`
	PairingCAFile   string `json:"pairing_ca_file,omitempty"`
	// PrivateSiteCACertFile and PrivateSiteCAKeyFile are the CA that signs
	// private site agents' client certificates (#1153), set together. It is
	// neither the lab step-ca nor the pairing CA.
	PrivateSiteCACertFile string `json:"private_site_ca_cert_file,omitempty"`
	PrivateSiteCAKeyFile  string `json:"private_site_ca_key_file,omitempty"`
	// DatabaseCACertFile and DatabaseCAKeyFile are the CA that signs the
	// certificates database machines and their clients use (#644).
	DatabaseCACertFile string `json:"database_ca_cert_file,omitempty"`
	DatabaseCAKeyFile  string `json:"database_ca_key_file,omitempty"`
	// SiteMarksFile keeps the next private site id and octet outside the
	// store, so a restore of an older store never hands them out again
	// (#1155). It defaults to site-marks.json next to the database.
	SiteMarksFile string `json:"site_marks_file,omitempty"`
	// ServiceEnvKey encrypts services' environment values at rest: 32
	// bytes in standard base64. Without it service_env is unavailable.
	ServiceEnvKey string `json:"service_env_key,omitempty"`
	// ServiceEnvOldKeys are earlier service_env_key values, in the same
	// form. They only open values; new values are sealed with
	// service_env_key. Keep an old key until nothing sealed with it is left.
	ServiceEnvOldKeys []string `json:"service_env_old_keys,omitempty"`

	// WebhookBlockedRanges are CIDR ranges webhooks must not reach, on top
	// of the private and reserved ones: the site's public pool and IPv6
	// prefix, for services that trust the lab's own addresses.
	WebhookBlockedRanges []string `json:"webhook_blocked_ranges,omitempty"`

	VMEnvironment D `json:"vm_environment,omitempty"`
	NetBox        D `json:"netbox,omitempty"`

	// Sites lists the sites by name, in place of the flat site keys (site,
	// public_address, nodes, fetch, no_gateway, service_hosts, ipv6_prefix),
	// PLAN 8.4 (#1036). A config lists 1 until each site has its own
	// desired state and exit node.
	Sites []SiteConfig `json:"sites,omitempty"`
}

// SiteConfig is one site of a config that lists them: one Proxmox cluster,
// its nodes and what it has.
type SiteConfig struct {
	Name          string              `json:"name"`
	PublicAddress string              `json:"public_address"`
	Nodes         []NodeConfig        `json:"nodes"`
	Fetch         bool                `json:"fetch,omitempty"`
	NoGateway     bool                `json:"no_gateway,omitempty"`
	ServiceHosts  []ServiceHostConfig `json:"service_hosts,omitempty"`
	IPv6Prefix    string              `json:"ipv6_prefix,omitempty"`
}

// NodeConfig names a node and the SSH target that reaches it.
type NodeConfig struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	// Transport is how the control plane reaches the node: "ssh" (the
	// default) or "agent", where the node's carrel-agent connects out to
	// agent_listen and pulls its jobs (PLAN 8.6).
	Transport string `json:"transport,omitempty"`
	// AgentTokenSHA256 is the SHA-256 of the agent's token, and AgentSource
	// the address its connections come from; both must match.
	AgentTokenSHA256 string `json:"agent_token_sha256,omitempty"`
	AgentSource      string `json:"agent_source,omitempty"`
	// AgentCertificate is the name the agent's client certificate must
	// carry, such as carrel01.b09.agent.carrel.winlab.tw. When it is set the
	// agent signs in with that certificate and its token is refused (#601).
	AgentCertificate string `json:"agent_certificate,omitempty"`
}

// Defaults that the readers used to supply at each call site.
const (
	defaultCloudflareAPI     = "https://api.cloudflare.com/client/v4"
	defaultCertificateDir    = "/var/lib/carrel/certificates"
	defaultZoneDir           = "/var/lib/carrel/zones"
	defaultSourceDir         = "/var/lib/carrel/sources"
	defaultAppsDir           = "/var/lib/carrel/apps"
	defaultDeploydBinary     = "/usr/local/lib/carrel/carrel-deployd"
	defaultFreezeWait        = 1800
	defaultGuestReady        = 900
	defaultAppReady          = 120
	defaultGuestPoll         = 3
	defaultSlotRetry         = 15.0
	defaultBwlimitKiB        = 51200
	defaultMaxPending        = 256
	defaultTenantPending     = 16
	defaultAlumniGrace       = 30
	defaultCertificateBudget = 30
)

// LoadConfig decodes and validates a configuration file.
func LoadConfig(content []byte) (Config, error) {
	var c Config
	if CheckingConfig {
		content = renameUpgradedKeys(content)
	}
	dec := json.NewDecoder(bytes.NewReader(content))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("invalid configuration: %w", err)
	}
	c = c.WithDefaults()
	if err := c.Validate(); err != nil {
		return c, err
	}
	// One site is the flat config, so the platform is built as from one.
	// Two or more stay listed (main refuses them until step 3 of #1036).
	if len(c.Sites) == 1 {
		c = c.fold(c.Sites[0])
	}
	return c, nil
}

// upgradedKeys are the keys install-control.py renames when it activates a
// release (RENAMED_KEYS there). -check-config reads the file before that
// step (#1268), so it reads them under their new names.
var upgradedKeys = map[string]string{
	"function_hosts":        "service_hosts",
	"function_env_key":      "service_env_key",
	"function_env_old_keys": "service_env_old_keys",
}

// renameUpgradedKeys renames the top-level upgradedKeys as activation does:
// a key already under the new name wins. Content that is not a JSON object
// comes back unchanged, for the decoder to refuse.
func renameUpgradedKeys(content []byte) []byte {
	var top map[string]json.RawMessage
	if json.Unmarshal(content, &top) != nil || top == nil {
		return content
	}
	changed := false
	for before, after := range upgradedKeys {
		if value, ok := top[before]; ok {
			delete(top, before)
			if _, taken := top[after]; !taken {
				top[after] = value
			}
			changed = true
		}
	}
	if !changed {
		return content
	}
	out, err := json.Marshal(top)
	if err != nil {
		return content
	}
	return out
}

// fold is the config with the site's keys in the flat fields and no list.
func (c Config) fold(s SiteConfig) Config {
	c.Sites, c.Site, c.PublicAddress, c.Nodes, c.Fetch, c.NoGateway, c.ServiceHosts, c.IPv6Prefix = nil, s.Name, s.PublicAddress, s.Nodes, s.Fetch, s.NoGateway, s.ServiceHosts, s.IPv6Prefix
	return c
}

// WithDefaults fills every optional value the control plane reads.
func (c Config) WithDefaults() Config {
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	defInt := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	if c.Database != "" && c.Database != ":memory:" {
		def(&c.SiteMarksFile, filepath.Join(filepath.Dir(c.Database), "site-marks.json"))
	}
	def(&c.CloudflareAPI, defaultCloudflareAPI)
	if c.Domain != "" {
		def(&c.PublicHost, "carrel."+c.Domain)
		// The control plane's own name, public or private (#1252).
		def(&c.Origin, "https://carrel."+c.Domain)
	}
	def(&c.CertificateDir, defaultCertificateDir)
	def(&c.ZoneDir, defaultZoneDir)
	def(&c.SourceDir, defaultSourceDir)
	def(&c.ImportHopStorage, "local")
	def(&c.AppsDir, defaultAppsDir)
	def(&c.DeploydBinary, defaultDeploydBinary)
	def(&c.ACMEDirectory, acme.LetsEncryptURL)
	defInt(&c.FreezeVerifyWait, defaultFreezeWait)
	defInt(&c.GuestReadyTimeout, defaultGuestReady)
	defInt(&c.ApplicationReadyTimeout, defaultAppReady)
	defInt(&c.GuestPollInterval, defaultGuestPoll)
	defInt(&c.MigrationBwlimitKiB, defaultBwlimitKiB)
	defInt(&c.MaxPendingOperations, defaultMaxPending)
	defInt(&c.MaxTenantPendingOperations, defaultTenantPending)
	defInt(&c.AlumniGraceDays, defaultAlumniGrace)
	defInt(&c.CertificateBudget, defaultCertificateBudget)
	if c.MigrationSlotRetrySeconds == 0 {
		c.MigrationSlotRetrySeconds = defaultSlotRetry
	}
	if c.VMEnvironment == nil {
		c.VMEnvironment = D{}
	}
	if c.GitLabIssuers == nil {
		c.GitLabIssuers = []string{gitlabCom}
	}
	c.OIDC = c.OIDC.WithDefaults()
	return c
}

// dnsOff reports a site with no DNS provider: neither the zone nor its token
// is set. Then nothing under the site's domain is published or checked, and
// the control plane's own certificate is the operator's to provide. One of
// the two set without the other is a mistake, not a choice, and keeps failing
// where it is used.
func (c Config) dnsOff() bool {
	return c.CloudflareZone == "" && c.CloudflareToken == ""
}

// HasDNSProvider is false on a site that runs with no DNS provider.
func (c Config) HasDNSProvider() bool { return !c.dnsOff() }

// CheckingConfig is set by carrel -check-config: the file is checked before
// the install, so files that the install itself writes may be missing.
var CheckingConfig bool

// Validate is what main checks before anything opens (ValidateNodes before #189).
var sitePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func (c Config) Validate() error {
	if len(c.Sites) > 0 {
		if c.Site != "" || c.PublicAddress != "" || len(c.Nodes) > 0 || c.Fetch || c.NoGateway || len(c.ServiceHosts) > 0 || c.IPv6Prefix != "" {
			return errors.New("sites replaces site, public_address, nodes, fetch, no_gateway, service_hosts and ipv6_prefix: set one or the other")
		}
		// Each site is checked as the flat config it would be alone; the
		// names and the nodes must also keep apart across sites.
		sites, nodes := map[string]bool{}, map[string]bool{}
		for _, s := range c.Sites {
			if s.Name == "" {
				return errors.New("each site needs a name")
			}
			if !sitePattern.MatchString(s.Name) {
				return fmt.Errorf("site %q must be a lower-case DNS label of up to 32 characters, such as b09", s.Name)
			}
			if sites[s.Name] {
				return fmt.Errorf("duplicate site %s", s.Name)
			}
			sites[s.Name] = true
			if len(s.Nodes) == 0 {
				return fmt.Errorf("site %s: nodes must list at least one node", s.Name)
			}
			for _, n := range s.Nodes {
				if nodes[n.Name] {
					return fmt.Errorf("site %s: duplicate node %s", s.Name, n.Name)
				}
				nodes[n.Name] = true
			}
			if err := c.fold(s).Validate(); err != nil {
				return fmt.Errorf("site %s: %w", s.Name, err)
			}
		}
		return nil
	}
	// No public address is a site reached on its private network alone
	// (#1252): public entry is off and SSH goes through the jump host.
	if ip, err := netip.ParseAddr(c.PublicAddress); c.PublicAddress != "" && (err != nil || !ip.Is4()) {
		return errors.New("public_address must be an IPv4 address")
	}
	// The guest firewall admits SSH from the tenant and the infra
	// containers only: with no public port, the jump host is the way in.
	if c.PublicAddress == "" && !c.SSHJump {
		return errors.New("a site with no public_address needs ssh_jump: its machines have no public SSH port")
	}
	if c.CertificateBudget < 0 || c.CertificateBudget > 50 {
		return errors.New("certificate_budget must be 1 to 50")
	}
	if c.OriginHost() == "" {
		return errors.New("origin is required")
	}
	// No default: a wrong zone would name every tenant's hosts and
	// certificates after another organization (#1251).
	if c.Domain == "" {
		return errors.New("domain is required: the DNS zone carrel names hosts under, such as example.org")
	}
	if !zonePattern.MatchString(c.Domain) {
		return errors.New("domain must be a lower-case DNS name, such as example.org")
	}
	// The site's name goes into the owner tag of its DNS records (#828):
	// one DNS label, as configure-nodes.py takes it, keeps tags of two
	// sites apart and inside the provider's comment limit.
	if c.Site != "" && !sitePattern.MatchString(c.Site) {
		return errors.New("site must be a lower-case DNS label of up to 32 characters, such as b09")
	}
	// The gateway builds the origin site in the site's own zone, where its
	// certificate is issued, and refuses any other host (#794).
	if zone := c.Domain; !under(c.OriginHost(), zone) || c.OriginHost() == zone {
		return errors.New("origin must be a host under domain, such as carrel." + zone)
	}
	if c.PublicHost != "" && !zonePattern.MatchString(c.PublicHost) {
		return errors.New("public_host must be a lower-case DNS name, such as carrel.example.org")
	}
	if err := c.OIDC.Validate(); err != nil {
		return err
	}
	// Who may sign in has no default: an empty list would refuse everyone,
	// and the alumni schedule would then suspend every tenant (#1251).
	if c.Issuer != "" && (len(c.OIDC.AdminGroups) == 0 || len(c.OIDC.MemberGroups) == 0) {
		return errors.New("oidc.admin_groups and oidc.member_groups are required with issuer: the groups whose members are admins and members")
	}
	if c.IPv6Prefix != "" {
		if _, err := ipv6Prefix(c.IPv6Prefix); err != nil {
			return err
		}
	}
	// https only: the issuer's endpoints receive codes, refresh tokens and
	// the client secret, and its keys decide who is a member.
	if u, err := url.Parse(c.Issuer); c.Issuer != "" && (err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "") {
		return errors.New("issuer must be an https URL with no query or fragment")
	}
	if c.Database == "" {
		return errors.New("database is required")
	}
	if len(c.Nodes) == 0 {
		return errors.New("nodes must list at least one node")
	}
	if c.PortalKeysURL != "" {
		// https only: the request carries the read key, and the answer
		// decides which keys a machine trusts.
		if u, err := url.Parse(c.PortalKeysURL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return errors.New("portal_keys_url must be an https URL with no query")
		}
		if c.PortalKeysTokenFile == "" {
			return errors.New("portal_keys_url needs portal_keys_token_file")
		}
	}
	if c.SSHUserCA != "" && !sshUserCA.MatchString(c.SSHUserCA) {
		return errors.New("ssh_user_ca must be one SSH public key: type and base64, no comment")
	}
	if c.KeycloakURL != "" || c.KeycloakRealm != "" || c.KeycloakClientID != "" || c.KeycloakClientSecretFile != "" {
		// https only: the request carries the client secret.
		// "?" and "#" are refused as text: url.Parse accepts a bare "?" with an
		// empty RawQuery, which would move the route into the query.
		if u, err := url.Parse(c.KeycloakURL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(c.KeycloakURL, "?#") || strings.Contains(c.KeycloakURL, "/.") {
			return errors.New("keycloak_url must be an https URL with no query, fragment or dot segment")
		}
		if c.KeycloakRealm == "" || c.KeycloakClientID == "" || c.KeycloakClientSecretFile == "" {
			return errors.New("keycloak_url needs keycloak_realm, keycloak_client_id and keycloak_client_secret_file")
		}
		if g := c.AlumniGroup; g != "" && (strings.HasPrefix(g, "/") || strings.HasSuffix(g, "/") || !strings.Contains(g, "/") || strings.ContainsAny(g, "*?[")) {
			return errors.New("alumni_group must be a group path under a parent, such as lab-member/alumni, with no leading or trailing slash or pattern")
		}
		// Sign-in and the alumni check must agree: a group that lets its
		// members sign in cannot also end their membership.
		// Only a configured group is checked: configs from before
		// alumni_group keep working with the default.
		if g := c.AlumniGroup; g != "" && (matchesAny(c.OIDC.AdminGroups, g) || matchesAny(c.OIDC.MemberGroups, g)) {
			return fmt.Errorf("alumni_group %q matches an oidc admin or member group pattern: sign-in would accept the group that the alumni check suspends", g)
		}
		if strings.ContainsAny(c.KeycloakRealm, "/?#\\%") || c.KeycloakRealm == "." || c.KeycloakRealm == ".." || url.PathEscape(c.KeycloakRealm) != c.KeycloakRealm {
			// The lookup sends url.PathEscape(realm); a realm that changes
			// under it (";", space) would not name the issuer's realm.
			return errors.New("keycloak_realm must be a single path segment")
		}
		// Tenant subjects come from tokens of Issuer, so the lookup must
		// address the same realm or no sub would ever match. NewApp trims
		// trailing slashes from Issuer, so compare the same form.
		if strings.TrimRight(c.KeycloakURL, "/")+"/realms/"+c.KeycloakRealm != strings.TrimRight(c.Issuer, "/") {
			return errors.New("keycloak_url and keycloak_realm must form the issuer: keycloak_url + /realms/ + keycloak_realm")
		}
	}
	if c.TelemetryURL != "" {
		u, err := url.Parse(c.TelemetryURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("telemetry_url must be an http or https URL with no query")
		}
		// A token never crosses the network in clear. Without one, http
		// suits a stock collector beside the control plane.
		if c.TelemetryTokenFile != "" && u.Scheme != "https" {
			return errors.New("telemetry_token_file needs an https telemetry_url")
		}
	}
	names, targets := map[string]bool{}, map[string]bool{}
	for _, n := range c.Nodes {
		if !nodeName.MatchString(n.Name) || !nodeName.MatchString(n.Target) {
			return errors.New("each node needs a name and an SSH target")
		}
		if names[n.Name] || targets[n.Target] {
			return fmt.Errorf("duplicate node %s", n.Name)
		}
		names[n.Name], targets[n.Target] = true, true
	}
	hosts := map[string]bool{}
	for _, h := range c.ServiceHosts {
		if !serviceHostName.MatchString(h.Name) || hosts[h.Name] {
			return fmt.Errorf("service host %q needs a unique name", h.Name)
		}
		if ap, err := netip.ParseAddrPort(h.Router); err != nil || !ap.Addr().Is4() {
			return fmt.Errorf("service host %s: router must be an IPv4 address and port", h.Name)
		}
		if !sha256Hex.MatchString(h.TokenSHA256) {
			return fmt.Errorf("service host %s: token_sha256 must be 64 lowercase hex digits", h.Name)
		}
		hosts[h.Name] = true
	}
	for _, issuer := range c.GitLabIssuers {
		u, err := url.Parse(issuer)
		// Tokens name their issuer exactly, so it must be written the one way
		// GitLab writes it: lower case, no query, fragment, dot segment or
		// trailing slash.
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(issuer, "?#") || strings.Contains(issuer, "/.") || strings.HasSuffix(issuer, "/") || issuer != strings.ToLower(issuer) || issuer == githubIssuer {
			return fmt.Errorf("gitlab_issuers: %q must be a lower-case https origin such as https://gitlab.com, with no trailing slash", issuer)
		}
	}
	if c.ServiceEnvKey != "" {
		if key, err := base64.StdEncoding.DecodeString(c.ServiceEnvKey); err != nil || len(key) != 32 {
			return fmt.Errorf("service_env_key must be 32 bytes in standard base64")
		}
	}
	for _, r := range c.WebhookBlockedRanges {
		if _, err := netip.ParsePrefix(r); err != nil {
			return fmt.Errorf("webhook_blocked_ranges: %q must be a CIDR range", r)
		}
	}
	agents := false
	for _, n := range c.Nodes {
		switch n.Transport {
		case "", "ssh":
		case "agent":
			agents = true
			// A node on certificate sign-in needs no token; a token given
			// must still be well formed.
			if (n.AgentCertificate == "" || n.AgentTokenSHA256 != "") && !sha256Hex.MatchString(n.AgentTokenSHA256) {
				return fmt.Errorf("node %s: agent_token_sha256 must be 64 lower-case hex characters", n.Name)
			}
			if _, err := netip.ParseAddr(n.AgentSource); err != nil {
				return fmt.Errorf("node %s: agent_source must be an IP address", n.Name)
			}
			if n.AgentCertificate != "" {
				if !agentName.MatchString(n.AgentCertificate) {
					return fmt.Errorf("node %s: agent_certificate must be a lower-case DNS name", n.Name)
				}
				if c.AgentClientCAFile == "" || c.AgentProvisioner == "" {
					return fmt.Errorf("node %s: agent_certificate needs agent_client_ca_file and agent_provisioner", n.Name)
				}
			}
		default:
			return fmt.Errorf("node %s: transport must be ssh or agent", n.Name)
		}
	}
	if agents && (c.AgentListen == "" || c.AgentCertFile == "" || c.AgentKeyFile == "") {
		return fmt.Errorf("a node on the agent transport needs agent_listen, agent_cert_file and agent_key_file")
	}
	if c.AgentClientCAFile != "" {
		// configure-nodes.py writes this file after the first install: a
		// config copied from a live site is checked without it (#1274). A
		// file that is there must still load, and carrel itself needs it.
		_, missing := os.Stat(c.AgentClientCAFile)
		if !(CheckingConfig && errors.Is(missing, fs.ErrNotExist)) {
			if _, err := LoadCertPool(c.AgentClientCAFile); err != nil {
				return fmt.Errorf("agent_client_ca_file: %w", err)
			}
		}
	}
	if c.AgentListen != "" {
		if _, err := netip.ParseAddrPort(c.AgentListen); err != nil {
			return fmt.Errorf("agent_listen must be an address and port, such as 10.200.0.3:8443")
		}
	}
	if err := c.validatePairing(); err != nil {
		return err
	}
	if err := c.validatePrivateSiteCA(); err != nil {
		return err
	}
	if err := c.validateDatabaseCA(); err != nil {
		return err
	}
	if len(c.ServiceEnvOldKeys) > 0 && c.ServiceEnvKey == "" {
		return fmt.Errorf("service_env_old_keys needs service_env_key")
	}
	for _, old := range c.ServiceEnvOldKeys {
		if key, err := base64.StdEncoding.DecodeString(old); err != nil || len(key) != 32 {
			return fmt.Errorf("service_env_old_keys: each key must be 32 bytes in standard base64")
		}
	}
	return nil
}

// OriginHost is the host name of carrel's public origin, such as carrel.winlab.tw.
func (c Config) OriginHost() string {
	u, err := url.Parse(c.Origin)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// AppsHeadroom is the free disk the apps store keeps.
func (c Config) AppsHeadroom() int64 {
	if c.AppsDiskHeadroomBytes != nil {
		return *c.AppsDiskHeadroomBytes
	}
	return diskHeadroom
}

// certificateCap is the certificate budget, the default when it is unset.
func (c Config) certificateCap() int {
	if c.CertificateBudget == 0 {
		return defaultCertificateBudget
	}
	return c.CertificateBudget
}

// registeredDomain is the name Let's Encrypt counts a certificate for name
// against. With domain_is_public_suffix it is the label under domain plus
// domain (afc.<base>); otherwise, and for a name outside domain, it is domain.
func (c Config) registeredDomain(name string) string {
	name = strings.TrimPrefix(name, "*.")
	if !c.DomainIsPublicSuffix || name == c.Domain || !strings.HasSuffix(name, "."+c.Domain) {
		return c.Domain
	}
	labels := strings.Split(strings.TrimSuffix(name, "."+c.Domain), ".")
	return labels[len(labels)-1] + "." + c.Domain
}
