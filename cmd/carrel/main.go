package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/NYCU-WinLab/carrel/internal/carrel"
)

func main() {
	configFile := flag.String("config", "/etc/carrel/config.json", "Control plane configuration")
	listen := flag.String("listen", ":8080", "HTTP listen address")
	version := flag.Bool("version", false, "Print version")
	backup := flag.Bool("backup", false, "Create a consistent backup and send it to the backup target")
	reseal := flag.Bool("reseal-service-values", false, "Seal stored service values again with service_env_key and print how many each key opened")
	moveBack := flag.Bool("move-snapshots-back", false, "Move the snapshot plugin's records back to core rows, for a rollback to a release before #663; run with carrel stopped")
	moveFrozenBack := flag.Bool("move-frozen-back", false, "Move the frozen machine records back to core rows, for a rollback to a release before #720; run with carrel stopped")
	trustHost := flag.String("trust-service-host-key", "", "Accept the new key a service host registered, as host=SHA256:fingerprint (#639)")
	dryRun := flag.Bool("dry-run", false, "With -reseal-service-values: only count, change nothing")
	checkConfig := flag.Bool("check-config", false, "Read and check the configuration, then exit; the installer runs it before it stops the running release (#1251)")
	flag.Parse()
	carrel.CheckingConfig = *checkConfig
	stderr := slog.NewJSONHandler(os.Stderr, nil)
	slog.SetDefault(slog.New(stderr))
	if *version {
		_ = json.NewEncoder(os.Stdout).Encode(carrel.Build())
		return
	}
	content, err := os.ReadFile(*configFile)
	if err != nil {
		slog.Error("read configuration", "error", err)
		os.Exit(1)
	}
	cfg, err := carrel.LoadConfig(content)
	if err != nil && (*moveBack || *moveFrozenBack) {
		// A rollback reads only the database (#1268): a configuration the
		// running binary refuses must not block moving the records back.
		var only struct {
			Database string `json:"database"`
		}
		if json.Unmarshal(content, &only) == nil && only.Database != "" {
			slog.Warn("configuration_refused_database_only", "error", err)
			cfg, err = carrel.Config{Database: only.Database}, nil
		}
	}
	if err != nil {
		slog.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	if len(cfg.Sites) > 1 && !*moveBack && !*moveFrozenBack {
		slog.Error("invalid configuration", "error", "sites lists more than 1 site: per-site desired state and exit nodes come in step 3 of #1036")
		os.Exit(1)
	}
	if *checkConfig {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"configuration": "ok"})
		return
	}
	// From here WARN and ERROR records also go to the collector, when the
	// configuration names one. Close sends what is queued before any exit.
	telemetry := carrel.NewTelemetry(cfg, stderr)
	slog.SetDefault(slog.New(telemetry.Handler(stderr)))
	fatal := func() {
		telemetry.Close()
		os.Exit(1)
	}
	// The service holds this lock for its whole life, and the move back
	// takes it too: neither runs while the other writes the snapshot rows.
	// The backup and reseal modes run beside the service and skip it.
	if !*backup && !*reseal && *trustHost == "" {
		lock, err := os.OpenFile(cfg.Database+".lock", os.O_CREATE|os.O_RDWR, 0o600)
		if err == nil {
			err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		}
		if err != nil {
			slog.Error("store_lock_held", "error", err, "reason", "another carrel process uses this database")
			fatal()
		}
		defer lock.Close()
	}
	store, err := carrel.OpenStore(cfg.Database)
	if err != nil {
		slog.Error("open database", "error", err)
		fatal()
	}
	if store.Schema["backup"] != nil {
		slog.Info("schema_migrated", "schema", store.Schema)
	}
	defer store.DB.Close()
	// The move-back modes need the database alone (#1268): before the
	// checks of a full configuration, which a rollback may not pass.
	if *moveFrozenBack {
		state, _ := exec.Command("systemctl", "is-active", "carrel").Output()
		if s := strings.TrimSpace(string(state)); s != "inactive" && s != "failed" {
			slog.Error("frozen_move_back_refused", "carrel_service", s, "reason", "stop carrel.service first")
			fatal()
		}
		result, err := carrel.MoveFrozenBack(store)
		if err != nil {
			slog.Error("frozen_move_back_failed", "error", err)
			fatal()
		}
		_ = json.NewEncoder(os.Stdout).Encode(result)
		telemetry.Close()
		return
	}
	if *moveBack {
		// The lock above already keeps a running service out; systemd's
		// view also catches one that is starting or set to restart.
		state, _ := exec.Command("systemctl", "is-active", "carrel").Output()
		if s := strings.TrimSpace(string(state)); s != "inactive" && s != "failed" {
			slog.Error("snapshot_move_back_refused", "carrel_service", s, "reason", "stop carrel.service first")
			fatal()
		}
		result, err := carrel.MoveSnapshotsBack(store)
		if err != nil {
			slog.Error("snapshot_move_back_failed", "error", err)
			fatal()
		}
		_ = json.NewEncoder(os.Stdout).Encode(result)
		telemetry.Close()
		return
	}
	if n := carrel.UnreachableProjects(store, cfg); n > 0 {
		slog.Warn("project_tenants_unreachable", "tenants", n, "reason", "oidc.project_group_prefix is empty, so no member reaches a project tenant")
	}
	if unplaced := carrel.UnplacedMachines(store, cfg); len(unplaced) > 0 {
		slog.Error("machines without a configured node", "machines", unplaced)
		fatal()
	}
	backend := &carrel.SSHBackend{Config: "/etc/carrel/ssh_config"}
	if cfg.SSHConfig != "" {
		backend.Config = cfg.SSHConfig
	}
	platform := carrel.NewPlatform(store, backend, cfg)
	platform.Telemetry = telemetry
	if *trustHost != "" {
		host, fingerprint, _ := strings.Cut(*trustHost, "=")
		result, err := platform.TrustServiceHostKey(host, fingerprint)
		if err != nil {
			slog.Error("trust_service_host_key_failed", "error", err)
			fatal()
		}
		_ = json.NewEncoder(os.Stdout).Encode(result)
		telemetry.Close()
		return
	}
	if *reseal {
		result, err := platform.ResealServiceValues(*dryRun)
		if err != nil {
			slog.Error("reseal_failed", "error", err)
			fatal()
		}
		_ = json.NewEncoder(os.Stdout).Encode(result)
		telemetry.Close()
		return
	}
	if *backup {
		// The serving process reaches the node agents and this run does not,
		// so it does the backup when it runs (#606).
		result, err := carrel.RequestBackup(context.Background(), carrel.ControlSocket(cfg))
		if errors.Is(err, carrel.ErrNoServer) {
			slog.Warn("backup_without_server", "error", err, "reason", "files of nodes on the agent transport may be missing")
			result, err = platform.Backup(context.Background(), filepath.Dir(*configFile))
		}
		if err != nil {
			slog.Error("backup_failed", "error", err)
			fatal()
		}
		if result["missing_nodes"] != nil {
			// The archive landed, but some node files are not in it.
			slog.Warn("backup_complete_without_nodes", "result", result)
		} else {
			slog.Info("backup_complete", "result", result)
		}
		telemetry.Close()
		return
	}
	// The serving process alone: a backup and the installer's move back
	// before a rollback must still run on such a configuration (#991).
	if problem := carrel.GatewayConflict(store, cfg); problem != "" {
		slog.Error("invalid configuration", "error", problem)
		fatal()
	}
	// Before any operation is recovered: the snapshot tools are the
	// snapshot plugin's from this release on (#663).
	if migrated, err := carrel.MigrateSnapshots(store, cfg.HomeSite()); err != nil {
		slog.Error("snapshot_migration_failed", "error", err)
		fatal()
	} else if migrated["moved"] != 0 || migrated["dropped"] != nil {
		slog.Info("snapshot_migration", "result", migrated)
	}
	// Frozen machines are the freeze plugin's records from this release on
	// (#719, #720).
	if migrated, err := carrel.MigrateFrozen(store); err != nil {
		slog.Error("frozen_migration_failed", "error", err)
		fatal()
	} else if migrated["moved"] != 0 || migrated["dropped"] != nil {
		slog.Info("frozen_migration", "result", migrated)
	}
	platform.UseAgents()
	app := carrel.NewApp(platform, nil)
	server := &http.Server{Addr: *listen, Handler: app, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 1 << 16}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	platform.Start()
	if err := carrel.ServeControl(ctx, carrel.ControlSocket(cfg), platform.ControlHandler(filepath.Dir(*configFile))); err != nil {
		slog.Error("control_socket_failed", "error", err)
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if cfg.AgentListen != "" {
		// Node agents (PLAN 8.6): their own TLS listener, never the gateway.
		agentTLS := &tls.Config{MinVersion: tls.VersionTLS13}
		if cfg.AgentClientCAFile != "" {
			// Agents on certificate sign-in present a lab certificate (#601).
			// The handshake only asks for it: the handler checks it, and only
			// for a node in certificate mode, so an expired or foreign
			// certificate never stops a node that still signs in with its token.
			agentTLS.ClientAuth = tls.RequestClientCert
		}
		agents := &http.Server{Addr: cfg.AgentListen, Handler: platform.AgentHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 1 << 16,
			TLSConfig: agentTLS}
		go func() {
			<-ctx.Done()
			_ = agents.Close()
		}()
		go func() {
			if err := agents.ListenAndServeTLS(cfg.AgentCertFile, cfg.AgentKeyFile); err != nil && err != http.ErrServerClosed {
				slog.Error("agent_listener_failed", "error", err)
				stop()
			}
		}()
	}
	if cfg.PairingListen != "" {
		// The public pairing listener (#1092): reached through a DNAT from
		// the lab public address, so its limits are tighter than the agent
		// listener's, and its connections are capped before TLS. It serves
		// only redeems and stored private sites.
		// An expired or unreadable certificate turns pairing off, never
		// the control plane: site_pair then answers unavailable.
		pairingTLS, err := platform.PairingTLS()
		var ln net.Listener
		if err == nil {
			ln, err = net.Listen("tcp", cfg.PairingListen)
		}
		if err != nil {
			slog.Error("pairing_listener_off", "error", err)
		} else {
			servePairing(ctx, stop, platform, ln, pairingTLS)
			platform.PairingListening()
		}
	}
	slog.Info("carrel_started", "build", carrel.Build())
	if !cfg.HasDNSProvider() {
		// A config that lost both keys by mistake starts the same way.
		slog.Warn("dns_provider_off", "effect", "names under the site's domain are refused, registration reads no zone, the origin certificate is not renewed")
	}
	if err = server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("http_server_failed", "error", err)
		stop()
	}
	platform.Close()
	telemetry.Close()
}

// servePairing runs the public pairing listener (#1092) until ctx ends. Its
// connections are capped before the TLS handshake.
func servePairing(ctx context.Context, stop context.CancelFunc, platform *carrel.Platform, ln net.Listener, cfg *tls.Config) {
	pairing := &http.Server{Handler: platform.PairingHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		_ = pairing.Close()
	}()
	go func() {
		if err := pairing.Serve(tls.NewListener(carrel.LimitListener(ln, carrel.PairingConnections, carrel.PairingPerSource), cfg)); err != nil && err != http.ErrServerClosed {
			slog.Error("pairing_listener_failed", "error", err)
			stop()
		}
	}()
}
