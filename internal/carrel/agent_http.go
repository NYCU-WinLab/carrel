package carrel

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// agentPoll is how long one claim waits for a job.
const agentPoll = 30 * time.Second

// AgentProtocol is the protocol this control plane speaks with node agents.
// agentProtocols are the ones it serves: the current and the previous one,
// so a node's agent and the control plane can be upgraded one at a time
// (#561). An agent speaking anything else is refused with the release to
// install.
const AgentProtocol = "v1"

var agentProtocols = []string{AgentProtocol}

// maxAgentClaim bounds a claim's body: a session, a number and the ids the
// agent holds.
const maxAgentClaim = 1 << 20

// AgentHandler serves node agents (PLAN 8.6), on their own TLS listener
// (agent_listen), never through the gateway: a job is a root op on a node.
// Authentication reads the configuration only, before the hub is touched.
func (p *Platform) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	p.agentRoutes(mux, p.agentAllowed)
	return mux
}

// agentRoutes adds the agent routes to mux, admitting a request when allowed
// says so: lab nodes on the agent listener, stored private sites on the
// pairing listener (#1092).
func (p *Platform) agentRoutes(mux *http.ServeMux, allowed func(*http.Request, string) bool) {
	mux.HandleFunc("POST /sites/v1/agent/claim", func(w http.ResponseWriter, r *http.Request) {
		// The node is in the query, so the token is checked before the
		// body is read.
		node := r.URL.Query().Get("node")
		if !allowed(r, node) {
			jsonResponse(w, 403, D{"ok": false, "error": D{"code": "forbidden", "message": "Invalid agent token"}})
			return
		}
		var in struct {
			Protocol string   `json:"protocol"`
			Release  string   `json:"release"`
			Session  string   `json:"session"`
			Seq      uint64   `json:"seq"`
			Held     []string `json:"held"`
			// Drain: the agent is shutting down and takes no job.
			Drain bool `json:"drain"`
			// Capabilities: what this agent can do beyond jobs, such as
			// "stream" for consoles.
			Capabilities []string `json:"capabilities"`
			// SiteKey: a private site's WireGuard public key, for its
			// peer on the lab exit node (#1108).
			SiteKey string `json:"site_key"`
			// Plugins: the plugins the agent found on the node (#660).
			Plugins []PluginInfo `json:"plugins"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, maxAgentClaim)).Decode(&in) != nil || in.Session == "" || len(in.Session) > maxAgentSession || in.Seq == 0 {
			jsonResponse(w, 400, D{"ok": false, "error": D{"code": "invalid", "message": "The body must be JSON with session and seq"}})
			return
		}
		if !slices.Contains(agentProtocols, in.Protocol) {
			jsonResponse(w, 426, D{"ok": false, "error": D{"code": "protocol_unsupported",
				"message": fmt.Sprintf("This control plane serves agent protocols %s, not %q. Install carrel-agent from release %s.", strings.Join(agentProtocols, ", "), in.Protocol, Version)}})
			return
		}
		if msg := CheckPlugins(in.Plugins); msg != "" {
			// A bad plugin report costs the node its plugins, never its jobs.
			slog.Warn("agent plugin report refused", "node", node, "reason", msg)
			in.Plugins = nil
		}
		// What an agent says of itself is shown in node_list: an agent on a
		// private site is its owner's program, so it is bounded (#1097).
		if len(in.Release) > maxAgentRelease || len(in.Capabilities) > maxAgentCapabilities || slices.ContainsFunc(in.Capabilities, func(c string) bool { return len(c) > maxAgentRelease }) {
			http.Error(w, "agent report too large", http.StatusBadRequest)
			return
		}
		if in.SiteKey != "" {
			p.recordSiteKey(node, in.SiteKey)
		}
		capabilities := in.Capabilities
		if in.Drain {
			// An agent shutting down claims nothing, so it takes no console:
			// consoles go back to SSH until its successor polls.
			capabilities = nil
		}
		p.Hub.Hello(node, in.Session, in.Protocol, in.Release, in.Plugins, capabilities...)
		if in.Drain {
			p.Hub.Heartbeat(node, in.Session, in.Seq, in.Held)
			jsonResponse(w, 200, D{"jobs": []AgentJob{}})
			return
		}
		jobs := p.Hub.Claim(r.Context(), node, in.Session, in.Seq, in.Held, agentPoll)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(D{"jobs": jobs}); err != nil && len(jobs) > 0 {
			// The answer did not reach the agent: its jobs never ran.
			p.Hub.Release(node, in.Session, jobs)
		}
	})
	mux.HandleFunc("POST /sites/v1/agent/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		node := r.URL.Query().Get("node")
		if !allowed(r, node) {
			jsonResponse(w, 403, D{"ok": false, "error": D{"code": "forbidden", "message": "Invalid agent token"}})
			return
		}
		out, err := io.ReadAll(io.LimitReader(r.Body, maxAdapterReply+1))
		if err != nil {
			jsonResponse(w, 400, D{"ok": false, "error": D{"code": "invalid", "message": "The output could not be read"}})
			return
		}
		// Taken or not, the answer is settled: a job the hub no longer
		// waits for (timed out, swept) has nobody to answer.
		taken := p.Hub.Complete(node, r.PathValue("id"), out, r.Header.Get("X-Carrel-Exit") != "0")
		jsonResponse(w, 200, D{"ok": true, "taken": taken})
	})
	// A guest's report, key pull or login-time access check, relayed by a private site's agent: its
	// guests sit behind the owner's NAT and cannot reach the control plane
	// (#1099). The source is the guest address the agent saw; it must be a
	// machine carrel placed on that node, and the token still proves the
	// guest. A lab guest posts to the control plane itself.
	mux.HandleFunc("POST /sites/v1/agent/guest/{kind}", func(w http.ResponseWriter, r *http.Request) {
		node := r.URL.Query().Get("node")
		if !allowed(r, node) {
			jsonResponse(w, 403, D{"ok": false, "error": D{"code": "forbidden", "message": "Invalid agent token"}})
			return
		}
		kind := r.PathValue("kind")
		var in struct {
			Source string `json:"source"`
			Body   D      `json:"body"`
		}
		if p.storedKind(node) != siteKindPrivate || (kind != "status" && kind != "keys" && kind != "access") ||
			json.NewDecoder(io.LimitReader(r.Body, maxGuestRelay)).Decode(&in) != nil || !p.guestOnNode(in.Source, node) {
			jsonResponse(w, 403, D{"ok": false})
			return
		}
		var out any
		err := attempt(func() {
			e := p.execution(r.Context())
			switch kind {
			case "status":
				out = merge(e.GuestReport(in.Body, in.Source), D{"ok": true})
			case "access":
				out = merge(e.GuestAccess(in.Body, in.Source), D{"ok": true})
			default:
				out = D{"ok": true, "keys": e.GuestKeys(in.Body, in.Source)}
			}
		})
		if err != nil {
			// As the guest routes: only a refused guest gets 403, which
			// clears its keys; a server fault must not log members out.
			status := 500
			if kind == "status" || obj(failureResult(err)["error"])["code"] == "forbidden" {
				status = 403
			}
			jsonResponse(w, status, D{"ok": false})
			return
		}
		jsonResponse(w, 200, out)
	})
	// A console stream: the agent connects back with the id a claim gave it,
	// and the connection then carries node-agent.py's stdin and stdout.
	mux.HandleFunc("GET /sites/v1/agent/streams/{id}", func(w http.ResponseWriter, r *http.Request) {
		node := r.URL.Query().Get("node")
		if !allowed(r, node) {
			jsonResponse(w, 403, D{"ok": false, "error": D{"code": "forbidden", "message": "Invalid agent token"}})
			return
		}
		if !strings.EqualFold(r.Header.Get("Upgrade"), agentStreamUpgrade) {
			jsonResponse(w, 400, D{"ok": false, "error": D{"code": "invalid", "message": "Upgrade must be " + agentStreamUpgrade}})
			return
		}
		to, ok := p.Hub.Attach(node, r.PathValue("id"))
		if !ok {
			jsonResponse(w, 404, D{"ok": false, "error": D{"code": "not_found", "message": "No console waits for this stream"}})
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			// HTTP/2 cannot be taken over; the agent speaks HTTP/1.1.
			to <- nil
			jsonResponse(w, 500, D{"ok": false, "error": D{"code": "internal", "message": "This connection cannot carry a stream"}})
			return
		}
		c, buffered, err := hijacker.Hijack()
		if err != nil {
			to <- nil
			return
		}
		// A node that drops off the network ends the stream in about 30
		// seconds, not the 2.5 minutes of the system's keepalive.
		_ = SetStreamKeepAlive(c)
		// The answer has 10 seconds, so the console waiting on it always hears
		// back; then the listener's request deadlines go, as a console runs up
		// to an hour.
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, err = buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + agentStreamUpgrade + "\r\n\r\n")
		if err == nil {
			err = buffered.Flush()
		}
		if err == nil {
			err = c.SetDeadline(time.Time{})
		}
		if err != nil {
			c.Close()
			to <- nil
			return
		}
		conn := &bufferedConn{Conn: c, r: buffered.Reader, closed: make(chan struct{})}
		// The recheck only reads: it never reports the stream's certificate,
		// which a renewal since may have replaced.
		// Its store read ends with the stream and after streamRecheckTimeout,
		// so a recheck waiting for the store's connection cannot keep the
		// watcher alive (#1338).
		base, stop := context.WithCancel(context.WithValue(context.Background(), streamRecheckKey{}, true))
		go func() { <-conn.closed; stop() }()
		go watchStream(conn, p.streamRecheckEvery(), func() bool {
			ctx, cancel := context.WithTimeout(base, streamRecheckTimeout)
			defer cancel()
			return allowed(r.WithContext(ctx), node)
		})
		to <- conn
	})
}

// streamRecheck is how often an open console stream checks its agent
// again: a revoked private site, or a node taken off the agent, loses its
// consoles within this long, not when they end on their own (#1162).
const streamRecheck = 30 * time.Second

// streamRecheckTimeout bounds one recheck's store read.
const streamRecheckTimeout = 10 * time.Second

// streamRecheckEvery is streamRecheck, or a test's shorter interval.
func (p *Platform) streamRecheckEvery() time.Duration {
	if p.streamRecheck > 0 {
		return p.streamRecheck
	}
	return streamRecheck
}

// streamRecheckKey marks a stream's recheck, which must not report the
// certificate it holds.
type streamRecheckKey struct{}

// rechecking reports whether r is a stream's recheck.
func rechecking(r *http.Request) bool { return r.Context().Value(streamRecheckKey{}) != nil }

// watchStream closes c once still says no, or cannot tell (a store read that
// fails), until c closes. It runs outside net/http, so a panic is caught
// here: it would otherwise end the process.
func watchStream(c *bufferedConn, every time.Duration, still func() bool) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-tick.C:
			ok := false
			if failure := attempt(func() { ok = still() }); failure != nil {
				slog.Warn("agent stream cut", "reason", "the recheck failed", "error", describe(failure))
			} else if !ok {
				slog.Info("agent stream cut", "reason", "the agent is no longer allowed")
			}
			if !ok {
				c.Close()
				return
			}
		}
	}
}

// agentStreamUpgrade names the protocol of a console stream's connection:
// raw bytes both ways.
const agentStreamUpgrade = "carrel-stream"

// StreamKeepAlive bounds how long a console stream holds on to a peer that
// vanished: idle 15s, then 3 probes 5s apart, so about 30 seconds. The stream
// carries raw bytes with no framing, so there is no in-band ping.
var StreamKeepAlive = net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3}

// SetStreamKeepAlive applies StreamKeepAlive to the TCP connection under c,
// looking through TLS.
func SetStreamKeepAlive(c net.Conn) error {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	t, ok := c.(*net.TCPConn)
	if !ok {
		return fmt.Errorf("keepalive: %T is not a TCP connection", c)
	}
	return t.SetKeepAliveConfig(StreamKeepAlive)
}

// bufferedConn reads what the server buffered before the takeover first.
type bufferedConn struct {
	net.Conn
	r      *bufio.Reader
	once   sync.Once
	closed chan struct{}
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *bufferedConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// agentAllowed checks a request against the node's entry: the source
// address always, then the client certificate for a node on certificate
// sign-in (its token is refused), or the bearer token for the others.
func (p *Platform) agentAllowed(r *http.Request, node string) bool {
	from, err := netip.ParseAddr(remoteIP(r))
	for _, n := range p.nodeConfigs() {
		if n.Name != node || n.Transport != "agent" {
			continue
		}
		source, serr := netip.ParseAddr(n.AgentSource)
		if err != nil || serr != nil || from.Unmap() != source.Unmap() {
			return false
		}
		if n.AgentCertificate != "" {
			expires, ok := p.agentCertificate(n, r.TLS, time.Now())
			if ok && !rechecking(r) {
				p.Hub.Certificate(node, expires)
			}
			return ok
		}
		var token string
		_ = attempt(func() { token = bearer(r) }) // no token: refused below
		return token != "" && secureEqual(digest(token), n.AgentTokenSHA256)
	}
	return false
}

// onAgent reports whether a node uses the agent transport.
func (p *Platform) onAgent(name string) bool {
	for _, n := range p.nodeConfigs() {
		if n.Name == name {
			return n.Transport == "agent"
		}
	}
	return false
}

// UseAgents sends calls for nodes on the agent transport through the hub.
// Only the serving process calls it, before Start: a one-shot run such as
// -backup has no agent listener, so its calls stay on SSH (#606). The routes
// follow the sites as they are now, so a stored site activated or revoked
// after start moves its nodes at once (#1133).
func (p *Platform) UseAgents() {
	p.Backend = &RoutedBackend{SSH: p.Backend, Hub: p.Hub, Nodes: p.routedNodes, StoredKind: p.storedKind, OwnVMIDs: p.privateVMIDs}
}

// storedKind is the kind of the stored site whose node target is, in any
// state, or "". It reads every row, not only the ones storedSites keeps: a
// revoked row left out because another site took one of its targets still
// marks its other targets, so revocation is not undone by a clash. A
// private site's node is known by the name its site id gives it. A config
// node's target and a carrel-* or malformed target never count, so a stray
// row cannot block a config node, the gateway, the jump host or the backup.
func (p *Platform) storedKind(target string) string {
	if p.Store == nil || target == "" {
		return ""
	}
	for _, s := range p.configSites() {
		for _, n := range s.Nodes {
			if n.Target == target {
				return ""
			}
		}
	}
	for _, s := range p.Store.pairedSites() {
		for _, n := range s.Nodes {
			t := n
			if s.Kind == siteKindPrivate {
				t = NodeConfig{Name: n.Name, Target: pairedNodeName(s.ID, n.Name), Transport: "agent"}
			}
			if t.Target == target && labNodeTarget(t) {
				return s.Kind
			}
		}
	}
	return ""
}

// sweepAgents fails the jobs of agents that went silent, until ctx ends.
func (p *Platform) sweepAgents(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			p.Hub.Sweep(now)
		}
	}
}

// routedNodes are the nodes the backend can reach: every lab node, and the
// nodes of active private sites (#1123). Lab-wide passes walk nodeConfigs,
// which holds no private node; a call names a private node only when it is
// scoped to that site, and the router bounds it (#1096).
func (p *Platform) routedNodes() []NodeConfig {
	out := p.nodeConfigs()
	for _, s := range p.privateSites(siteActive) {
		out = append(out, s.Nodes...)
	}
	return out
}

// maxGuestRelay bounds a relayed guest request, as the guest routes do.
const maxGuestRelay = 64 << 10

// guestOnNode reports whether source is the address of a machine carrel
// placed on node.
func (p *Platform) guestOnNode(source, node string) bool {
	if source == "" {
		return false
	}
	for _, m := range p.Store.Objects("machines") {
		if str(m["node"]) == node && str(m["ip"]) == source {
			return true
		}
	}
	return false
}
