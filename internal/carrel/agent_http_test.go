package carrel

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func agentRequest(t *testing.T, p *Platform, path, token, from, body string) int {
	t.Helper()
	req := httptest.NewRequest("POST", "https://10.200.0.3:8443"+path, strings.NewReader(body))
	req.RemoteAddr = from + ":40000"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	p.AgentHandler().ServeHTTP(w, req)
	return w.Code
}

// Only the node's own token from the node's own address reaches the hub;
// a node on SSH has no agent at all.
func TestAgentRoutesCheckTokenAndSource(t *testing.T) {
	p, _, _ := originFixture(t)
	p.Config.Nodes = []NodeConfig{
		{Name: "pve1", Target: "carrel-node", Transport: "agent", AgentTokenSHA256: digest("cat_good"), AgentSource: "10.200.0.1"},
		{Name: "pve2", Target: "carrel02", AgentTokenSHA256: digest("cat_good"), AgentSource: "10.200.0.1"},
	}
	body := `{"session":"s","seq":1,"held":[]}`
	for _, c := range []struct {
		token, from, node string
		want              int
	}{
		{"", "10.200.0.1", "pve1", 403},
		{"cat_bad", "10.200.0.1", "pve1", 403},
		{"cat_good", "10.200.0.9", "pve1", 403},
		{"cat_good", "10.200.0.1", "pve2", 403},
		{"cat_good", "10.200.0.1", "nobody", 403},
	} {
		if code := agentRequest(t, p, "/sites/v1/agent/claim?node="+c.node, c.token, c.from, body); code != c.want {
			t.Errorf("%+v: %d", c, code)
		}
	}
	if code := agentRequest(t, p, "/sites/v1/agent/claim?node=pve1", "cat_good", "10.200.0.1", `{}`); code != 400 {
		t.Fatalf("no session: %d", code)
	}
	if code := agentRequest(t, p, "/sites/v1/agent/jobs/x?node=pve1", "cat_bad", "10.200.0.1", "{}"); code != 403 {
		t.Fatalf("answer with a bad token: %d", code)
	}
	if code := agentRequest(t, p, "/sites/v1/agent/jobs/x?node=pve1", "cat_good", "10.200.0.1", "{}"); code != 200 {
		t.Fatalf("answer to an unknown job: %d", code)
	}
	if len(p.Hub.nodes) != 1 {
		t.Fatalf("refused requests reached the hub: %v", p.Hub.nodes)
	}
}

func TestAgentTransportConfig(t *testing.T) {
	base := func(n NodeConfig, listen bool) Config {
		c := Config{PublicAddress: "192.0.2.1", Origin: "https://carrel.winlab.tw", Domain: defaultDomain, Database: "x", Nodes: []NodeConfig{n}}
		if listen {
			c.AgentListen, c.AgentCertFile, c.AgentKeyFile = "10.200.0.3:8443", "/c", "/k"
		}
		return c.WithDefaults()
	}
	good := NodeConfig{Name: "pve1", Target: "pve1", Transport: "agent", AgentTokenSHA256: digest("x"), AgentSource: "10.200.0.1"}
	if err := base(good, true).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		node   NodeConfig
		listen bool
		want   string
	}{
		{good, false, "agent_listen"},
		{NodeConfig{Name: "pve1", Target: "pve1", Transport: "telnet"}, false, "transport"},
		{NodeConfig{Name: "pve1", Target: "pve1", Transport: "agent", AgentSource: "10.200.0.1"}, true, "agent_token_sha256"},
		{NodeConfig{Name: "pve1", Target: "pve1", Transport: "agent", AgentTokenSHA256: digest("x")}, true, "agent_source"},
	} {
		if err := base(c.node, c.listen).Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// An agent on a protocol this control plane no longer serves is refused with
// the release to install, before the hub sees it; a served one is recorded
// for node_list (#561).
func TestAgentProtocolIsChecked(t *testing.T) {
	p, _, _ := originFixture(t)
	p.Config.Nodes = []NodeConfig{
		{Name: "pve1", Target: "carrel-node", Transport: "agent", AgentTokenSHA256: digest("cat_good"), AgentSource: "10.200.0.1"},
	}
	claim := func(body string) (int, string) {
		req := httptest.NewRequest("POST", "https://10.200.0.3:8443/sites/v1/agent/claim?node=pve1", strings.NewReader(body))
		req.RemoteAddr = "10.200.0.1:40000"
		req.Header.Set("Authorization", "Bearer cat_good")
		w := httptest.NewRecorder()
		p.AgentHandler().ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	for _, old := range []string{`"protocol":"v0",`, ``} {
		code, body := claim(`{` + old + `"session":"s","seq":1,"held":[],"drain":true}`)
		if code != 426 || !strings.Contains(body, "protocol_unsupported") || !strings.Contains(body, "release "+Version) {
			t.Fatalf("%q: %d %s", old, code, body)
		}
	}
	if s := p.Hub.Status("pve1", time.Now()); s["connected"] != false {
		t.Fatalf("a refused agent was recorded: %v", s)
	}
	for i, protocol := range agentProtocols {
		code, body := claim(fmt.Sprintf(`{"protocol":%q,"release":"0.11.0","session":"s","seq":%d,"held":[],"drain":true}`, protocol, i+1))
		if code != 200 {
			t.Fatalf("%s: %d %s", protocol, code, body)
		}
	}
	s := p.Hub.Status("pve1", time.Now())
	if s["connected"] != true || s["protocol"] != AgentProtocol || s["release"] != "0.11.0" {
		t.Fatalf("status %v", s)
	}
	if s := p.Hub.Status("pve1", time.Now().Add(agentSilence)); s["connected"] != false {
		t.Fatalf("a silent agent still connected: %v", s)
	}
}

// node_list shows an agent node that cannot answer, with its agent status,
// and still lists the other nodes; one node alone keeps the status too.
func TestNodeListShowsAnAgentThatDoesNotAnswer(t *testing.T) {
	p, _, _ := nodeFixture(t)
	p.Config.Nodes[1].Transport = "agent"
	admin := person("admin", true)
	nodes := dicts(p.execution(context.Background()).Admin("node_list", D{}, admin)["nodes"])
	if len(nodes) != 3 || obj(nodes[1]["error"])["code"] != "agent_not_connected" || obj(nodes[1]["agent"])["connected"] != false {
		t.Fatal(encoded(nodes))
	}
	if obj(nodes[2]["inventory"])["node"] != "carrel03" || nodes[0]["agent"] != nil {
		t.Fatal(encoded(nodes))
	}
	p.Hub.Hello(p.Config.Nodes[1].Name, "s", "v1", "0.11.0", nil)
	p.Hub.Heartbeat(p.Config.Nodes[1].Name, "s", 1, nil)
	nodes = dicts(p.execution(context.Background()).Admin("node_list", D{}, admin)["nodes"])
	if a := obj(nodes[1]["agent"]); a["connected"] != true || a["release"] != "0.11.0" || nodes[1]["inventory"] == nil {
		t.Fatal(encoded(nodes[1]))
	}
	p.Config.Nodes = p.Config.Nodes[1:2]
	p.Hub = NewAgentHub()
	one := p.execution(context.Background()).Admin("node_list", D{}, admin)
	if obj(one["agent"])["connected"] != false || obj(one["error"])["code"] != "agent_not_connected" {
		t.Fatal(encoded(one))
	}
}

// A replaced agent process's late poll does not overwrite what the new one
// reported.
func TestAgentHelloIgnoresAReplacedProcess(t *testing.T) {
	hub := NewAgentHub()
	hub.Hello("pve1", "old", "v1", "0.11.0", nil)
	hub.Heartbeat("pve1", "old", 1, nil)
	hub.Hello("pve1", "new", "v1", "0.12.0", nil)
	hub.Heartbeat("pve1", "new", 1, nil)
	hub.Hello("pve1", "old", "v1", "0.11.0", nil)
	if s := hub.Status("pve1", time.Now()); s["release"] != "0.12.0" {
		t.Fatalf("status %v", s)
	}
}

// A stream is taken only by the node's own agent, with the stream upgrade,
// for a stream its current process was handed, and once.
func TestAgentStreamRouteRefusesStrangers(t *testing.T) {
	p, _, _ := originFixture(t)
	p.Config.Nodes = []NodeConfig{
		{Name: "pve1", Target: "carrel-node", Transport: "agent", AgentTokenSHA256: digest("cat_good"), AgentSource: "10.200.0.1"},
		{Name: "pve2", Target: "carrel02", Transport: "agent", AgentTokenSHA256: digest("cat_two"), AgentSource: "10.200.0.2"},
	}
	open := func(id, node, token, from, upgrade string) int {
		req := httptest.NewRequest("GET", "https://10.200.0.3:8443/sites/v1/agent/streams/"+id+"?node="+node, nil)
		req.RemoteAddr = from + ":40000"
		req.Header.Set("Authorization", "Bearer "+token)
		if upgrade != "" {
			req.Header.Set("Upgrade", upgrade)
		}
		w := httptest.NewRecorder()
		p.AgentHandler().ServeHTTP(w, req)
		return w.Code
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = p.Hub.Stream(ctx, D{"op": "console"}, "pve1") }()
	var id string
	deadline := time.Now().Add(5 * time.Second)
	for id == "" && time.Now().Before(deadline) {
		for _, j := range p.Hub.Claim(ctx, "pve1", "s", 1, nil, 100*time.Millisecond) {
			if j.Stream {
				id = j.ID
			}
		}
	}
	if id == "" {
		t.Fatal("the claim did not hand out the stream")
	}
	for _, c := range []struct {
		node, token, from, upgrade string
		want                       int
	}{
		{"pve1", "cat_bad", "10.200.0.1", "carrel-stream", 403},
		{"pve1", "cat_good", "10.200.0.9", "carrel-stream", 403},
		{"pve2", "cat_two", "10.200.0.2", "carrel-stream", 404},
		{"pve1", "cat_good", "10.200.0.1", "websocket", 400},
		{"pve1", "cat_good", "10.200.0.1", "", 400},
	} {
		if code := open(id, c.node, c.token, c.from, c.upgrade); code != c.want {
			t.Errorf("%+v: %d", c, code)
		}
	}
	if code := open("nothing", "pve1", "cat_good", "10.200.0.1", "carrel-stream"); code != 404 {
		t.Errorf("unknown stream: %d", code)
	}
	// A connection that cannot be taken over ends the stream; it is taken
	// once.
	if code := open(id, "pve1", "cat_good", "10.200.0.1", "carrel-stream"); code != 500 {
		t.Errorf("recorder: %d", code)
	}
	if code := open(id, "pve1", "cat_good", "10.200.0.1", "carrel-stream"); code != 404 {
		t.Errorf("second attach: %d", code)
	}
}

// A stream whose agent never connects back fails within its wait, and leaves
// nothing behind.
func TestAgentStreamThatNobodyOpens(t *testing.T) {
	hub := NewAgentHub()
	hub.streamWait = 200 * time.Millisecond
	if _, err := hub.Stream(context.Background(), D{"op": "console"}, "pve1"); err == nil {
		t.Fatal("a stream nobody opened succeeded")
	}
	if len(hub.nodes["pve1"].streams) != 0 {
		t.Fatal("the stream was left behind")
	}
}

// An agent that drains loses its capabilities, so consoles fall back to SSH
// instead of waiting for a claim that never comes.
func TestAgentDrainingTakesNoConsole(t *testing.T) {
	p, _, _ := originFixture(t)
	p.Config.Nodes = []NodeConfig{
		{Name: "pve1", Target: "carrel-node", Transport: "agent", AgentTokenSHA256: digest("cat_good"), AgentSource: "10.200.0.1"},
	}
	claim := func(body string) int {
		req := httptest.NewRequest("POST", "https://10.200.0.3:8443/sites/v1/agent/claim?node=pve1", strings.NewReader(body))
		req.RemoteAddr = "10.200.0.1:40000"
		req.Header.Set("Authorization", "Bearer cat_good")
		w := httptest.NewRecorder()
		p.AgentHandler().ServeHTTP(w, req)
		return w.Code
	}
	p.Hub.Hello("pve1", "s", "v1", "0.11.0", nil, "stream")
	p.Hub.Heartbeat("pve1", "s", 1, nil)
	if !p.Hub.Capable("pve1", "stream", time.Now()) {
		t.Fatal("the agent cannot stream before it drains")
	}
	if claim(`{"protocol":"v1","session":"s","seq":2,"held":[],"drain":true,"capabilities":["stream"]}`) != 200 {
		t.Fatal("drain refused")
	}
	if p.Hub.Capable("pve1", "stream", time.Now()) {
		t.Fatal("a draining agent takes consoles")
	}
}

// The control plane's end of a stream gets the short keepalive, through TLS.
func TestStreamKeepAliveIsShort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := <-accepted
	defer s.Close()
	if err := SetStreamKeepAlive(&tls.Conn{}); err == nil {
		t.Error("a TLS conn without TCP under it was accepted")
	}
	if err := SetStreamKeepAlive(s); err != nil {
		t.Fatal(err)
	}
	sock := func(opt int) int {
		raw, err := s.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var v int
		_ = raw.Control(func(fd uintptr) { v, err = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, opt) })
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if got := [3]int{sock(syscall.TCP_KEEPIDLE), sock(syscall.TCP_KEEPINTVL), sock(syscall.TCP_KEEPCNT)}; got != [3]int{15, 5, 3} {
		t.Errorf("idle, interval, count = %v", got)
	}
}

// A plugin report the control plane refuses costs the node its plugins,
// never its jobs: the claim is still taken.
func TestABadPluginReportStillConnectsTheNode(t *testing.T) {
	p, _, _ := originFixture(t)
	p.Config.Nodes = []NodeConfig{
		{Name: "pve1", Target: "carrel-node", Transport: "agent", AgentTokenSHA256: digest("cat_good"), AgentSource: "10.200.0.1"},
	}
	bad := `[{"name":"snapshot","contract":1,"operations":[{"name":"x","params_schema":"not an object"}]}]`
	body := fmt.Sprintf(`{"protocol":%q,"release":"0.15.0","session":"s","seq":1,"held":[],"drain":true,"plugins":%s}`, AgentProtocol, bad)
	if code := agentRequest(t, p, "/sites/v1/agent/claim?node=pve1", "cat_good", "10.200.0.1", body); code != 200 {
		t.Fatalf("claim: %d", code)
	}
	if s := p.Hub.Status("pve1", time.Now()); s["connected"] != true {
		t.Fatalf("status %v", s)
	}
	if got := p.Hub.Plugins("pve1", time.Now()); len(got) != 0 {
		t.Fatalf("a refused report was kept: %+v", got)
	}
}

// An open console stream ends once its agent is no longer allowed, such as
// a revoked private site (#1162), and its watcher ends with the stream.
func TestAgentStreamEndsWhenItsAgentIsNoLongerAllowed(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	var allowed atomic.Bool
	allowed.Store(true)
	c := &bufferedConn{Conn: a, r: bufio.NewReader(a), closed: make(chan struct{})}
	done := make(chan struct{})
	go func() { watchStream(c, 5*time.Millisecond, allowed.Load); close(done) }()
	time.Sleep(30 * time.Millisecond)
	select {
	case <-c.closed:
		t.Fatal("an allowed stream was cut")
	default:
	}
	allowed.Store(false)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived its agent")
	}
	if _, err := b.Write([]byte("x")); err == nil {
		t.Fatal("the connection is still open")
	}
	// A stream that ends on its own stops its watcher.
	a2, b2 := net.Pipe()
	defer b2.Close()
	c2 := &bufferedConn{Conn: a2, r: bufio.NewReader(a2), closed: make(chan struct{})}
	done2 := make(chan struct{})
	go func() { watchStream(c2, 5*time.Millisecond, func() bool { return true }); close(done2) }()
	c2.Close()
	select {
	case <-done2:
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher outlived its stream")
	}
}

// Through the route: a console stream an agent opened closes once its
// agent is refused, and a recheck that panics closes it too, without
// ending the process (#1162).
func TestAgentStreamRouteCutsARevokedAgent(t *testing.T) {
	for _, mode := range []string{"refused", "panics"} {
		p, _ := fixture(t)
		p.Hub = NewAgentHub()
		p.streamRecheck = 5 * time.Millisecond
		var state atomic.Value
		state.Store("allowed")
		mux := http.NewServeMux()
		p.agentRoutes(mux, func(r *http.Request, node string) bool {
			switch state.Load() {
			case "panics":
				panic("store read failed")
			case "refused":
				return false
			}
			return node == "n1"
		})
		srv := httptest.NewServer(mux)
		opened := make(chan error, 1)
		go func() {
			_, err := p.Hub.Stream(context.Background(), D{"op": "console"}, "n1")
			opened <- err
		}()
		jobs := p.Hub.Claim(context.Background(), "n1", "s1", 1, nil, time.Second)
		if len(jobs) != 1 || !jobs[0].Stream {
			t.Fatalf("claim = %v", jobs)
		}
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "GET /sites/v1/agent/streams/%s?node=n1 HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", jobs[0].ID, agentStreamUpgrade)
		reader := bufio.NewReader(c)
		status, _ := reader.ReadString('\n')
		if !strings.Contains(status, "101") {
			t.Fatalf("%s: upgrade answered %q", mode, status)
		}
		for line, _ := reader.ReadString('\n'); line != "\r\n" && line != ""; line, _ = reader.ReadString('\n') {
		}
		fmt.Fprint(c, `{"ok":true}`+"\n")
		if err := <-opened; err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
		_ = c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if _, err := reader.ReadByte(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s: an allowed stream was cut: %v", mode, err)
		}
		state.Store(mode)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
			t.Fatalf("%s: the stream outlived its agent: %v", mode, err)
		}
		c.Close()
		srv.Close()
	}
}
