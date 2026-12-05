package carrel

import (
	"context"
	"strings"
	"testing"
	"time"
)

// No lab-wide pass reaches a private node: storage usage, the node files of
// a backup, the gateway and the jump host (#1121). Reconcile does, with its
// owner's rows only (#1123, site_isolation_test.go).
func TestLabWorkNeverCallsAPrivateNode(t *testing.T) {
	p, s, alice := pairedFixture(t)
	id, err := s.PairedSiteAdd(siteKindPrivate, alice, "alice", privatePrefix(1), []NodeConfig{{Name: "pve1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	s.Put("machines", 10110, alice, D{"vmid": 10110, "tenant_n": alice, "node": "s1-pve1", "ip": "10.1.1.10"})
	b := &countingBackend{}
	p.Backend = b
	e := &Execution{P: p, S: s, Ctx: context.Background()}
	e.RefreshStorage()
	// Backup asks p.Nodes() for node files; the gateway and the jump host
	// have fixed targets no stored node can take (labNodeTarget).
	for _, n := range p.Nodes() {
		if strings.HasPrefix(n.Target, "s1-") {
			t.Fatal("a private node is in Nodes")
		}
	}
	if labNodeTarget(NodeConfig{Name: "s1-pve1", Target: "carrel-jump"}) || labNodeTarget(NodeConfig{Name: "s1-pve1", Target: "carrel-gateway"}) {
		t.Fatal("a stored node may take the jump or gateway target")
	}
	if len(b.calls) == 0 {
		t.Fatal("the lab node was not called")
	}
	for _, target := range b.calls {
		if strings.HasPrefix(target, "s1-") {
			t.Fatal("a lab-wide pass called the private node", b.calls)
		}
	}
}

func TestAPrivateNodeGetsOnlyUsageFields(t *testing.T) {
	got := usageMachines([]D{{"vmid": 10110, "tenant_n": 1, "host": 10, "name": "home", "kind": "vm", "ip": "10.1.1.10",
		"mac": "02:ca", "readiness_token": "TOKEN", "disk_volume": "local:vm-1", "ca_principals": []any{"x"}}})
	if len(got) != 1 || len(got[0]) != len(usageFields) || strings.Contains(string(encoded(got)), "TOKEN") {
		t.Fatal(got)
	}
}

// A plugin a private node reports is no tool for anyone, and a freeze never
// runs on a private node, not even when asked for it by name (#1122).
func TestAPrivateNodesPluginsStayItsOwn(t *testing.T) {
	p, s, alice := pairedFixture(t)
	p.Hub = NewAgentHub()
	id, err := s.PairedSiteAdd(siteKindPrivate, alice, "alice", privatePrefix(1), []NodeConfig{{Name: "pve1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	freeze := PluginInfo{Name: frozenPlugin, Version: "0.2.0", Contract: 1, Supported: true}
	now := uint64(time.Now().UnixNano())
	p.Hub.Hello("s1-pve1", "s", AgentProtocol, "test", append(testPlugin(), freeze))
	p.Hub.Heartbeat("s1-pve1", "s", now, nil)
	tools, _ := p.pluginRegistry()
	if len(tools) != 0 {
		t.Fatal("a private node's plugin became a tool", tools)
	}
	e := &Execution{P: p, S: s, Ctx: context.Background()}
	if got := e.freezeNode(""); got != "" {
		t.Fatal("freeze picked", got)
	}
	if got := e.freezeNode("s1-pve1"); got != "" {
		t.Fatal("freeze took the private node it was asked for", got)
	}
	// The lab node still serves both once it reports them.
	p.Hub.Hello("pve1", "s", AgentProtocol, "test", append(testPlugin(), freeze))
	p.Hub.Heartbeat("pve1", "s", now, nil)
	if tools, _ := p.pluginRegistry(); len(tools) == 0 || e.freezeNode("") != "pve1" {
		t.Fatal("the lab node lost its plugins", tools)
	}
}
