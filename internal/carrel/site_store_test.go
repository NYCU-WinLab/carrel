package carrel

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func pairedFixture(t *testing.T) (*Platform, *Store, int) {
	t.Helper()
	s, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	tn := int(num(s.Register("sub", "alice")["n"]))
	p := &Platform{Store: s, Config: Config{Site: "b09", Nodes: []NodeConfig{{Name: "pve1", Target: "x", Transport: "agent"}}}}
	return p, s, tn
}

func nodeNames(p *Platform) []string {
	out := []string{}
	for _, n := range p.Nodes() {
		out = append(out, n.Name)
	}
	return out
}

// A private site never joins Sites, so nothing lab-wide (reconcile, plugins,
// backups, quota, agent routes) reaches its node (PLAN 8.4, #1088).
func TestPrivateSitesStayOutOfSites(t *testing.T) {
	p, s, tn := pairedFixture(t)
	// The row asks for the lab node's target and SSH: both are ignored.
	id, err := s.PairedSiteAdd(siteKindPrivate, tn, "alice", "10.1", []NodeConfig{{Name: "pve1", Target: "x", Transport: "ssh"}})
	if err != nil || id != 1 {
		t.Fatal(id, err)
	}
	if len(p.privateSites(siteActive)) != 0 || len(p.privateSites(sitePending)) != 1 {
		t.Fatal("a pending site is active")
	}
	if err := s.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	if got := p.Sites(); len(got) != 1 || got[0].Name != "b09" {
		t.Fatal("a private site is in Sites", got)
	}
	if got := nodeNames(p); !slices.Equal(got, []string{"pve1"}) {
		t.Fatal("a private node is in Nodes", got)
	}
	if p.onAgent("s1-pve1") || p.siteOfNode("pve1").Name != "b09" {
		t.Fatal("a private node routes like a lab node")
	}
	got := p.privateSites(siteActive)
	if len(got) != 1 || got[0].Name != "alice" || got[0].Owner != tn || got[0].Prefix != "10.1" {
		t.Fatal(got)
	}
	want := NodeConfig{Name: "s1-pve1", Target: "s1-pve1", Transport: "agent"}
	if len(got[0].Nodes) != 1 || got[0].Nodes[0] != want {
		t.Fatal("the private node keeps what its row asked for", got[0].Nodes)
	}
	if err := s.PairedSiteState(id, siteRevoked); err != nil || len(p.privateSites(siteActive)) != 0 || len(p.privateSites(siteRevoked)) != 1 {
		t.Fatal("a revoked site is active", err)
	}
}

// An active stored lab site is a site like a config one, its nodes named by
// the site id so 2 sites' "pve1" never share a route.
func TestStoredLabSitesJoinSites(t *testing.T) {
	p, s, tn := pairedFixture(t)
	id, err := s.PairedSiteAdd(siteKindLab, tn, "gpu", "", []NodeConfig{{Name: "pve1", Target: "gpu-pve1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Sites()) != 1 {
		t.Fatal("a pending lab site is listed")
	}
	if err := s.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	got := p.Sites()
	if len(got) != 2 || got[1].Name != "gpu" || got[1].Nodes[0].Name != "s1-pve1" || got[1].Nodes[0].Target != "gpu-pve1" {
		t.Fatal(got)
	}
	if p.siteOfNode("s1-pve1").Name != "gpu" || p.siteOfNode("pve1").Name != "b09" {
		t.Fatal("node names collide")
	}
}

// A stored row that takes a config site's name or a node target already in
// use is left out, so it never stands in for a lab site or takes its route.
func TestStoredSitesThatClashAreLeftOut(t *testing.T) {
	p, s, tn := pairedFixture(t)
	for _, c := range []struct {
		kind, name string
		nodes      []NodeConfig
	}{
		{siteKindLab, "b09", []NodeConfig{{Name: "pve2", Target: "y"}}},
		{siteKindLab, "taker", []NodeConfig{{Name: "pve2", Target: "x"}}},
		{siteKindLab, "empty", nil},
		{siteKindPrivate, "nobody", nil},
		{siteKindLab, "twins", []NodeConfig{{Name: "pve2", Target: "z"}, {Name: "pve3", Target: "z"}}},
	} {
		id, err := s.PairedSiteAdd(c.kind, tn, c.name, "", c.nodes)
		if err != nil {
			continue // refused at the door is fine too
		}
		if err := s.PairedSiteState(id, siteActive); err != nil {
			t.Fatal(err)
		}
	}
	// A row written around PairedSiteAdd that names a target twice.
	s.Exec(`INSERT INTO paired_sites(kind,tenant,state,name,nodes) VALUES('lab',?,'active','dup',?)`, tn,
		`[{"name":"pve2","target":"z"},{"name":"pve3","target":"z"}]`)
	for i, target := range []string{"carrel-jump", "-oProxyCommand=x"} {
		s.Exec(`INSERT INTO paired_sites(kind,tenant,state,name,nodes) VALUES('lab',?,'active',?,?)`, tn,
			[]string{"jump", "inject"}[i], `[{"name":"pve4","target":"`+target+`","transport":"agent"}]`)
	}
	s.reloadPairedSites()
	if got := p.Sites(); len(got) != 1 || len(p.privateSites(siteActive)) != 0 {
		t.Fatal("a clashing row is used", got)
	}
	if got := nodeNames(p); !slices.Equal(got, []string{"pve1"}) {
		t.Fatal(got)
	}
}

func TestPairedSiteAddRefusesBadRows(t *testing.T) {
	_, s, tn := pairedFixture(t)
	if _, err := s.PairedSiteAdd(siteKindPrivate, tn, "alice", "10.1", []NodeConfig{{Name: "pve1"}}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ kind, name, node string }{
		{siteKindPrivate, "alice", "pve1"}, // the name is taken
		{"other", "x", "pve1"},
		{siteKindPrivate, "Bad.Name", "pve1"},
		{siteKindPrivate, "bob", "a.pve1"},
		{siteKindPrivate, "bob", ""},
		{siteKindPrivate, "bob", strings.Repeat("a", 41)},
	} {
		if _, err := s.PairedSiteAdd(c.kind, tn, c.name, "", []NodeConfig{{Name: c.node}}); err == nil {
			t.Fatal("accepted", c)
		}
	}
	// A private node's target is dropped, so 2 private nodes may name one.
	if _, err := s.PairedSiteAdd(siteKindPrivate, tn, "carol", "", []NodeConfig{{Name: "pve1", Target: "z"}, {Name: "pve2", Target: "z"}}); err != nil {
		t.Fatal(err)
	}
	for _, nodes := range [][]NodeConfig{{{Name: "pve1", Target: "a"}, {Name: "pve1", Target: "b"}}, {{Name: "pve1", Target: "z"}, {Name: "pve2", Target: "z"}},
		{{Name: "pve1", Target: "-oProxyCommand=x"}}, {{Name: "pve1", Target: "carrel-gateway", Transport: "agent"}}, {{Name: "pve1", Target: "y", Transport: "telnet"}}} {
		if _, err := s.PairedSiteAdd(siteKindLab, tn, "twice", "", nodes); err == nil {
			t.Fatal("a row that names a node or target twice was accepted", nodes)
		}
	}
}

// A pending or revoked row never pushes out an active one that shares its
// target: active rows reserve first.
func TestActiveStoredSitesReserveFirst(t *testing.T) {
	p, s, tn := pairedFixture(t)
	if _, err := s.PairedSiteAdd(siteKindLab, tn, "old", "", []NodeConfig{{Name: "pve2", Target: "gpu-pve1"}}); err != nil {
		t.Fatal(err)
	}
	id, _ := s.PairedSiteAdd(siteKindLab, tn, "gpu", "", []NodeConfig{{Name: "pve2", Target: "gpu-pve1"}})
	if err := s.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	if got := p.Sites(); len(got) != 2 || got[1].Name != "gpu" {
		t.Fatal("a pending row pushed out an active one", got)
	}
}

// A serial id is never issued twice, even after its row is deleted.
func TestPairedSiteIdsAreNotReused(t *testing.T) {
	s, _ := OpenStore(":memory:")
	tn := int(num(s.Register("sub", "alice")["n"]))
	a, _ := s.PairedSiteAdd("private", tn, "a", "10.1", nil)
	s.Exec(`DELETE FROM paired_sites WHERE id=?`, a)
	b, _ := s.PairedSiteAdd("private", tn, "b", "10.2", nil)
	if b <= a {
		t.Fatal(a, b)
	}
}

type countingBackend struct {
	mu    sync.Mutex
	calls []string
}

func (b *countingBackend) Call(_ context.Context, _ D, target string) (any, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, target)
	return D{}, nil
}

// Activating or revoking a stored site moves its targets without a
// restart: pending and revoked have no route and never fall back to SSH,
// active goes through the hub (#1133).
func TestAgentRoutesFollowStoredSites(t *testing.T) {
	p, s, tn := pairedFixture(t)
	p.Hub = NewAgentHub()
	ssh := &countingBackend{}
	p.Backend = ssh
	p.UseAgents()
	routed := p.Backend.(*RoutedBackend)
	id, err := s.PairedSiteAdd(siteKindLab, tn, "gpu", "", []NodeConfig{{Name: "pve1", Target: "gpu-pve1", Transport: "agent"}})
	if err != nil {
		t.Fatal(err)
	}
	call := func(target string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err := p.Backend.Call(ctx, D{"op": "status"}, target)
		return err
	}
	if err := call("gpu-pve1"); notActive(err) {
		t.Fatalf("pending: %v", err)
	}
	if err := s.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	if node, ok := routed.agent("gpu-pve1"); !ok || node != "s1-pve1" {
		t.Fatalf("active: %q %v", node, ok)
	}
	_ = call("gpu-pve1") // no agent polls here: the hub times out
	if err := s.PairedSiteState(id, siteRevoked); err != nil {
		t.Fatal(err)
	}
	if _, ok := routed.agent("gpu-pve1"); ok {
		t.Fatal("a revoked site keeps its route")
	}
	if err := call("gpu-pve1"); notActive(err) {
		t.Fatalf("revoked: %v", err)
	}
	if _, err := routed.Stream(context.Background(), D{}, "gpu-pve1"); err != errSiteNotActive {
		t.Fatalf("revoked stream: %v", err)
	}
	// Config nodes keep their routes; other targets stay on SSH.
	if node, ok := routed.agent("x"); !ok || node != "pve1" {
		t.Fatal("the config node lost its route")
	}
	if err := call("gateway"); err != nil {
		t.Fatal(err)
	}
	if len(ssh.calls) != 1 || ssh.calls[0] != "gateway" {
		t.Fatalf("SSH calls %v", ssh.calls)
	}
}

// A stored row whose target clashes with a config node never takes that
// node's route away.
func TestAStoredClashDoesNotBlockAConfigNode(t *testing.T) {
	p, s, tn := pairedFixture(t)
	p.Config.Nodes = append(p.Config.Nodes, NodeConfig{Name: "pve2", Target: "ssh-pve2"})
	p.Hub = NewAgentHub()
	ssh := &countingBackend{}
	p.Backend = ssh
	p.UseAgents()
	// PairedSiteAdd refuses the clash; a row written before that check
	// must still not block the config node.
	s.Exec(`INSERT INTO paired_sites(kind,tenant,state,name,prefix,nodes) VALUES('lab',?,'active','old','','[{"name":"pve9","target":"ssh-pve2"}]')`, tn)
	s.reloadPairedSites()
	if _, err := p.Backend.Call(context.Background(), D{}, "ssh-pve2"); err != nil {
		t.Fatal(err)
	}
	if len(ssh.calls) != 1 {
		t.Fatalf("SSH calls %v", ssh.calls)
	}
}

// An active stored site on SSH routes over SSH, as it did before #1133; a
// pending private site's node, known by its site id, has no route.
func TestStoredSitesOnSSHAndPrivateNodes(t *testing.T) {
	for _, transport := range []string{"ssh", ""} {
		p, s, tn := pairedFixture(t)
		p.Hub = NewAgentHub()
		ssh := &countingBackend{}
		p.Backend = ssh
		p.UseAgents()
		id, err := s.PairedSiteAdd(siteKindLab, tn, "gpu", "", []NodeConfig{{Name: "pve1", Target: "gpu-pve1", Transport: transport}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Backend.Call(context.Background(), D{}, "gpu-pve1"); notActive(err) {
			t.Fatalf("%q pending: %v", transport, err)
		}
		if err := s.PairedSiteState(id, siteActive); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Backend.Call(context.Background(), D{}, "gpu-pve1"); err != nil || len(ssh.calls) != 1 || ssh.calls[0] != "gpu-pve1" {
			t.Fatalf("%q active: %v %v", transport, err, ssh.calls)
		}
	}
	p, s, tn := pairedFixture(t)
	p.Hub = NewAgentHub()
	ssh := &countingBackend{}
	p.Backend = ssh
	p.UseAgents()
	id, err := s.PairedSiteAdd(siteKindPrivate, tn, "alice", "", []NodeConfig{{Name: "box"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Backend.Call(context.Background(), D{}, pairedNodeName(id, "box")); notActive(err) || len(ssh.calls) != 0 {
		t.Fatalf("pending private node: %v %v", err, ssh.calls)
	}
	if _, err := p.Backend.Call(context.Background(), D{}, ""); !notActive(err) {
		t.Fatal("an empty target is not a stored node")
	}
}

// notActive is true when err is NOT the site_not_active failure, so a test
// reads "if notActive(err) { fail }".
func notActive(err error) bool {
	f, ok := err.(Failure)
	return !ok || obj(f.Result["error"])["backend_code"] != "site_not_active"
}

// carrel-* targets and config aliases are never blocked by a stored row,
// and a target 2 config nodes share goes to the last, as before #1133.
func TestRoutesKeepInfrastructureAndConfigPrecedence(t *testing.T) {
	p, s, tn := pairedFixture(t)
	p.Config.Nodes = []NodeConfig{
		{Name: "pve1", Target: "carrel-node", Transport: "agent"},
		{Name: "pve2", Target: "carrel-node", Transport: "agent"},
	}
	p.Hub = NewAgentHub()
	ssh := &countingBackend{}
	p.Backend = ssh
	p.UseAgents()
	routed := p.Backend.(*RoutedBackend)
	if node, ok := routed.agent("carrel-node"); !ok || node != "pve2" {
		t.Fatalf("shared alias: %q", node)
	}
	for _, target := range []string{"carrel-gateway", "carrel-jump", "carrel-backup"} {
		s.Exec(`INSERT INTO paired_sites(kind,tenant,state,name,prefix,nodes) VALUES('lab',?,'revoked',?,'',?)`, tn, "old-"+strings.TrimPrefix(target, "carrel-"), `[{"name":"pve9","target":"`+target+`"}]`)
	}
	s.reloadPairedSites()
	for _, target := range []string{"carrel-gateway", "carrel-jump", "carrel-backup"} {
		if _, err := p.Backend.Call(context.Background(), D{}, target); err != nil {
			t.Fatalf("%s: %v", target, err)
		}
	}
	if len(ssh.calls) != 3 {
		t.Fatalf("SSH calls %v", ssh.calls)
	}
}

// A revoked site left out of the sites because another site took one of
// its targets still has its other targets refused.
func TestRevocationSurvivesATargetClash(t *testing.T) {
	p, s, tn := pairedFixture(t)
	p.Hub = NewAgentHub()
	ssh := &countingBackend{}
	p.Backend = ssh
	p.UseAgents()
	a, err := s.PairedSiteAdd(siteKindLab, tn, "aaa", "", []NodeConfig{{Name: "pve1", Target: "shared"}, {Name: "pve2", Target: "old-only"}})
	if err != nil {
		t.Fatal(err)
	}
	must(s.PairedSiteState(a, siteActive))
	must(s.PairedSiteState(a, siteRevoked))
	s.Exec(`INSERT INTO paired_sites(kind,tenant,state,name,prefix,nodes) VALUES('lab',?,'active','bbb','','[{"name":"pve1","target":"shared"}]')`, tn)
	s.reloadPairedSites()
	if _, err := p.Backend.Call(context.Background(), D{}, "old-only"); notActive(err) {
		t.Fatalf("revoked node after a clash: %v", err)
	}
	if _, err := p.Backend.(*RoutedBackend).Stream(context.Background(), D{}, "old-only"); err != errSiteNotActive {
		t.Fatalf("revoked console after a clash: %v", err)
	}
	if _, err := p.Backend.Call(context.Background(), D{}, "shared"); err != nil || len(ssh.calls) != 1 {
		t.Fatalf("the active site: %v %v", err, ssh.calls)
	}
}

// A later config node on SSH does not shadow an agent node that shares its
// alias, as with the map before #1133.
func TestSSHNodeDoesNotShadowAnAgentNode(t *testing.T) {
	p, _, _ := pairedFixture(t)
	p.Config.Nodes = []NodeConfig{{Name: "pve1", Target: "carrel-node", Transport: "agent"}, {Name: "pve2", Target: "carrel-node"}}
	p.Hub = NewAgentHub()
	p.Backend = &countingBackend{}
	p.UseAgents()
	if node, ok := p.Backend.(*RoutedBackend).agent("carrel-node"); !ok || node != "pve1" {
		t.Fatalf("%q %v", node, ok)
	}
}

// A private site's node whose agent cannot stream gets no SSH console; a
// stored lab node falls back to SSH like a config node.
func TestStoredAgentConsoles(t *testing.T) {
	p, s, tn := pairedFixture(t)
	p.Hub = NewAgentHub()
	p.Backend = &countingBackend{}
	p.UseAgents()
	routed := p.Backend.(*RoutedBackend)
	id, err := s.PairedSiteAdd(siteKindPrivate, tn, "alice", "", []NodeConfig{{Name: "box"}})
	if err != nil {
		t.Fatal(err)
	}
	must(s.PairedSiteState(id, siteActive))
	routed.Nodes = func() []NodeConfig { return append(p.nodeConfigs(), p.privateSites(siteActive)[0].Nodes...) }
	if _, err := routed.Stream(context.Background(), D{}, pairedNodeName(id, "box")); err != errSiteNotActive {
		t.Fatalf("private: %v", err)
	}
	lab, err := s.PairedSiteAdd(siteKindLab, tn, "gpu", "", []NodeConfig{{Name: "pve1", Target: "gpu-pve1", Transport: "agent"}})
	if err != nil {
		t.Fatal(err)
	}
	must(s.PairedSiteState(lab, siteActive))
	if _, err := routed.Stream(context.Background(), D{}, "gpu-pve1"); err == errSiteNotActive {
		t.Fatal("a lab node lost its SSH console fallback")
	}
}
