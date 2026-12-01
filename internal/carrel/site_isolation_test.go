package carrel

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

// recordingBackend keeps every request with its target and answers ok,
// failing the targets in down.
type recordingBackend struct {
	mu   sync.Mutex
	sent map[string][]D
	down map[string]bool
}

func (b *recordingBackend) Call(_ context.Context, r D, target string) (any, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sent == nil {
		b.sent = map[string][]D{}
	}
	b.sent[target] = append(b.sent[target], r)
	if b.down[target] {
		return nil, errors.New("down")
	}
	return D{}, nil
}

// A reconcile with alice's private site beside the lab sends the lab node the
// lab state and the private node only alice's rows (#1123).
// livePrivateAgent makes s1-pve1's agent poll once, so reconcile sends to it.
func livePrivateAgent(e *Execution) {
	e.P.Hub = NewAgentHub()
	e.P.Hub.Claim(context.Background(), "s1-pve1", "s", 1, nil, 0)
}

func TestReconcileSendsAPrivateSiteOnlyItsOwnersState(t *testing.T) {
	e, _, _, _ := privateStateFixture(t)
	b := &recordingBackend{}
	e.P.Backend = b
	livePrivateAgent(e)
	_ = attempt(func() { e.Reconcile() })
	lab, private := b.sent["x"], b.sent["s1-pve1"]
	if len(lab) == 0 || len(private) != 1 {
		t.Fatal("calls", len(lab), len(private))
	}
	text := string(encoded(private[0]))
	for _, leak := range []string{"bob", "10.200.2.", "TOKEN", "10111", "pbs:1", "140.113.60.170", "certificates", "fetch"} {
		if strings.Contains(text, leak) {
			t.Fatal("the private site got", leak)
		}
	}
	if !strings.Contains(text, "10110") || private[0]["revision"] == lab[0]["revision"] {
		t.Fatal("the private site lacks its own state", text)
	}
	labText := string(encoded(lab[0]))
	for _, want := range []string{"bob", "TOKEN-bob", "10111"} {
		if !strings.Contains(labText, want) {
			t.Fatal("the lab state lost", want)
		}
	}
	if strings.Contains(labText, "10110") {
		t.Fatal("the lab state holds the private machine")
	}
	if e.S.SiteGet("reconcile", "sent:alice") == nil {
		t.Fatal("the private site keeps no sent state")
	}
}

// A private site that is off never fails the lab's reconcile.
func TestAPrivateSiteThatIsOffDoesNotFailTheLab(t *testing.T) {
	e, _, _, _ := privateStateFixture(t)
	b := &recordingBackend{down: map[string]bool{"s1-pve1": true}}
	e.P.Backend = b
	livePrivateAgent(e)
	if failure := attempt(func() { e.Reconcile() }); failure != nil && strings.Contains(string(encoded(failure)), "node_adapter") {
		t.Fatal("the lab reconcile failed with the private site", failure)
	}
	if len(b.sent["x"]) == 0 || len(b.sent["s1-pve1"]) != 1 {
		t.Fatal(b.sent)
	}
}

// Only active private sites have routes; lab-wide lists stay lab only.
func TestOnlyActivePrivateNodesAreRouted(t *testing.T) {
	p, s, alice := pairedFixture(t)
	id, err := s.PairedSiteAdd(siteKindPrivate, alice, "alice", privatePrefix(1), []NodeConfig{{Name: "pve1"}})
	if err != nil {
		t.Fatal(err)
	}
	names := func() []string {
		out := []string{}
		for _, n := range p.routedNodes() {
			out = append(out, n.Name)
		}
		return out
	}
	if got := strings.Join(names(), ","); got != "pve1" {
		t.Fatal("a pending site is routed", got)
	}
	if err := s.PairedSiteState(id, siteActive); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(names(), ","); got != "pve1,s1-pve1" || len(p.nodeConfigs()) != 1 {
		t.Fatal("routes", got, p.nodeConfigs())
	}
	if err := s.PairedSiteState(id, siteRevoked); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(names(), ","); got != "pve1" {
		t.Fatal("a revoked site is routed", got)
	}
}

// A private site whose agent is not polling costs the pass nothing: it is
// skipped, not called and waited for.
func TestReconcileSkipsAPrivateSiteWhoseAgentIsAway(t *testing.T) {
	e, _, _, _ := privateStateFixture(t)
	b := &recordingBackend{}
	e.P.Backend = b
	e.P.Hub = NewAgentHub()
	_ = attempt(func() { e.Reconcile() })
	if len(b.sent["x"]) == 0 || len(b.sent["s1-pve1"]) != 0 {
		t.Fatal(b.sent)
	}
}
