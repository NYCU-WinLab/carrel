package carrel

import (
	"context"
	"errors"
	"testing"
	"time"
)

func boundPrivateCalls(t *testing.T, claim, ceiling time.Duration) {
	t.Helper()
	oldClaim, oldCeiling := privateClaimWithin, privateCallCeiling
	privateClaimWithin, privateCallCeiling = claim, ceiling
	t.Cleanup(func() { privateClaimWithin, privateCallCeiling = oldClaim, oldCeiling })
}

// A private site's agent that never takes the job fails it within the claim
// bound, and one that takes it and goes quiet within the ceiling, so the
// writer is never held for a lab-sized timeout (#1096).
func TestAPrivateCallIsBounded(t *testing.T) {
	boundPrivateCalls(t, 50*time.Millisecond, 300*time.Millisecond)
	h := NewAgentHub()
	ctx := context.Background()
	started := time.Now()
	_, err := h.CallPrivate(ctx, D{"op": "reconcile"}, "s1-pve1", "s1-pve1")
	if err == nil || time.Since(started) > 250*time.Millisecond {
		t.Fatal("an untaken job waited", err, time.Since(started))
	}
	// Taken, then never answered: the agent keeps polling but holds it.
	done := make(chan time.Duration)
	go func() {
		started := time.Now()
		_, _ = h.CallPrivate(ctx, D{"op": "reconcile"}, "s1-pve1", "s1-pve1")
		done <- time.Since(started)
	}()
	var jobs []AgentJob
	for i := 0; i < 50 && len(jobs) == 0; i++ {
		jobs = h.Claim(ctx, "s1-pve1", "s", uint64(i+1), nil, 20*time.Millisecond)
	}
	if len(jobs) != 1 {
		t.Fatal("no job to take")
	}
	select {
	case took := <-done:
		if took < 250*time.Millisecond {
			t.Fatal("a taken job failed at the claim bound", took)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a taken job outlived the ceiling")
	}
}

// A private agent that answers in time is heard, and a lab call keeps its own
// timeout with no claim bound.
func TestAPrivateCallThatIsAnsweredReturnsItsResult(t *testing.T) {
	boundPrivateCalls(t, 200*time.Millisecond, time.Second)
	h := NewAgentHub()
	ctx := context.Background()
	go func() {
		for i := 1; i < 100; i++ {
			for _, j := range h.Claim(ctx, "s1-pve1", "s", uint64(i), nil, 20*time.Millisecond) {
				h.Complete("s1-pve1", j.ID, []byte(`{"ok":true,"result":{"node":"s1-pve1"}}`), false)
				return
			}
		}
	}()
	got, err := h.CallPrivate(ctx, D{"op": "inventory"}, "s1-pve1", "s1-pve1")
	if err != nil || str(obj(got)["node"]) != "s1-pve1" {
		t.Fatal(got, err)
	}
	lab, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	if _, err := h.Call(lab, D{"op": "inventory"}, "pve1", "pve1"); err == nil || errors.Is(err, errAgentDidNotClaim) {
		t.Fatal("a lab call took the private claim bound", err)
	}
}

// The router sends a private site's node through the bounded call.
func TestTheRouterBoundsAPrivateNode(t *testing.T) {
	boundPrivateCalls(t, 50*time.Millisecond, 300*time.Millisecond)
	b := &RoutedBackend{Hub: NewAgentHub(), SSH: &countingBackend{},
		Nodes:      func() []NodeConfig { return []NodeConfig{{Name: "s1-pve1", Target: "s1-pve1", Transport: "agent"}} },
		StoredKind: func(target string) string { return siteKindPrivate }}
	started := time.Now()
	if _, err := b.Call(context.Background(), D{"op": "reconcile"}, "s1-pve1"); err == nil || time.Since(started) > 250*time.Millisecond {
		t.Fatal("the router waited for a private node", err, time.Since(started))
	}
}
