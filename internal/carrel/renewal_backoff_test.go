package carrel

import (
	"testing"
	"time"
)

// A failing renewal waits before it runs again, up to a day, and a
// success resets the wait (#1435).
func TestRenewalBacksOffPerLineage(t *testing.T) {
	p := &Platform{}
	runs := map[string]int{}
	fail := func(lineage string) func() {
		return func() { runs[lineage]++; panic("issuance failed") }
	}
	for range 3 {
		if recoverValue(func() { p.renewWithBackoff("alice", fail("alice")) }) == nil && runs["alice"] == 0 {
			t.Fatal("the first failure must reach the caller")
		}
	}
	if runs["alice"] != 1 {
		t.Fatalf("alice renewed %d times within the backoff, want 1", runs["alice"])
	}
	// Another lineage has its own backoff.
	_ = recoverValue(func() { p.renewWithBackoff("bob", fail("bob")) })
	if runs["bob"] != 1 {
		t.Fatal("bob waited on alice's backoff")
	}
	b := p.renewals["alice"]
	if b.wait != 10*time.Minute {
		t.Fatalf("first wait %v", b.wait)
	}
	for range 12 {
		b.next = time.Time{}
		_ = recoverValue(func() { p.renewWithBackoff("alice", fail("alice")) })
	}
	if b.wait != 24*time.Hour {
		t.Fatalf("wait is capped at a day, got %v", b.wait)
	}
	b.next = time.Time{}
	p.renewWithBackoff("alice", func() {})
	if b.wait != 0 || !b.next.IsZero() {
		t.Fatal("a success resets the backoff")
	}
	// The origin keeps its 6 hour cap.
	var origin backoff
	for range 12 {
		origin.next = time.Time{}
		_ = origin.try(time.Now(), func() { panic("x") })
	}
	if origin.wait != 6*time.Hour {
		t.Fatalf("origin cap %v", origin.wait)
	}
}
