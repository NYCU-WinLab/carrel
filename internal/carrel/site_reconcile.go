package carrel

import (
	"log/slog"
	"sync"
	"time"
)

// privateSiteGrace is how long a reconcile pass waits for the private
// sites it sent to before it returns; the sends go on after it.
var privateSiteGrace = 2 * time.Second

// reconcilePrivateSites sends each private site its state, each on its own:
// the owner's host is untrusted and may answer slowly or not at all, and
// the lab's reconcile must not wait for it (#568 review). A site gets one
// send at a time. One still running is skipped, and a later pass sends it
// the newer state. The returned channel closes when every send ended.
func (e *Execution) reconcilePrivateSites(sites []site, requests map[string]D) <-chan struct{} {
	done := make(chan struct{})
	var wg sync.WaitGroup
	// The operation's context ends with it; the sends may outlive it.
	bg := e.P.execution(e.P.ctx)
	for _, st := range sites {
		if _, busy := e.P.privateSending.LoadOrStore(st.Name, true); busy {
			slog.Info("private_site_reconcile_skipped", "site", st.Name, "reason", "a send is still running")
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer e.P.privateSending.Delete(st.Name)
			if failure := attempt(func() { bg.reconcileSite(st, requests[st.Name]) }); failure != nil {
				slog.Warn("private_site_reconcile_failed", "site", st.Name, "node", st.first().Name, "error", failure)
			}
		}()
	}
	go func() { wg.Wait(); close(done) }()
	return done
}

// reconcileSite sends a private site its state: the first node, then its
// followers, as Reconcile does for a lab site.
func (e *Execution) reconcileSite(st site, request D) {
	key := e.P.reconcileKey(st)
	revision := str(request["revision"])
	sent := obj(e.S.SiteGet("reconcile", key))
	if str(sent["revision"]) != revision {
		previous, pending := sent["previous"]
		if !pending {
			previous = sent["revision"]
		}
		e.S.SitePut("reconcile", key, D{"revision": revision, "previous": previous})
	}
	e.Call(request, st.first().Target)
	if _, pending := obj(e.S.SiteGet("reconcile", key))["previous"]; pending {
		e.S.SitePut("reconcile", key, D{"revision": revision})
	}
	for _, n := range st.refs()[1:] {
		if failure := attempt(func() { e.Call(merge(request, D{"first": false}), n.Target) }); failure != nil {
			slog.Warn("private_site_follower_failed", "site", st.Name, "node", n.Name, "error", failure)
		}
	}
}
