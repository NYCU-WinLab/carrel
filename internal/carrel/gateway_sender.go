package carrel

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// gatewayRetryDelays is the wait before each retry of one gateway config: four
// attempts in all. A var so tests can shrink it. The gateway call already times
// out at 240 s, so more tries would only hide a real outage; maintenance
// retries later anyway.
var gatewayRetryDelays = []time.Duration{2 * time.Second, 10 * time.Second, 30 * time.Second}

// gatewaySenderStatus is what Status reports.
type gatewaySenderStatus struct {
	// Err is the last failure, nil after a success.
	Err error
	// Delivered is the newest generation the gateway took, 0 for none.
	Delivered uint64
}

// gatewaySender sends gateway configs in generation order, off the writer
// lock. It has its own mutex, like jumpMu and jumpGen in jump.go. Latest wins:
// a config still queued or being retried is dropped when a newer one arrives.
type gatewaySender struct {
	send func(gatewaySync) error
	// ctx ends when the process stops; nil never ends. A send that fails after
	// that is the shutdown itself, so it is not an incident and is not retried.
	ctx context.Context
	// delivered receives the fingerprints of the newest delivered config.
	delivered *atomic.Value

	mu        sync.Mutex
	gen       uint64
	pending   *gatewaySync
	pendingAt uint64
	running   bool
	lastErr   error
	sentGen   uint64
	wake      chan struct{}
	// inline makes Submit deliver before it returns. A golden test sets it so
	// the point where the gateway holds a config does not depend on timing.
	inline bool
}

func newGatewaySender(send func(gatewaySync) error, delivered *atomic.Value) *gatewaySender {
	return &gatewaySender{send: send, delivered: delivered, wake: make(chan struct{}, 1)}
}

// Submit queues g as the newest config and returns its generation. It never
// waits for a send.
func (s *gatewaySender) Submit(g gatewaySync) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	s.pending, s.pendingAt = &g, s.gen
	if s.inline && !s.running {
		s.pending = nil
		gen := s.gen
		s.mu.Unlock()
		s.deliver(g, gen)
		s.mu.Lock()
		return gen
	}
	if s.running {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	} else {
		s.running = true
		go s.run()
	}
	return s.gen
}

// Status reports the last error and the last delivered generation.
func (s *gatewaySender) Status() gatewaySenderStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return gatewaySenderStatus{Err: s.lastErr, Delivered: s.sentGen}
}

func (s *gatewaySender) run() {
	for {
		s.mu.Lock()
		g, gen := s.pending, s.pendingAt
		s.pending = nil
		if g == nil {
			s.running = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		s.deliver(*g, gen)
	}
}

// newer reports whether a newer config is queued.
func (s *gatewaySender) newer() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending != nil
}

// stopping reports whether the process is shutting down.
func (s *gatewaySender) stopping() bool { return s.ctx != nil && s.ctx.Err() != nil }

// deliver tries g up to len(gatewayRetryDelays)+1 times. It gives up on g as
// soon as a newer config is queued or the process stops.
//
// One outage is one ERROR (#1458): only the attempt that gives up on the
// newest config is an incident. A failure a retry or a newer config still
// covers is a WARN, and one during shutdown is INFO.
func (s *gatewaySender) deliver(g gatewaySync, gen uint64) {
	for attempt := 0; ; attempt++ {
		err := s.send(g)
		s.mu.Lock()
		s.lastErr = err
		if err == nil {
			if gen > s.sentGen {
				s.sentGen = gen
				s.delivered.Store(g.held)
			}
			s.mu.Unlock()
			return
		}
		replaced := s.pending != nil
		s.mu.Unlock()
		last := attempt >= len(gatewayRetryDelays)
		level := slog.LevelWarn
		switch {
		case s.stopping():
			level = slog.LevelInfo
		case last && !replaced:
			level = slog.LevelError
		}
		slog.Log(context.Background(), level, "gateway_send_failed", "event", "gateway_send_failed", "generation", gen, "attempt", attempt+1, "error", err.Error())
		if replaced || last || s.stopping() {
			return
		}
		if !s.pause(gatewayRetryDelays[attempt]) {
			return
		}
	}
}

// pause waits d and reports false when a newer config arrived meanwhile or the
// process is stopping.
func (s *gatewaySender) pause(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	var stopped <-chan struct{}
	if s.ctx != nil {
		stopped = s.ctx.Done()
	}
	for {
		select {
		case <-t.C:
			return !s.newer()
		case <-stopped:
			return false
		case <-s.wake:
			if s.newer() {
				return false
			}
		}
	}
}
