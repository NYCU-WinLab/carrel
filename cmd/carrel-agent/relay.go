package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// tenantVRF is the VRF the guests' gateways live in (install-network.py).
const tenantVRF = "vrf_tenants"

// maxRelayBody bounds a guest's request, as the control plane's guest
// routes do.
const maxRelayBody = 64 << 10

// relayLoop serves the guests of a private site (#1099). They sit behind
// the owner's NAT and post their readiness reports and key pulls to their
// gateway; the agent hands each one to the control plane over its own
// signed-in connection, with the address the guest posted from. The
// control plane checks that address and the guest's token.
func (a *agent) relayLoop(ctx context.Context) {
	for ctx.Err() == nil {
		if err := a.serveRelay(ctx); err != nil {
			slog.Warn("guest_relay_failed", "error", err)
		}
		sleep(ctx, retry)
	}
}

func (a *agent) serveRelay(ctx context.Context) error {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		if err := c.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, tenantVRF)
		}); err != nil {
			return err
		}
		return bindErr
	}}
	l, err := lc.Listen(ctx, "tcp", a.cfg.GuestRelay)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: a.relayHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 20 * time.Second, MaxHeaderBytes: 8 << 10}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	slog.Info("guest_relay_listening", "address", a.cfg.GuestRelay, "vrf", tenantVRF)
	if err := srv.Serve(l); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// relayHandler takes the 3 guest routes and relays them. At most 8 run at
// once; the rest wait their turn, so a guest cannot flood the control plane.
func (a *agent) relayHandler() http.Handler {
	slots := make(chan struct{}, 8)
	mux := http.NewServeMux()
	for path, kind := range map[string]string{
		"/internal/guest-status": "status", "/internal/guest-keys": "keys",
		// guest-access.py asks at each login (#1387).
		"/internal/guest-access": "access",
		// The helper in guests made by v0.36.0 posts here.
		"/apps/v1/guest/access": "access",
	} {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-r.Context().Done():
				return
			}
			source, _, _ := net.SplitHostPort(r.RemoteAddr)
			var body map[string]any
			if json.NewDecoder(io.LimitReader(r.Body, maxRelayBody)).Decode(&body) != nil {
				http.Error(w, "invalid report", http.StatusBadRequest)
				return
			}
			status, out, err := a.relay(r.Context(), kind, source, body)
			if err != nil {
				slog.Warn("guest_relay_unanswered", "kind", kind, "error", err)
				http.Error(w, "carrel did not answer", http.StatusBadGateway)
				return
			}
			if kind == "keys" && status == http.StatusOK {
				// carrel-keys reads authorized_keys lines, as the guest
				// route serves them.
				var answer struct {
					Keys string `json:"keys"`
				}
				if json.Unmarshal(out, &answer) != nil {
					http.Error(w, "carrel's answer was not understood", http.StatusBadGateway)
					return
				}
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write([]byte(answer.Keys))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(out)
		})
	}
	return mux
}

// relay posts one guest request to the control plane and returns its status
// and body.
func (a *agent) relay(ctx context.Context, kind, source string, body map[string]any) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	payload, err := json.Marshal(map[string]any{"source": source, "body": body})
	if err != nil {
		return 0, nil, err
	}
	target := strings.TrimRight(a.cfg.Control, "/") + "/sites/v1/agent/guest/" + kind + "?node=" + url.QueryEscape(a.cfg.Node)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	a.authorize(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, err
	}
	if resp.StatusCode >= 500 && resp.StatusCode != http.StatusInternalServerError {
		return 0, nil, fmt.Errorf("relay got %s", resp.Status)
	}
	return resp.StatusCode, out, nil
}
