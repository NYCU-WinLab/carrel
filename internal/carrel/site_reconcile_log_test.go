package carrel

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestPrivateSiteFailureLevel(t *testing.T) {
	failure := func(code string) Failure {
		return Failure{D{"ok": false, "error": D{"code": "backend_unavailable", "backend_code": code}}}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		ctx     context.Context
		failure any
		want    string
	}{
		{context.Background(), failure("adapter_timeout"), "INFO"},
		{context.Background(), failure("adapter_process_failed"), "INFO"},
		{context.Background(), failure("adapter_internal"), "WARN"},
		{context.Background(), "panic", "WARN"},
		{cancelled, failure("adapter_internal"), "INFO"},
	} {
		var buf bytes.Buffer
		old := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		logPrivateSiteFailure(c.ctx, "private_site_reconcile_failed", "s", "n", c.failure)
		slog.SetDefault(old)
		if out := buf.String(); !strings.Contains(out, "level="+c.want) {
			t.Fatalf("want %s, got %s", c.want, out)
		}
	}
}
