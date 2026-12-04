package carrel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Telemetry sends what an admin must see to an OTLP/HTTP collector
// (PLAN 9.1): every WARN and ERROR log record, the gauges handed to Gauge,
// and the spans handed to Span. It never slows the caller: items wait in a bounded queue, a full
// queue drops them, and a collector that does not answer costs one line on
// stderr a minute. A nil *Telemetry does nothing, so callers need no check.
type Telemetry struct {
	url       string
	tokenFile string
	site      string
	client    *http.Client
	stderr    slog.Handler
	queue     chan telemetryItem
	done      chan struct{}
	wg        sync.WaitGroup
	failedAt  time.Time
	// mu guards the count of records exported per level and message this minute.
	mu     sync.Mutex
	minute time.Time
	sent   map[string]int
}

// telemetryItem is one OTLP log record, metric or span.
type telemetryItem struct {
	metric, span bool
	body         D
}

const (
	telemetryQueue = 512
	telemetryBatch = 200
	telemetryFlush = 2 * time.Second
	telemetrySend  = 5 * time.Second
	telemetryValue = 400
	// telemetryRepeat is how many records with one message leave in a
	// minute. Some warnings answer requests anyone can send: without a cap
	// an outsider would set the export rate and crowd out other records.
	telemetryRepeat = 20
)

// NewTelemetry starts the sender, or returns nil when the configuration
// names no collector. stderr receives its own failures: they are never
// exported, so a dead collector cannot feed itself.
func NewTelemetry(c Config, stderr slog.Handler) *Telemetry {
	if c.TelemetryURL == "" {
		return nil
	}
	return newTelemetry(c, &http.Client{Timeout: telemetrySend}, stderr)
}

func newTelemetry(c Config, client *http.Client, stderr slog.Handler) *Telemetry {
	// The request carries the write token: it goes to the configured host
	// and nowhere a redirect points.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t := &Telemetry{
		url:       strings.TrimRight(c.TelemetryURL, "/"),
		tokenFile: c.TelemetryTokenFile,
		site:      c.OriginHost(),
		client:    client,
		stderr:    stderr,
		queue:     make(chan telemetryItem, telemetryQueue),
		done:      make(chan struct{}),
		sent:      map[string]int{},
	}
	t.wg.Add(1)
	go t.loop()
	return t
}

// Close sends what is queued and stops the sender.
func (t *Telemetry) Close() {
	if t == nil {
		return
	}
	close(t.done)
	t.wg.Wait()
}

// Handler wraps the process's log handler: records at WARN and above also
// go to the collector, up to telemetryRepeat a minute for one message.
// Attributes bound with With stay on stderr only; carrel binds none.
func (t *Telemetry) Handler(h slog.Handler) slog.Handler {
	if t == nil {
		return h
	}
	return telemetryHandler{h, t}
}

type telemetryHandler struct {
	slog.Handler
	t *Telemetry
}

func (h telemetryHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		h.t.log(r)
	}
	return h.Handler.Handle(ctx, r)
}
func (h telemetryHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return telemetryHandler{h.Handler.WithAttrs(a), h.t}
}
func (h telemetryHandler) WithGroup(name string) slog.Handler {
	return telemetryHandler{h.Handler.WithGroup(name), h.t}
}

func (t *Telemetry) log(r slog.Record) {
	t.mu.Lock()
	if r.Time.Sub(t.minute) >= time.Minute {
		t.minute, t.sent = r.Time, map[string]int{}
	}
	// Counted per level: a flood of warnings must not use up the errors
	// that share its message, as operation_failed does.
	key := r.Level.String() + " " + r.Message
	t.sent[key]++
	repeated := t.sent[key] > telemetryRepeat
	t.mu.Unlock()
	if repeated {
		return
	}
	attrs := []D{}
	r.Attrs(func(a slog.Attr) bool {
		attrs = append(attrs, otlpString(a.Key, truncate(fmt.Sprint(a.Value.Resolve().Any()), telemetryValue)))
		return true
	})
	severity := 13 // WARN
	if r.Level >= slog.LevelError {
		severity = 17
	}
	t.enqueue(telemetryItem{body: D{
		"timeUnixNano":   strconv.FormatInt(r.Time.UnixNano(), 10),
		"severityNumber": severity,
		"severityText":   r.Level.String(),
		"body":           D{"stringValue": r.Message},
		"attributes":     attrs,
	}})
}

// Gauge queues one reading. attrs are key, value pairs; every point carries
// them itself, because a collector may return points without the resource.
func (t *Telemetry) Gauge(name, unit string, value float64, attrs ...string) {
	if t == nil {
		return
	}
	point := D{"timeUnixNano": strconv.FormatInt(time.Now().UnixNano(), 10), "asDouble": value, "attributes": []D{}}
	for i := 0; i+1 < len(attrs); i += 2 {
		point["attributes"] = append(point["attributes"].([]D), otlpString(attrs[i], attrs[i+1]))
	}
	t.enqueue(telemetryItem{metric: true, body: D{"name": name, "unit": unit, "gauge": D{"dataPoints": []D{point}}}})
}

// Span queues one finished tool call. tenant is the tenant number, or 0 when
// the call named none; outcome is "ok" or the error code. Nothing else about
// the call leaves: arguments and results stay out of the trace.
//
// extra are more key, value pairs; skill_get passes the skill and its version.
func (t *Telemetry) Span(tool string, tenant int, start time.Time, outcome string, extra ...string) {
	if t == nil {
		return
	}
	ids := make([]byte, 24)
	_, _ = rand.Read(ids)
	status := D{"code": 1}
	if outcome != "ok" && !callerRefusal(outcome) {
		status = D{"code": 2, "message": outcome}
	}
	attrs := []D{otlpString("carrel.tool", tool), otlpString("carrel.outcome", outcome)}
	if tenant > 0 {
		attrs = append(attrs, otlpString("carrel.tenant", strconv.Itoa(tenant)))
	}
	for i := 0; i+1 < len(extra); i += 2 {
		attrs = append(attrs, otlpString(extra[i], extra[i+1]))
	}
	t.enqueue(telemetryItem{span: true, body: D{
		"traceId":           hex.EncodeToString(ids[:16]),
		"spanId":            hex.EncodeToString(ids[16:]),
		"name":              tool,
		"kind":              2, // SERVER
		"startTimeUnixNano": strconv.FormatInt(start.UnixNano(), 10),
		"endTimeUnixNano":   strconv.FormatInt(time.Now().UnixNano(), 10),
		"attributes":        attrs,
		"status":            status,
	}})
}

// callerRefusal reports whether an error code is an expected refusal of the
// caller's input, not a fault of the service. Such a span keeps status OK and
// carries the code in carrel.outcome, so usage_report still counts it.
func callerRefusal(code string) bool {
	switch code {
	case "not_found", "invalid", "forbidden":
		return true
	}
	return false
}

func (t *Telemetry) enqueue(item telemetryItem) {
	select {
	case t.queue <- item:
	default:
		// Full: the collector is slow or gone. Dropping keeps the caller fast.
	}
}

func otlpString(key, value string) D {
	return D{"key": key, "value": D{"stringValue": value}}
}

func (t *Telemetry) loop() {
	defer t.wg.Done()
	tick := time.NewTicker(telemetryFlush)
	defer tick.Stop()
	var logs, metrics, spans []D
	flush := func() {
		if len(logs) > 0 {
			t.post("/v1/logs", D{"resourceLogs": []D{{"resource": t.otlpResource(), "scopeLogs": []D{{"scope": D{"name": "carrel"}, "logRecords": logs}}}}})
			logs = nil
		}
		if len(metrics) > 0 {
			t.post("/v1/metrics", D{"resourceMetrics": []D{{"resource": t.otlpResource(), "scopeMetrics": []D{{"scope": D{"name": "carrel"}, "metrics": metrics}}}}})
			metrics = nil
		}
		if len(spans) > 0 {
			t.post("/v1/traces", D{"resourceSpans": []D{{"resource": t.otlpResource(), "scopeSpans": []D{{"scope": D{"name": "carrel"}, "spans": spans}}}}})
			spans = nil
		}
	}
	add := func(item telemetryItem) {
		if item.span {
			spans = append(spans, item.body)
		} else if item.metric {
			metrics = append(metrics, item.body)
		} else {
			logs = append(logs, item.body)
		}
	}
	for {
		select {
		case item := <-t.queue:
			add(item)
			if len(logs)+len(metrics)+len(spans) >= telemetryBatch {
				flush()
			}
		case <-tick.C:
			flush()
		case <-t.done:
			for {
				select {
				case item := <-t.queue:
					add(item)
					continue
				default:
				}
				break
			}
			flush()
			return
		}
	}
}

// otlpResource names the sender. service.instance.id is the site's host
// name, so one collector can take several sites apart.
func (t *Telemetry) otlpResource() D {
	return D{"attributes": []D{otlpString("service.name", "carrel"), otlpString("service.version", Version),
		otlpString("service.instance.id", t.site)}}
}

// post sends one request. The token is read on every send, so rotating it
// needs no restart.
func (t *Telemetry) post(path string, body D) {
	problem := func() string {
		var token []byte
		if t.tokenFile != "" {
			var err error
			if token, err = os.ReadFile(t.tokenFile); err != nil {
				return "token file unreadable"
			}
			if token = bytes.TrimSpace(token); len(token) == 0 {
				return "token file empty"
			}
		}
		content, err := json.Marshal(body)
		if err != nil {
			return "encoding failed"
		}
		req, err := http.NewRequest(http.MethodPost, t.url+path, bytes.NewReader(content))
		if err != nil {
			return "invalid request"
		}
		req.Header.Set("Content-Type", "application/json")
		if token != nil {
			req.Header.Set("Authorization", "Bearer "+string(token))
		}
		resp, err := t.client.Do(req)
		if err != nil {
			return "collector unreachable"
		}
		defer resp.Body.Close()
		// Read to the end so the connection is used again.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return "collector answered " + strconv.Itoa(resp.StatusCode)
		}
		return ""
	}()
	if problem == "" || time.Since(t.failedAt) < time.Minute {
		return
	}
	t.failedAt = time.Now()
	// Straight to stderr at INFO, never through the exporting handler.
	r := slog.NewRecord(t.failedAt, slog.LevelInfo, "telemetry_export_failed", 0)
	r.AddAttrs(slog.String("path", path), slog.String("problem", problem))
	_ = t.stderr.Handle(context.Background(), r)
}

// reportCapacity hands each node's admission view to telemetry: what the
// Proxmox metric server does not export. An alert rule on
// carrel.node.storage.utilization is how an admin hears about a watermark,
// carrel.node.storage.metadata_unreadable about a thin pool whose metadata
// reading failed, and carrel.node.reachable about a node the control plane
// cannot read.
func (p *Platform) reportCapacity() {
	t := p.Telemetry
	e := p.execution(p.ctx)
	nodes := p.Nodes()
	inventories, times, failures := e.inventories(nodes, true)
	for i, n := range nodes {
		if failures[i] != nil {
			t.Gauge("carrel.node.reachable", "1", 0, "node", n.Name)
			continue
		}
		t.Gauge("carrel.node.reachable", "1", 1, "node", n.Name)
		reservations, snapshots := e.nodeLoad(n, nil)
		c := summarize(obj(inventories[i]), reservations, snapshots, times[i], n.Private)
		allocatable, disk, memory := obj(c["allocatable"]), obj(obj(c["physical"])["disk"]), obj(obj(c["physical"])["memory"])
		for _, dim := range []struct {
			key, name, unit string
			scale           float64
		}{{"vcpu", "vcpu", "{vcpu}", 1}, {"memory_gib", "memory", "By", GiB}, {"disk_gib", "disk", "By", GiB}} {
			a := obj(allocatable[dim.key])
			t.Gauge("carrel.node."+dim.name+".committed", dim.unit, num(a["committed"])*dim.scale, "node", n.Name)
			t.Gauge("carrel.node."+dim.name+".limit", dim.unit, num(a["limit"])*dim.scale, "node", n.Name)
		}
		if total := num(disk["total"]); total > 0 {
			// A thin pool is as full as the fuller of its data and metadata (#993).
			t.Gauge("carrel.node.storage.utilization", "1", max(num(disk["used"])/total, num(disk["thin_metadata_used"])), "node", n.Name)
		}
		// A failed metadata reading blocks growth but is not a full pool (#1028):
		// it gets its own signal so the alert names the cause.
		if r, ok := disk["thin_metadata_readable"].(bool); ok {
			unreadable := 0.0
			if !r {
				unreadable = 1
			}
			t.Gauge("carrel.node.storage.metadata_unreadable", "1", unreadable, "node", n.Name)
		}
		t.Gauge("carrel.node.snapshot.counted", "By", num(disk["snapshot_gib"])*GiB, "node", n.Name)
		t.Gauge("carrel.node.snapshot.declared", "By", num(disk["snapshot_declared_gib"])*GiB, "node", n.Name)
		if total := num(memory["total"]); total > 0 {
			t.Gauge("carrel.node.memory.utilization", "1", num(memory["used"])/total, "node", n.Name)
		}
		// What the node's running machines need of the memory they were
		// given, added up: the number a memory ratio would be set from
		// (PLAN 5.2). Only machines with the balloon device report.
		var guests D
		if attempt(func() { guests = obj(e.Call(D{"op": "guest_memory"}, n.Target)) }) != nil {
			continue
		}
		t.Gauge("carrel.node.guest.running", "{machine}", num(guests["running"]), "node", n.Name)
		t.Gauge("carrel.node.guest.reporting", "{machine}", num(guests["reporting"]), "node", n.Name)
		t.Gauge("carrel.node.guest.memory.assigned", "By", num(guests["assigned_bytes"]), "node", n.Name)
		t.Gauge("carrel.node.guest.memory.needed", "By", num(guests["assigned_bytes"])-num(guests["available_bytes"]), "node", n.Name)
	}
}

// startTelemetry reports capacity every minute, on its own clock: a slow
// reconcile must not leave a gap an alert rule reads as silence.
func (p *Platform) startTelemetry() {
	if p.Telemetry == nil {
		return
	}
	p.wg.Add(1)
	started := time.Now()
	go func() {
		defer p.wg.Done()
		for {
			_ = attempt(func() { p.reportBackupAge(started) })
			_ = attempt(p.reportCapacity)
			if !sleep(p.ctx, time.Minute) {
				return
			}
		}
	}()
}
