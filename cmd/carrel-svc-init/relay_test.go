//go:build linux

package main

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

// slowConsole takes 1 write every 5 ms, as a serial console falls behind.
type slowConsole struct {
	mu  sync.Mutex
	out bytes.Buffer
}

func (c *slowConsole) Write(p []byte) (int, error) {
	time.Sleep(5 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.Write(p)
}

// A command that writes faster than the console reads is never held up:
// the relay drops what does not fit and says how much (#236).
func TestRelayDropsWhatTheConsoleCannotTake(t *testing.T) {
	console := &slowConsole{}
	input := strings.Repeat("x", 16<<20) // 16 MiB at once
	start := time.Now()
	relay(strings.NewReader(input), console)
	// 64 chunks at 5 ms each, plus the note: well under the 16 MiB a 14 KB/s
	// console would need 20 minutes for.
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the relay waited on the console: %v", took)
	}
	out := console.out.String()
	if !strings.Contains(out, "bytes of output dropped") {
		t.Fatal("no note of the dropped output")
	}
	if kept := strings.Count(out, "x"); kept == 0 || kept >= len(input) {
		t.Fatalf("kept %d of %d bytes", kept, len(input))
	}
}

// Output the console keeps up with goes through whole, with no note.
func TestRelayKeepsWhatFits(t *testing.T) {
	var out bytes.Buffer
	relay(strings.NewReader("hello\nworld\n"), &out)
	if out.String() != "hello\nworld\n" {
		t.Fatalf("got %q", out.String())
	}
}
