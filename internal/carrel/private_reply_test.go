package carrel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func reply(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A private site's reply may name only its own VMIDs, with finite,
// bounded numbers and no negative capacity (#1097).
func TestAPrivateReplyIsChecked(t *testing.T) {
	own := map[int]bool{10110: true}
	for _, c := range []struct {
		request D
		reply   string
		ok      bool
	}{
		{D{"op": "status", "machine": D{"vmid": 10110}}, `{"vmid":10110,"status":"running"}`, true},
		{D{"op": "status", "machine": D{"vmid": 10110}}, `{"vmid":10210,"status":"running"}`, false},
		{D{"op": "guest_tasks"}, `{"tasks":[{"vmid":10210}]}`, false},
		{D{"op": "metrics", "machine": D{"vmid": 10110}}, `{"cpu":1e300}`, false},
		{D{"op": "metrics", "machine": D{"vmid": 10110}}, `{"cpu":-0.5}`, true},
		{D{"op": "inventory"}, `{"status":{"memory":{"total":-1}}}`, false},
		{D{"op": "inventory"}, `{"storage":{"used":1e19}}`, false},
		{D{"op": "inventory"}, `{"resources":[{"vmid":10110,"maxmem":-5,"type":"qemu"}]}`, false},
	} {
		_, err := checkPrivateReply(c.request, reply(t, c.reply), own)
		if (err == nil) != c.ok {
			t.Error(c.request["op"], c.reply, err)
		}
	}
	// An inventory keeps only the site's own guests: another tenant's VMID
	// on the host is not counted, nor refused.
	got, err := checkPrivateReply(D{"op": "inventory"}, reply(t, `{"resources":[{"vmid":10110,"type":"qemu"},{"vmid":10210,"type":"qemu"},{"vmid":"x"}]}`), own)
	if err != nil || len(dicts(obj(got)["resources"])) != 1 || integer(dicts(obj(got)["resources"])[0]["vmid"]) != 10110 {
		t.Fatal(got, err)
	}
}

// The router checks a private node's answer before the caller sees it.
func TestTheRouterChecksAPrivateReply(t *testing.T) {
	h := NewAgentHub()
	b := &RoutedBackend{Hub: h, SSH: &countingBackend{},
		Nodes:      func() []NodeConfig { return []NodeConfig{{Name: "s1-pve1", Target: "s1-pve1", Transport: "agent"}} },
		StoredKind: func(string) string { return siteKindPrivate },
		OwnVMIDs:   func(string) map[int]bool { return map[int]bool{10110: true} }}
	ctx := context.Background()
	answer := func(body string) {
		go func() {
			for i := 1; i < 100; i++ {
				for _, j := range h.Claim(ctx, "s1-pve1", "s", uint64(i), nil, 20*time.Millisecond) {
					h.Complete("s1-pve1", j.ID, []byte(`{"ok":true,"result":`+body+`}`), false)
					return
				}
			}
		}()
	}
	answer(`{"vmid":10210}`)
	if _, err := b.Call(ctx, D{"op": "status", "machine": D{"vmid": 10110}}, "s1-pve1"); err == nil {
		t.Fatal("a foreign vmid passed the router")
	}
	answer(`{"vmid":10110,"status":"running"}`)
	got, err := b.Call(ctx, D{"op": "status", "machine": D{"vmid": 10110}}, "s1-pve1")
	if err != nil || str(obj(got)["status"]) != "running" {
		t.Fatal(got, err)
	}
}

// No reply panics the check, whatever its shape.
func FuzzCheckPrivateReply(f *testing.F) {
	for _, s := range []string{`{"resources":[{"vmid":1}]}`, `[1,2,{"vmid":-1}]`, `"x"`, `null`, `{"a":{"b":[{"total":1e18}]}}`} {
		f.Add(s, "inventory")
	}
	f.Fuzz(func(t *testing.T, body, op string) {
		var v any
		if json.NewDecoder(strings.NewReader(body)).Decode(&v) != nil {
			return
		}
		out, err := checkPrivateReply(D{"op": op}, v, map[int]bool{1: true})
		if err == nil {
			encoded(out)
		}
	})
}

// A private site's cloud_init files are bounded, so a reply cannot grow
// the database (#1212).
func TestAPrivateCloudInitIsBounded(t *testing.T) {
	own := map[int]bool{10110: true}
	req := D{"op": "cloud_init_read", "machine": D{"vmid": 10110}}
	ok := `{"cloud_init":{"user":"` + strings.Repeat("a", maxCloudInitFile) + `","network":"n"}}`
	big := `{"cloud_init":{"user":"u","network":"` + strings.Repeat("a", maxCloudInitFile+1) + `"}}`
	if _, err := checkPrivateReply(req, reply(t, ok), own); err != nil {
		t.Error(err)
	}
	if _, err := checkPrivateReply(req, reply(t, big), own); err == nil {
		t.Error("an oversized cloud_init file was accepted")
	}
	okMeta := `{"cloud_init":{"user":"u","network":"n","meta":"` + strings.Repeat("a", maxCloudInitFile) + `"}}`
	bigMeta := `{"cloud_init":{"user":"u","network":"n","meta":"` + strings.Repeat("a", maxCloudInitFile+1) + `"}}`
	if _, err := checkPrivateReply(req, reply(t, okMeta), own); err != nil {
		t.Error(err)
	}
	if _, err := checkPrivateReply(req, reply(t, bigMeta), own); err == nil {
		t.Error("an oversized cloud_init meta file was accepted")
	}
}
