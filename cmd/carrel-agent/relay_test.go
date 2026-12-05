package main

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The relay hands a guest's report and key pull to the control plane with
// the address the guest posted from, and gives the guest carrel's answer
// in the shape the guest routes use (#1099).
func TestTheRelayCarriesAGuestRequest(t *testing.T) {
	dir := t.TempDir()
	var got []map[string]any
	var paths []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		got = append(got, in)
		paths = append(paths, r.URL.Path+"?"+r.URL.RawQuery)
		if r.Header.Get("Authorization") != "Bearer x" {
			w.WriteHeader(403)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/status") && in["source"] == "10.1.1.10":
			_, _ = w.Write([]byte(`{"ok":true,"principals":["alice"]}`))
		case strings.HasSuffix(r.URL.Path, "/access") && in["source"] == "10.1.1.10":
			_, _ = w.Write([]byte(`{"ok":true,"principals":["alice"],"keys":""}`))
		case strings.HasSuffix(r.URL.Path, "/keys") && in["source"] == "10.1.1.10":
			_, _ = w.Write([]byte(`{"ok":true,"keys":"ssh-ed25519 AAAA carrel:alice\n"}`))
		default:
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"ok":false}`))
		}
	}))
	defer server.Close()
	ca := writeFile(t, dir, "ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
	conf, _ := json.Marshal(config{Control: server.URL, CAFile: ca, TokenFile: writeFile(t, dir, "token", "x"), Node: "s1-pve1"})
	a, err := load(writeFile(t, dir, "agent.json", string(conf)))
	if err != nil {
		t.Fatal(err)
	}
	h := a.relayHandler()
	call := func(path, from, body string) (int, string) {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.RemoteAddr = from + ":40000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		out, _ := io.ReadAll(w.Result().Body)
		return w.Code, string(out)
	}
	if code, out := call("/internal/guest-status", "10.1.1.10", `{"vmid":10110,"token":"t"}`); code != 200 || !strings.Contains(out, "principals") {
		t.Fatal(code, out)
	}
	if got[0]["source"] != "10.1.1.10" || got[0]["body"].(map[string]any)["token"] != "t" || paths[0] != "/sites/v1/agent/guest/status?node=s1-pve1" {
		t.Fatal(got[0], paths[0])
	}
	if code, out := call("/internal/guest-keys", "10.1.1.10", `{"vmid":10110,"token":"t"}`); code != 200 || out != "ssh-ed25519 AAAA carrel:alice\n" {
		t.Fatal(code, out)
	}
	// guest-access.py posts to its report base at each login and reads JSON (#1387).
	if code, out := call("/internal/guest-access", "10.1.1.10", `{"vmid":10110,"token":"t"}`); code != 200 || out != `{"ok":true,"principals":["alice"],"keys":""}` {
		t.Fatal(code, out)
	}
	if paths[len(paths)-1] != "/sites/v1/agent/guest/access?node=s1-pve1" {
		t.Fatal(paths[len(paths)-1])
	}
	if code, _ := call("/internal/guest-access", "10.1.1.11", `{"vmid":10110,"token":"t"}`); code != 403 {
		t.Fatal(code)
	}
	// The helper in guests made by v0.36.0 posts to the old path.
	if code, out := call("/apps/v1/guest/access", "10.1.1.10", `{"vmid":10110,"token":"t"}`); code != 200 || out != `{"ok":true,"principals":["alice"],"keys":""}` {
		t.Fatal(code, out)
	}
	if code, _ := call("/apps/v1/guest/access", "10.1.1.11", `{"vmid":10110,"token":"t"}`); code != 403 {
		t.Fatal(code)
	}
	// A refusal reaches the guest as a refusal: carrel-keys clears its keys
	// only on 403.
	if code, _ := call("/internal/guest-keys", "10.1.1.11", `{"vmid":10110,"token":"t"}`); code != 403 {
		t.Fatal(code)
	}
	if code, _ := call("/internal/guest-status", "10.1.1.10", `not json`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := call("/internal/other", "10.1.1.10", `{}`); code != 404 {
		t.Fatal(code)
	}
}

// A private site's agent reports the WireGuard public key the install made,
// and nothing before it exists (#1108).
func TestTheAgentReportsItsSiteKey(t *testing.T) {
	dir := t.TempDir()
	a := &agent{cfg: config{SiteKeyFile: dir + "/site.pub"}}
	if a.siteKey() != "" {
		t.Fatal("a key before the install made one")
	}
	writeFile(t, dir, "site.pub", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
	if a.siteKey() != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
		t.Fatal(a.siteKey())
	}
	if (&agent{}).siteKey() != "" {
		t.Fatal("a lab agent reported a key")
	}
}
