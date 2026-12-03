package carrel

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// exampleConfig is sites/example/config.json with the database in dir.
func exampleConfig(t *testing.T, dir string) []byte {
	t.Helper()
	content, err := os.ReadFile("../../sites/example/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(content, &c); err != nil {
		t.Fatal(err)
	}
	c["database"] = filepath.Join(dir, "carrel.db")
	out, _ := json.Marshal(c)
	return out
}

// The control plane starts from sites/example/ with no WinLab value, and a
// token in none of its groups is refused (#1251).
func TestControlPlaneStartsFromTheExampleSite(t *testing.T) {
	dir := t.TempDir()
	content := exampleConfig(t, dir)
	if bytes.Contains(bytes.ToLower(content), []byte("winlab")) {
		t.Fatalf("example config holds a WinLab value: %s", content)
	}
	c, err := LoadConfig(content)
	if err != nil {
		t.Fatal(err)
	}
	if c.Domain != "example.org" || c.PublicHost != "carrel.example.org" || c.OIDC.ProjectGroupPrefix != "" {
		t.Fatalf("defaults: domain %q public_host %q prefix %q", c.Domain, c.PublicHost, c.OIDC.ProjectGroupPrefix)
	}
	s, err := OpenStore(c.Database)
	if err != nil {
		t.Fatal(err)
	}
	zone, host := specialZone, publicHost
	p := NewPlatform(s, &fakeBackend{inventory: baseInventory()}, c)
	t.Cleanup(func() { p.Close(); s.DB.Close(); specialZone, publicHost = zone, host })
	if specialZone != "example.org" || publicHost != "carrel.example.org" {
		t.Fatalf("zone %q host %q", specialZone, publicHost)
	}
	req := httptest.NewRequest("GET", "https://carrel.example.org/healthz", nil)
	r := httptest.NewRecorder()
	NewApp(p, nil).ServeHTTP(r, req)
	if r.Code != 200 || strings.Contains(strings.ToLower(r.Body.String()), "winlab") {
		t.Fatalf("healthz %d %s", r.Code, r.Body)
	}

	oidc := c.OIDC.WithDefaults()
	member := D{"sub": "s1", "preferred_username": "ann", "groups": []any{"/carrel-member", "/winlab-projects/x"}}
	who, err := oidc.identity(member)
	if err != nil || who["admin"] != false || len(who["projects"].([]string)) != 0 {
		t.Fatalf("member: %v %v", who, err)
	}
	for _, groups := range [][]any{{"/winlab-admin"}, {"/lab-member/112"}, {"/other"}, {}} {
		if _, err := oidc.identity(D{"sub": "s2", "preferred_username": "bob", "groups": groups}); err == nil {
			t.Fatalf("signed in with %v", groups)
		}
	}
}

// Neither the zone nor who may sign in falls back to a WinLab value: a config
// without them does not start (#1251).
func TestTheExampleSiteNeedsDomainAndGroups(t *testing.T) {
	base := exampleConfig(t, t.TempDir())
	groups := "oidc.admin_groups and oidc.member_groups are required"
	for name, tc := range map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"no domain": {func(c map[string]any) { delete(c, "domain") }, "domain is required"},
		// B09's config: the origin is under winlab.tw, which was the default.
		"no domain, WinLab origin": {func(c map[string]any) { delete(c, "domain"); c["origin"] = "https://carrel.winlab.tw" }, "domain is required"},
		"no admin groups":          {func(c map[string]any) { delete(c["oidc"].(map[string]any), "admin_groups") }, groups},
		"no member groups":         {func(c map[string]any) { delete(c["oidc"].(map[string]any), "member_groups") }, groups},
		"no oidc":                  {func(c map[string]any) { delete(c, "oidc") }, groups},
	} {
		var c map[string]any
		must(json.Unmarshal(base, &c))
		tc.edit(c)
		content, _ := json.Marshal(c)
		if _, err := LoadConfig(content); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Without an issuer nobody signs in, so no groups are needed.
	var c map[string]any
	must(json.Unmarshal(base, &c))
	delete(c, "issuer")
	delete(c, "oidc")
	content, _ := json.Marshal(c)
	if _, err := LoadConfig(content); err != nil {
		t.Fatalf("no issuer: %v", err)
	}
}

// With no project_group_prefix the alumni schedule leaves project tenants
// alone: asking about the bare name would find no group and end the project.
func TestAlumniLeavesProjectsAloneWithoutAPrefix(t *testing.T) {
	p, _ := fixture(t)
	p.Config.OIDC.ProjectGroupPrefix = ""
	asked := []string{}
	e := p.execution(t.Context())
	e.CheckAlumni(time.Now(), alumniLookup{
		member: func(string) (KeycloakMember, error) {
			return KeycloakMember{State: MemberEnabled, Groups: []string{"/lab-member/112"}}, nil
		},
		project: func(path string) (bool, []KeycloakMember, error) { asked = append(asked, path); return false, nil, nil },
	})
	if len(asked) != 0 {
		t.Fatalf("asked about %v", asked)
	}
	if n := len(p.Store.Rows("SELECT n FROM tenants WHERE grace_started_at IS NOT NULL")); n != 0 {
		t.Fatalf("%d tenants started a grace period", n)
	}
}
