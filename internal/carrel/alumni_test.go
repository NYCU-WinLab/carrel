package carrel

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func graceOf(p *Platform, slug string) (any, any) {
	r := p.Store.Rows("SELECT grace_started_at,grace_reason FROM tenants WHERE slug=?", slug)[0]
	return r["grace_started_at"], r["grace_reason"]
}

func TestCheckAlumni(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	answers := map[string]KeycloakMember{
		"alice": {State: MemberEnabled, Groups: []string{"/lab-member/alumni"}},
		"bob":   {State: MemberEnabled, Groups: []string{"/lab-member/113"}},
	}
	fail := false
	lookup := func(sub string) (KeycloakMember, error) {
		if fail {
			return KeycloakMember{}, errors.New("down")
		}
		return answers[sub], nil
	}
	// The project's one member is current.
	k := alumniLookup{member: lookup, project: func(string) (bool, []KeycloakMember, error) {
		if fail {
			return false, nil, errors.New("down")
		}
		return true, []KeycloakMember{{State: MemberEnabled, Groups: []string{"/lab-member/113"}}}, nil
	}}
	t0 := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)

	e.CheckAlumni(t0, k)
	if s, r := graceOf(p, "alice"); integer(s) != int(t0.Unix()) || r != "alumni" {
		t.Fatal("start", s, r)
	}
	if s, _ := graceOf(p, "bob"); s != nil {
		t.Fatal("bob started", s)
	}
	if s, _ := graceOf(p, "shared"); s != nil {
		t.Fatal("project checked", s)
	}

	// Within the hour nothing is asked.
	answers["alice"] = KeycloakMember{State: MemberEnabled, Groups: []string{"/lab-member/113"}}
	e.CheckAlumni(t0.Add(30*time.Minute), k)
	if s, _ := graceOf(p, "alice"); s == nil {
		t.Fatal("checked twice within the hour")
	}

	// Unknown changes nothing.
	fail = true
	e.CheckAlumni(t0.Add(2*time.Hour), k)
	if s, _ := graceOf(p, "alice"); s == nil {
		t.Fatal("unknown cleared the grace")
	}
	fail = false

	// Enabled and no longer alumni clears both.
	e.CheckAlumni(t0.Add(4*time.Hour), k)
	if s, r := graceOf(p, "alice"); s != nil || r != nil {
		t.Fatal("clear", s, r)
	}

	// A second pass keeps an existing start; a disabled account starts one.
	answers["bob"] = KeycloakMember{State: MemberDisabled}
	e.CheckAlumni(t0.Add(6*time.Hour), k)
	e.CheckAlumni(t0.Add(8*time.Hour), k)
	if s, r := graceOf(p, "bob"); integer(s) != int(t0.Add(6*time.Hour).Unix()) || r != "disabled" {
		t.Fatal("bob", s, r)
	}
	if n := len(p.Store.Rows("SELECT 1 FROM audit WHERE tool IN ('grace_started','grace_cleared')")); n != 3 {
		t.Fatal("audit rows", n)
	}
}

func TestCheckAlumniUnknownStateChangesNothing(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	e.CheckAlumni(time.Now(), alumniLookup{
		member:  func(string) (KeycloakMember, error) { return KeycloakMember{State: MemberUnknown}, nil },
		project: func(string) (bool, []KeycloakMember, error) { return true, nil, nil },
	})
	if s, _ := graceOf(p, "alice"); s != nil {
		t.Fatal(s)
	}
}

// A project tenant ends when its group is gone or none of its members is
// current; the grace then runs as for a member (#856).
func TestCheckAlumniProjects(t *testing.T) {
	current := KeycloakMember{State: MemberEnabled, Groups: []string{"/lab-member/113"}}
	alumni := KeycloakMember{State: MemberEnabled, Groups: []string{"/lab-member/alumni"}}
	for _, c := range []struct {
		why     string
		found   bool
		members []KeycloakMember
		reason  any
	}{
		{"one current member", true, []KeycloakMember{alumni, current}, nil},
		{"group gone", false, nil, "project_gone"},
		{"only alumni and disabled", true, []KeycloakMember{alumni, {State: MemberDisabled}}, "project_no_members"},
		{"no members", true, nil, "project_no_members"},
	} {
		p, _ := fixture(t)
		asked := ""
		e := p.execution(context.Background())
		e.CheckAlumni(time.Now(), alumniLookup{
			member: func(string) (KeycloakMember, error) { return current, nil },
			project: func(path string) (bool, []KeycloakMember, error) {
				asked = path
				return c.found, c.members, nil
			},
		})
		if _, r := graceOf(p, "shared"); r != c.reason || asked != "winlab-projects/shared" {
			t.Errorf("%s: reason %v, asked %q", c.why, r, asked)
		}
	}
}

// When the grace has run AlumniGraceDays and Keycloak still says so, the
// tenant is suspended with its machines stopped; a member back in time, or an
// outage, suspends nothing (#864).
func TestCheckAlumniSuspendsAfterTheGrace(t *testing.T) {
	p, _ := fixture(t)
	p.Config.AlumniGraceDays = 30
	e := p.execution(context.Background())
	left := KeycloakMember{State: MemberDisabled}
	current := KeycloakMember{State: MemberEnabled, Groups: []string{"/lab-member/113"}}
	alice, fail := left, false
	k := alumniLookup{
		member: func(sub string) (KeycloakMember, error) {
			if fail {
				return KeycloakMember{}, errors.New("down")
			}
			if sub == "alice" {
				return alice, nil
			}
			return current, nil
		},
		project: func(string) (bool, []KeycloakMember, error) { return true, []KeycloakMember{current}, nil },
	}
	n := integer(p.Store.Tenant("user:alice")["n"])
	p.Store.Put("machines", "10100", n, D{"vmid": 10100, "tenant_n": n, "name": "web", "state": "ready", "power_state": "running", "node": "carrel01"})
	status := func() any { return p.Store.TenantN(n)["status"] }
	t0 := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	e.CheckAlumni(t0, k)
	e.CheckAlumni(t0.Add(29*day), k)
	if status() != "active" {
		t.Fatal("suspended before the grace ended")
	}
	fail = true
	e.CheckAlumni(t0.Add(31*day), k)
	if status() != "active" {
		t.Fatal("an outage suspended the tenant")
	}
	fail = false
	logs := captureLog(t)
	e.CheckAlumni(t0.Add(32*day), k)
	if status() != "suspended" {
		t.Fatal("not suspended after the grace", logs.String())
	}
	if m := p.Store.Get("machines", "10100"); m["state"] != "stopped" || m["onboot"] != false {
		t.Fatalf("machine: %v", m)
	}
	if rows := p.Store.Rows("SELECT actor FROM audit WHERE tool='tenant_suspend'"); len(rows) != 1 || rows[0]["actor"] != "alumni-schedule" {
		t.Fatalf("audit: %v", rows)
	}
	// Suspended tenants are not asked again.
	e.CheckAlumni(t0.Add(34*day), k)
	if rows := p.Store.Rows("SELECT 1 FROM audit WHERE tool='tenant_suspend'"); len(rows) != 1 {
		t.Fatal("suspended twice")
	}

	// An admin resumes it: active again, grace cleared, machines stopped.
	if r := p.Execute(context.Background(), "tenant_resume", D{"tenant": "alice"}, person("alice", false)); obj(r["error"])["code"] != "forbidden" {
		t.Fatalf("a member resumed: %s", encoded(r))
	}
	if r := p.Execute(context.Background(), "tenant_resume", D{"tenant": "alice"}, person("root", true)); r["error"] != nil {
		t.Fatalf("resume: %s", encoded(r))
	}
	if s, _ := graceOf(p, "alice"); status() != "active" || s != nil || p.Store.Get("machines", "10100")["state"] != "stopped" {
		t.Fatalf("after resume: %v %v", status(), s)
	}
	if r := p.Execute(context.Background(), "tenant_resume", D{"tenant": "alice"}, person("root", true)); obj(r["error"])["code"] != "conflict" {
		t.Fatalf("resumed an active tenant: %s", encoded(r))
	}
	// Keycloak still says alice left: a new grace starts, not a suspension.
	e.CheckAlumni(t0.Add(36*day), k)
	if s, _ := graceOf(p, "alice"); status() != "active" || integer(s) != int(t0.Add(36*day).Unix()) {
		t.Fatalf("after resume, next pass: %v %v", status(), s)
	}

	// A member back before the grace ends keeps the tenant.
	p2, _ := fixture(t)
	p2.Config.AlumniGraceDays = 30
	e2 := p2.execution(context.Background())
	alice = left
	e2.CheckAlumni(t0, k)
	alice = current
	e2.CheckAlumni(t0.Add(31*day), k)
	if p2.Store.Tenant("user:alice")["status"] != "active" {
		t.Fatal("a returning member was suspended")
	}
}

// The rule follows sign-in: an admin who is also in alumni stays, an account
// in no lab group leaves (#1228 review).
func TestAlumniStateFollowsSignIn(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	for _, c := range []struct {
		groups []string
		reason string
		left   bool
	}{
		{[]string{"/winlab-admin", "/lab-member/alumni"}, "", false},
		{[]string{"/lab-member/116"}, "", false},
		{[]string{"/lab-member/alumni"}, "alumni", true},
		{[]string{"/winlab-projects/shared"}, "no_lab_group", true},
		{nil, "no_lab_group", true},
	} {
		if r, left := e.alumniState(KeycloakMember{State: MemberEnabled, Groups: c.groups}); r != c.reason || left != c.left {
			t.Errorf("%v: %q %v", c.groups, r, left)
		}
	}
	// Another site names its own alumni group (#1268); WinLab's groups
	// then mean nothing there.
	p.Config.AlumniGroup = "staff/former"
	for _, c := range []struct {
		groups []string
		reason string
		left   bool
	}{
		{[]string{"/staff/former"}, "alumni", true},
		{[]string{"/staff/former", "/staff/ops"}, "", false},
		{[]string{"/lab-member/116"}, "no_lab_group", true},
		// A subgroup of the alumni group is alumni, not a sibling.
		{[]string{"/staff/former", "/staff/former/2025"}, "alumni", true},
		{[]string{"/staff/former/2025", "/staff/ops"}, "", false},
	} {
		if r, left := e.alumniState(KeycloakMember{State: MemberEnabled, Groups: c.groups}); r != c.reason || left != c.left {
			t.Errorf("alumni_group staff/former, %v: %q %v", c.groups, r, left)
		}
	}
	for _, bad := range []string{"/staff/former", "alumni", "staff/*", "staff/"} {
		c := Config{Nodes: []NodeConfig{{Name: "carrel01", Target: "carrel-node"}}, PublicAddress: "140.113.60.184", Origin: "https://carrel.winlab.tw", Domain: defaultDomain, Database: "x.db",
			KeycloakURL: "https://sso.example.org", KeycloakRealm: "r", KeycloakClientID: "c", KeycloakClientSecretFile: "/s", AlumniGroup: bad}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "alumni_group") {
			t.Errorf("alumni_group %q: %v", bad, err)
		}
	}
	// Sign-in and the alumni check must not disagree (#1287 review): a
	// member pattern that covers the alumni group is refused.
	overlap := Config{Nodes: []NodeConfig{{Name: "carrel01", Target: "carrel-node"}}, PublicAddress: "140.113.60.184", Origin: "https://carrel.winlab.tw", Domain: defaultDomain, Database: "x.db",
		KeycloakURL: "https://sso.example.org", KeycloakRealm: "r", KeycloakClientID: "c", KeycloakClientSecretFile: "/s", AlumniGroup: "staff/former"}
	overlap.OIDC.MemberGroups = []string{"staff/*"}
	if err := overlap.Validate(); err == nil || !strings.Contains(err.Error(), "alumni_group") {
		t.Errorf("member pattern over the alumni group: %v", err)
	}
	// The default alumni group is not checked, so older configs still load.
	implicit := overlap
	implicit.AlumniGroup = ""
	implicit.OIDC.MemberGroups = []string{"lab-member/*"}
	if err := implicit.Validate(); err != nil && strings.Contains(err.Error(), "alumni_group") {
		t.Errorf("default alumni group under a member pattern: %v", err)
	}
	// A pattern that lets an alumni subgroup sign in keeps its members.
	p.Config.OIDC.MemberGroups = []string{"staff/former/*"}
	if r, left := e.alumniState(KeycloakMember{State: MemberEnabled, Groups: []string{"/staff/former", "/staff/former/2025"}}); left {
		t.Errorf("authorized alumni subgroup: %q", r)
	}
	overlap.OIDC.MemberGroups = []string{"staff/ops"}
	if err := overlap.Validate(); err != nil && strings.Contains(err.Error(), "alumni_group") {
		t.Errorf("member pattern beside the alumni group: %v", err)
	}
}

// One tenant Keycloak cannot answer for is skipped; the others are still
// checked (#1228 review).
func TestCheckAlumniSkipsATenantItCannotCheck(t *testing.T) {
	p, _ := fixture(t)
	e := p.execution(context.Background())
	e.CheckAlumni(time.Now(), alumniLookup{
		member: func(sub string) (KeycloakMember, error) {
			if sub == "alice" {
				return KeycloakMember{}, errors.New("no access")
			}
			return KeycloakMember{State: MemberDisabled}, nil
		},
		project: func(string) (bool, []KeycloakMember, error) { return false, nil, errors.New("too many") },
	})
	if s, _ := graceOf(p, "alice"); s != nil {
		t.Fatal("alice changed", s)
	}
	if s, _ := graceOf(p, "shared"); s != nil {
		t.Fatal("the project changed", s)
	}
	if _, r := graceOf(p, "bob"); r != "disabled" {
		t.Fatal("bob was not checked", r)
	}
}

// A site with project tenants and no prefix says so at start (#1268).
func TestUnreachableProjectsNeedAPrefix(t *testing.T) {
	p, _ := fixture(t)
	p.Config.OIDC.ProjectGroupPrefix = ""
	before := UnreachableProjects(p.Store, p.Config)
	p.Store.Register(projectSubject+"newlab", "newlab")
	if n := UnreachableProjects(p.Store, p.Config); n != before+1 || n == 0 {
		t.Fatalf("unreachable projects: %d", n)
	}
	p.Config.OIDC.ProjectGroupPrefix = "winlab-projects/"
	if n := UnreachableProjects(p.Store, p.Config); n != 0 {
		t.Fatalf("with a prefix: %d", n)
	}
}

// A member group the client cannot view makes the pass change nothing: the
// user's list may lack it, so alumni there may not be alumni (#1229).
func TestCheckAlumniStopsWhenAMemberGroupIsHidden(t *testing.T) {
	p, _ := fixture(t)
	p.Config.OIDC.MemberGroups = []string{"lab-member/113", "lab-member/*"}
	e := p.execution(context.Background())
	asked := []string{}
	k := alumniLookup{
		member: func(string) (KeycloakMember, error) {
			return KeycloakMember{State: MemberEnabled, Groups: []string{"/lab-member/alumni"}}, nil
		},
		project: func(string) (bool, []KeycloakMember, error) { return false, nil, nil },
		visible: func(path string) error {
			asked = append(asked, path)
			if path == "lab-member/113" {
				return errors.New("status 403")
			}
			return nil
		},
	}
	e.CheckAlumni(time.Now(), k)
	if s, _ := graceOf(p, "alice"); s != nil {
		t.Fatal("a grace started with a hidden member group", s)
	}
	// Plain groups only: not the pattern, not the alumni group.
	for _, g := range asked {
		if g == "lab-member/*" || g == "lab-member/alumni" {
			t.Fatalf("asked %v", asked)
		}
	}
	if asked[len(asked)-1] != "lab-member/113" {
		t.Fatalf("asked %v, want the hidden member group", asked)
	}
	p.lastAlumni = time.Time{}
	k.visible = func(string) error { return nil }
	e.CheckAlumni(time.Now(), k)
	if s, _ := graceOf(p, "alice"); s == nil {
		t.Fatal("no grace once the groups are visible")
	}
}
