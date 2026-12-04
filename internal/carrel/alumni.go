package carrel

import (
	"log/slog"
	"strings"
	"time"
)

// alumniInterval is the least time between two Keycloak checks of the tenants.
const alumniInterval = time.Hour

// defaultAlumniGroup is WinLab's; alumni_group names another site's.
const defaultAlumniGroup = "lab-member/alumni"

// alumniState says whether a member's account ends the membership: it is
// disabled or gone, or it is in no group that lets it sign in (an admin
// group, a member group, or any other group beside the alumni group). An admin who is
// also in alumni stays (#1228 review).
func (e *Execution) alumniState(m KeycloakMember) (reason string, left bool) {
	if m.State == MemberDisabled {
		return "disabled", true
	}
	c := e.P.Config.OIDC.WithDefaults()
	alumniGroup := or(e.P.Config.AlumniGroup, defaultAlumniGroup)
	// Its siblings, such as lab-member/student: any of them keeps a member.
	siblings := alumniGroup[:strings.LastIndex(alumniGroup, "/")+1]
	alumni := false
	for _, g := range m.Groups {
		g = strings.TrimPrefix(g, "/")
		if g == alumniGroup {
			alumni = true
			continue
		}
		if matchesAny(c.AdminGroups, g) || matchesAny(c.MemberGroups, g) {
			return "", false
		}
		// A subgroup of the alumni group, such as lab-member/alumni/2025,
		// is alumni too, not a sibling, unless a pattern above lets it sign in.
		if strings.HasPrefix(g, alumniGroup+"/") {
			alumni = true
			continue
		}
		if strings.HasPrefix(g, siblings) {
			return "", false
		}
	}
	if alumni {
		return "alumni", true
	}
	return "no_lab_group", true
}

// projectState says whether a project has ended: its group is gone, or no
// member of it is still a current lab member.
func (e *Execution) projectState(found bool, members []KeycloakMember) (reason string, left bool) {
	if !found {
		return "project_gone", true
	}
	for _, m := range members {
		if _, gone := e.alumniState(m); !gone {
			return "", false
		}
	}
	return "project_no_members", true
}

// alumniLookup is how CheckAlumni asks Keycloak: about a user by subject,
// and about a project group by path.
type alumniLookup struct {
	member  func(sub string) (KeycloakMember, error)
	project func(path string) (found bool, members []KeycloakMember, err error)
	// visible fails unless the client can read the group at path. Keycloak
	// leaves out of a user's groups the ones the client may not view, so a
	// partial list would look like an alumnus (#1229). Nil skips the check.
	visible func(path string) error
}

// alumniVisibleGroups are the groups the alumni pass must see in a user's
// list, because they keep a member: the plain admin and member groups. A
// pattern names no single group to ask about.
func (e *Execution) alumniVisibleGroups() []string {
	c := e.P.Config.OIDC.WithDefaults()
	out := []string{}
	for _, g := range append(append([]string{}, c.AdminGroups...), c.MemberGroups...) {
		if !strings.ContainsAny(g, "*?[\\") {
			out = append(out, g)
		}
	}
	return out
}

// CheckAlumni asks Keycloak about each active tenant, at most once per
// alumniInterval, and records or clears the grace start (PLAN 10.3). A
// personal tenant leaves with its member; a project tenant when its group is
// gone or none of its members is current. A tenant whose grace has run
// AlumniGraceDays is suspended (#864): its machines stop, and an admin brings
// it back with tenant_resume. An unknown answer changes nothing for that
// tenant alone: an outage never starts, ends or acts on a grace period, and
// one tenant Keycloak cannot answer for does not hold up the others.
func (e *Execution) CheckAlumni(now time.Time, k alumniLookup) {
	if e.P.lastAlumni != (time.Time{}) && now.Sub(e.P.lastAlumni) < alumniInterval {
		return
	}
	e.P.lastAlumni = now
	if k.visible != nil {
		for _, g := range e.alumniVisibleGroups() {
			if err := k.visible(g); err != nil {
				// Nothing changes this pass: a list without this group is not
				// an answer about anyone in it.
				slog.Warn("alumni_check_unknown", "type", "maintenance", "group", g, "error", err.Error())
				return
			}
		}
	}
	// As tenant_list shows it: a setting of 0 or less is the default.
	days := e.P.Config.AlumniGraceDays
	if days <= 0 {
		days = defaultAlumniGrace
	}
	grace := int64(days) * 86400
	rows := e.S.Rows("SELECT n,subject,grace_started_at,grace_reason FROM tenants WHERE status='active' AND (subject LIKE 'user:%' OR subject LIKE ?) ORDER BY n", projectSubject+"%")
	for _, r := range rows {
		var reason string
		var left bool
		subject := str(r["subject"])
		if name, project := strings.CutPrefix(subject, projectSubject); project {
			// With no prefix there is no group to ask about: a lookup by the
			// bare name would find nothing and end the project (#1251).
			prefix := e.P.Config.OIDC.ProjectGroupPrefix
			if prefix == "" {
				continue
			}
			found, members, err := k.project(prefix + name)
			if err != nil {
				slog.Warn("alumni_check_unknown", "type", "maintenance", "tenant", r["n"], "error", err.Error())
				continue
			}
			reason, left = e.projectState(found, members)
		} else {
			m, err := k.member(strings.TrimPrefix(subject, "user:"))
			if err != nil || m.State == MemberUnknown {
				why := "unknown"
				if err != nil {
					why = err.Error()
				}
				slog.Warn("alumni_check_unknown", "type", "maintenance", "tenant", r["n"], "error", why)
				continue
			}
			reason, left = e.alumniState(m)
		}
		started := r["grace_started_at"] != nil
		switch {
		case left && !started:
			e.S.Exec("UPDATE tenants SET grace_started_at=?,grace_reason=? WHERE n=?", now.Unix(), reason, r["n"])
			e.S.Log("system", r["n"], "grace_started", D{"reason": reason}, "ok")
		case !left && started:
			e.S.Exec("UPDATE tenants SET grace_started_at=NULL,grace_reason=NULL WHERE n=?", r["n"])
			e.S.Log("system", r["n"], "grace_cleared", D{}, "ok")
		case left && started && now.Unix()-int64(integer(r["grace_started_at"])) >= grace:
			t := e.S.TenantN(integer(r["n"]))
			if err := attempt(func() { e.suspendTenant(t) }); err != nil {
				slog.Warn("alumni_suspend_failed", "type", "maintenance", "tenant", r["n"], "error", describe(err))
				continue
			}
			e.S.Log("alumni-schedule", r["n"], "tenant_suspend", D{"reason": str(r["grace_reason"]), "grace_started_at": r["grace_started_at"],
				"note": "grace period ended; an admin resumes the tenant"}, "ok")
			slog.Info("alumni_suspended", "type", "maintenance", "tenant", r["n"], "reason", r["grace_reason"])
		}
	}
}

// checkAlumniNow runs CheckAlumni with the Keycloak lookup, when it is set up.
func (e *Execution) checkAlumniNow() {
	c := e.P.Config
	if c.KeycloakURL == "" || c.KeycloakRealm == "" || c.KeycloakClientID == "" || c.KeycloakClientSecretFile == "" {
		return
	}
	// One sign-in for the pass: Keycloak that cannot give a token ends it at
	// once, instead of a timeout per tenant under the writer (#1228 review).
	admin, err := e.keycloakAdminClient(e.Ctx)
	if err != nil {
		slog.Warn("alumni_check_unknown", "type", "maintenance", "error", err.Error())
		return
	}
	e.CheckAlumni(time.Now(), alumniLookup{member: admin.member, project: admin.project, visible: admin.groupVisible})
}
