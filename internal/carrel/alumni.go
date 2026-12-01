package carrel

import (
	"log/slog"
	"strings"
	"time"
)

// alumniInterval is the least time between two Keycloak checks of the tenants.
const alumniInterval = time.Hour

const alumniGroup = "lab-member/alumni"

// alumniState says whether a member's account ends the membership: disabled,
// or in no lab-member group except alumni.
func alumniState(m KeycloakMember) (reason string, left bool) {
	if m.State == MemberDisabled {
		return "disabled", true
	}
	alumni, current := false, false
	for _, g := range m.Groups {
		g = strings.TrimPrefix(g, "/")
		if g == alumniGroup {
			alumni = true
		} else if strings.HasPrefix(g, "lab-member/") {
			current = true
		}
	}
	if alumni && !current {
		return "alumni", true
	}
	return "", false
}

// projectState says whether a project has ended: its group is gone, or no
// member of it is still a current lab member.
func projectState(found bool, members []KeycloakMember) (reason string, left bool) {
	if !found {
		return "project_gone", true
	}
	for _, m := range members {
		if _, gone := alumniState(m); !gone {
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
}

// CheckAlumni asks Keycloak about each active tenant, at most once per
// alumniInterval, and records or clears the grace start (PLAN 10.3). A
// personal tenant leaves with its member; a project tenant when its group is
// gone or none of its members is current. A tenant whose grace has run
// AlumniGraceDays is suspended (#864): its machines stop, and an admin brings
// it back. An unknown answer changes nothing, and the first one ends the
// pass, so an outage never starts, ends or acts on a grace period.
func (e *Execution) CheckAlumni(now time.Time, k alumniLookup) {
	if e.P.lastAlumni != (time.Time{}) && now.Sub(e.P.lastAlumni) < alumniInterval {
		return
	}
	e.P.lastAlumni = now
	grace := int64(e.P.Config.AlumniGraceDays) * 86400
	rows := e.S.Rows("SELECT n,subject,grace_started_at,grace_reason FROM tenants WHERE status='active' AND (subject LIKE 'user:%' OR subject LIKE ?) ORDER BY n", projectSubject+"%")
	for _, r := range rows {
		var reason string
		var left bool
		subject := str(r["subject"])
		if name, project := strings.CutPrefix(subject, projectSubject); project {
			found, members, err := k.project(e.P.Config.OIDC.WithDefaults().ProjectGroupPrefix + name)
			if err != nil {
				slog.Warn("alumni_check_unknown", "type", "maintenance", "tenant", r["n"])
				return
			}
			reason, left = projectState(found, members)
		} else {
			m, err := k.member(strings.TrimPrefix(subject, "user:"))
			if err != nil || m.State == MemberUnknown {
				slog.Warn("alumni_check_unknown", "type", "maintenance", "tenant", r["n"])
				return
			}
			reason, left = alumniState(m)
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
	e.CheckAlumni(time.Now(), alumniLookup{member: e.keycloakMember, project: e.keycloakProject})
}
