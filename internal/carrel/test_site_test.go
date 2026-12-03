package carrel

// defaultDomain is the zone the tests run under. The control plane has no
// default zone (#1251); NewPlatform sets it from config "domain".
const defaultDomain = "winlab.tw"

// testOIDC is the sign-in groups the tests use, WinLab's own, which a real
// config must now set (#1251).
var testOIDC = OIDCConfig{
	AdminGroups:        []string{"winlab-admin"},
	MemberGroups:       []string{"lab-member/112", "lab-member/113", "lab-member/114", "lab-member/115", "lab-member/master", "lab-member/doctoral", "lab-member/undergrad", "lab-member/assistant", "lab-member/teacher"},
	ProjectGroupPrefix: projectSubject,
}

func init() {
	specialZone, publicHost = defaultDomain, "carrel."+defaultDomain
}
