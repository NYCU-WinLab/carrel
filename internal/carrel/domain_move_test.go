package carrel

import "testing"

// The operator handbook says changing domain on a site that already has
// tenant domain rows is not supported: each row keeps its full name, so the
// gateway build refuses it under the new zone (#1391).
func TestTenantNameUnderAnOldDomainIsRefused(t *testing.T) {
	zone := specialZone
	t.Cleanup(func() { specialZone = zone })
	specialZone = "winlab.tw"
	row := D{"sub": "site", "name": "site.alice.winlab.tw"}
	if err := attempt(func() { checkTenantName(row, "alice") }); err != nil {
		t.Fatal("a row under the current domain must pass:", err)
	}
	specialZone = "tenants.example"
	if err := attempt(func() { checkTenantName(row, "alice") }); err == nil {
		t.Fatal("a row under the old domain must fail once domain changes")
	}
}
