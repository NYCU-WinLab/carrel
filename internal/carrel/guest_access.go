package carrel

import (
	"encoding/json"
	"io"
	"net/http"
)

// GuestAccess answers a guest's sshd helper at login time: the machine's
// current principals and the tenant's key lines. Both are read from the store
// at call time, so a change shows on the next call. It returns only what the
// machine already receives from the reporter and GuestKeys.
func (e *Execution) GuestAccess(body D, source string) D {
	m := e.guestMachine(body, source)
	if m["state"] == "deleting" || e.S.TenantN(integer(m["tenant_n"]))["status"] != "active" {
		fail("forbidden", "Invalid guest call")
	}
	return D{"principals": caPrincipals(m), "keys": e.GuestKeys(body, source)}
}

func (a *App) guestAccessRoutes(mux *http.ServeMux) {
	p := a.Platform
	// Under /internal/, as the other guest routes: a guest calls 10.200.0.3:8080
	// directly, the source check refuses the gateway's address, and the host
	// check does not apply there. Under /apps/ the host check refused every
	// guest with invalid_host.
	mux.HandleFunc("POST /internal/guest-access", func(w http.ResponseWriter, r *http.Request) {
		var body, out D
		err := attempt(func() {
			must(json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body))
			out = p.execution(r.Context()).GuestAccess(body, clientIP(r))
		})
		if err != nil {
			// Only a refused guest gets 403; a server fault must not lock members out.
			status := 500
			if obj(failureResult(err)["error"])["code"] == "forbidden" {
				status = 403
			}
			jsonResponse(w, status, D{"ok": false})
			return
		}
		jsonResponse(w, 200, merge(out, D{"ok": true}))
	})
}
