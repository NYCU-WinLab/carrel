package carrel

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"
)

// The jump host's sshd helper asks this endpoint at each login instead of
// reading a pushed map (#1369). It is read-only and answers with lines the
// push sends today, built by the same two functions, from the store at call
// time: nothing is stored or counted here, so a revoked grant is gone on the
// next call.

// jumpAccessToken is the shared token, or "" when none is configured.
func (p *Platform) jumpAccessToken() string {
	if p.Config.JumpAccessTokenFile == "" {
		return ""
	}
	b, err := os.ReadFile(p.Config.JumpAccessTokenFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// jumpSource reports whether source is the jump host (CT 102). It compares
// the socket address with the jump host's fixed infra address, not with the
// name members connect to, which resolves to the entry address.
func jumpSource(source string) bool {
	return source == siteJumpAddress
}

// JumpAccess answers one login check: the authorized_keys lines for the
// offered key (user "jump") or certificate (user "ca"), "" when none fit.
func (e *Execution) JumpAccess(body D, token, source string) string {
	want := e.P.jumpAccessToken()
	if !e.jumpEnabled() || want == "" || !secureEqual(token, want) || !jumpSource(source) {
		fail("forbidden", "Invalid jump access call")
	}
	kind, key := str(body["type"]), str(body["key"])
	switch str(body["user"]) {
	case "jump":
		for _, line := range strings.Split(jumpAuthorizedKeys(e.S), "\n") {
			// The options hold no spaces: the key is the last two fields.
			if f := strings.Fields(line); len(f) >= 2 && f[len(f)-2] == kind && f[len(f)-1] == key {
				return line + "\n"
			}
		}
	case "ca":
		return e.jumpCertLine(kind, key)
	}
	return ""
}

// jumpCertLine is the one line jump-cert.py prints for a user certificate: the
// lab CA, the certificate's principals that open a machine, and permitopen for
// every machine one of them opens. sshd itself checks the signature, the
// validity period and that a principal matches. Only certificates are answered (the type
// filter of jump-cert.py); its address filter is not repeated here because jump-access.py
// refuses any line that does not target a tenant machine's port 22.
func (e *Execution) jumpCertLine(kind, blob string) string {
	if !strings.HasSuffix(kind, "-cert-v01@openssh.com") {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return ""
	}
	pub, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return ""
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return ""
	}
	certs := jumpCertificates(e.S, e.P.Config.SSHUserCA)
	if certs == nil {
		return ""
	}
	reach := obj(certs["principals"])
	var names []string
	targets := map[string]bool{}
	for _, name := range cert.ValidPrincipals {
		list, _ := reach[name].([]string)
		if len(list) == 0 || slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
		for _, t := range list {
			targets[t] = true
		}
	}
	if len(targets) == 0 {
		return ""
	}
	opens := make([]string, 0, len(targets))
	for t := range targets {
		opens = append(opens, fmt.Sprintf("permitopen=%q", t))
	}
	sort.Strings(opens)
	return fmt.Sprintf("cert-authority,principals=%q,restrict,port-forwarding,command=\"/usr/sbin/nologin\",%s %s\n",
		strings.Join(names, ","), strings.Join(opens, ","), str(certs["ca"]))
}

// jumpAccessRoutes serves the check under /internal/, so networkGate refuses
// any source off the infra network and the HTTPS gateway (10.200.0.2) before
// the handler runs, whatever DNS says.
func (a *App) jumpAccessRoutes(mux *http.ServeMux) {
	p := a.Platform
	mux.HandleFunc("POST /internal/jump-access", func(w http.ResponseWriter, r *http.Request) {
		var body D
		var lines string
		err := attempt(func() {
			must(json.NewDecoder(io.LimitReader(r.Body, 32768)).Decode(&body))
			lines = p.execution(r.Context()).JumpAccess(body, bearer(r), remoteIP(r))
		})
		if err != nil {
			status := 500
			if obj(failureResult(err)["error"])["code"] == "forbidden" {
				status = 403
			}
			jsonResponse(w, status, D{"ok": false})
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(lines))
	})
}
