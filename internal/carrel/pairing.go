package carrel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/netip"
	"strings"
	"time"
)

// A pairing code lets a member's Proxmox host pair with the control plane
// as their private site (PLAN 8.4, #568). The member mints it with
// site_pair; carrel-agent -pair redeems it once. Only its SHA-256 is
// stored, keyed by that digest, so the store never holds a usable token.
const (
	pairingCodeKind = "pairing_codes"
	// pairingCodeTTL is how long a code can be redeemed, in seconds.
	pairingCodeTTL = 3600
	// pairingTokenPrefix marks a pairing token, so a leaked one is easy to
	// recognise in a log or a paste.
	pairingTokenPrefix = "cpt_"
	// maxPrivateSites is how many private sites there can ever be: the
	// octets 10.1 to 10.99 without 10.10 (PLAN 8.4).
	maxPrivateSites = 98
)

type pairingCode struct {
	By        string  `json:"by"`
	CreatedAt float64 `json:"created_at"`
	ExpiresAt float64 `json:"expires_at"`
	SHA256    string  `json:"sha256"`
	TenantN   int     `json:"tenant_n"`
}

// pairingDigest is the stored form of a pairing token.
func pairingDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// newPairingToken is 256 random bits, URL-safe.
func newPairingToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return pairingTokenPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// pairingCodes are the stored codes; expired ones are dropped as they are
// read inside a write transaction (dropExpiredCodes).
func (s *Store) pairingCodes() []pairingCode {
	out := []pairingCode{}
	for _, r := range s.SiteRows(pairingCodeKind) {
		var c pairingCode
		must(json.Unmarshal(encoded(r), &c))
		out = append(out, c)
	}
	return out
}

func (s *Store) dropExpiredCodes() {
	for _, c := range s.pairingCodes() {
		if c.ExpiresAt <= now() {
			s.SiteRemove(pairingCodeKind, c.SHA256)
		}
	}
}

// dropCodesOf removes tenant n's codes and says how many there were.
func (s *Store) dropCodesOf(n int) int {
	dropped := 0
	for _, c := range s.pairingCodes() {
		if c.TenantN == n {
			s.SiteRemove(pairingCodeKind, c.SHA256)
			dropped++
		}
	}
	return dropped
}

// takePairingCode redeems a token: the code it names, removed, so a second
// redeem of the same token finds nothing. An unknown or expired token gives
// false, and the caller answers both the same way. Only the redeem whose
// delete removes the row wins, so 2 at once give 1 winner inside a
// transaction or not.
func (s *Store) takePairingCode(token string) (pairingCode, bool) {
	if !strings.HasPrefix(token, pairingTokenPrefix) {
		return pairingCode{}, false
	}
	digest := pairingDigest(token)
	r := s.SiteGet(pairingCodeKind, digest)
	if r == nil {
		return pairingCode{}, false
	}
	var c pairingCode
	must(json.Unmarshal(encoded(r), &c))
	res, err := s.q.ExecContext(context.Background(), "DELETE FROM site WHERE kind=? AND id=?", pairingCodeKind, digest)
	if err != nil {
		fail("backend_unavailable", "The store could not be written", D{"recovery": "retry_infrastructure"})
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return pairingCode{}, false
	}
	if c.ExpiresAt <= now() {
		return pairingCode{}, false
	}
	return c, true
}

// SitePair mints or cancels the caller's pairing code. Only a personal
// tenant pairs, and a member has 1 private site (PLAN 8.4, decided
// 2026-11-30); minting again replaces the code not yet redeemed.
func (e *Execution) SitePair(tool string, a, w, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	if !strings.HasPrefix(str(t["subject"]), "user:") {
		fail("forbidden", "A private site pairs with your personal tenant only", D{"recovery": "revise_request"})
	}
	if tool == "site_pair_cancel" {
		count := 0
		e.Transaction(func(tx *Execution) {
			// An expired code pairs nothing, so it is not counted.
			if !dry {
				tx.S.dropExpiredCodes()
				count = tx.S.dropCodesOf(n)
				return
			}
			for _, c := range tx.S.pairingCodes() {
				if c.TenantN == n && c.ExpiresAt > now() {
					count++
				}
			}
		})
		return D{"dry_run": dry, "cancelled": count}
	}
	e.privateSiteAllowance(n)
	if e.P.Config.PairingURL == "" || !e.P.pairingOn.Load() {
		fail("unavailable", "Pairing is not set up on this control plane", D{"recovery": "contact_administrator"})
	}
	_, ca, err := e.P.pairing()
	if err != nil {
		slog.Error("pairing_ca_unreadable", "error", err)
		fail("unavailable", "Pairing is not available right now", D{"recovery": "contact_administrator"})
	}
	if dry {
		return D{"dry_run": true, "expires_in_seconds": pairingCodeTTL}
	}
	token := newPairingToken()
	c := pairingCode{By: str(w["sub"]), CreatedAt: now(), ExpiresAt: now() + pairingCodeTTL, SHA256: pairingDigest(token), TenantN: n}
	var replaced int
	e.Transaction(func(tx *Execution) {
		tx.S.dropExpiredCodes()
		replaced = tx.S.dropCodesOf(n)
		var row D
		must(json.Unmarshal(encoded(c), &row))
		tx.S.SitePut(pairingCodeKind, c.SHA256, row)
	})
	return D{"dry_run": false, "token": token, "pairing_url": e.P.Config.PairingURL, "ca_sha256": ca,
		"expires_at": eventTime(c.ExpiresAt), "replaced_codes": replaced,
		"next_action": "Give the token, pairing_url and ca_sha256 to the agent on your Proxmox host. The token works once and is shown only now."}
}

// privateSiteAllowance refuses a member who already has a private site,
// pending or active, or a redeemed pairing waiting for approval: 1 per
// member (decided 2026-11-30). It runs at mint and again at redeem, inside
// the redeem's transaction, since an hour can pass between them.
func (e *Execution) privateSiteAllowance(n int) {
	for _, v := range e.S.pairedSites() {
		if v.Kind == siteKindPrivate && v.Owner == n && (v.State == sitePending || v.State == siteActive) {
			fail("quota_exceeded", "You already have a private site; an admin can allow another", D{"site": v.Name, "limit": 1, "recovery": "contact_administrator"})
		}
	}
	for _, r := range e.S.Objects("requests", n) {
		if r["kind"] == privateSiteRequest && r["status"] == "pending" {
			fail("quota_exceeded", "Your private site is waiting for an admin's approval", D{"request": r["id"], "limit": 1, "recovery": "wait_for_approval"})
		}
	}
}

// redeemPairing spends a pairing token and files the private site request
// an admin approves (#1093). The token is taken in the transaction that
// writes the request and its audit row, so a refusal after it (a suspended
// tenant, a second site) rolls the token back. Every token that does not
// pair fails with code forbidden, which the listener answers in 1 way.
//
// A redeem whose answer was lost can be sent again: the same token with the
// same key gets the same answer while the request is pending. The request
// keeps the token's SHA-256 for that, as the code did.
func (p *Platform) redeemPairing(ctx context.Context, token, csr, keySHA256, node string, from netip.Addr) D {
	p.writer.Lock()
	defer p.writer.Unlock()
	if ctx.Err() != nil {
		// The agent gave up while the writer was busy; spending its token
		// now would answer nobody.
		fail("backend_unavailable", "pairing request cancelled")
	}
	e := p.execution(ctx)
	digest := pairingDigest(token)
	var out D
	e.Transaction(func(tx *Execution) {
		c, ok := tx.S.takePairingCode(token)
		if !ok {
			if again := redeemedAs(tx.S, digest, keySHA256); again != nil {
				out = again
				return
			}
			fail("forbidden", "pairing refused")
		}
		t := tx.S.TenantN(c.TenantN)
		if t == nil || t["status"] != "active" || !strings.HasPrefix(str(t["subject"]), "user:") {
			fail("forbidden", "pairing refused")
		}
		tx.privateSiteAllowance(c.TenantN)
		r := D{"id": randomID()[:16], "tenant_n": c.TenantN, "kind": privateSiteRequest, "status": "pending", "actor": c.By,
			"created_at": time.Now().Unix(), "node": node, "csr": csr, "key_sha256": keySHA256, "pairing_sha256": digest, "redeemed_from": from.String()}
		tx.Put("requests", r["id"], c.TenantN, r)
		tx.S.Log(c.By, c.TenantN, "site_pair_redeem", D{"request": r["id"], "node": node, "from": from.String()}, "ok")
		out = redeemAnswer(r, t)
	})
	return out
}

func redeemAnswer(r, t D) D {
	return D{"ok": true, "state": "pending_approval", "request": r["id"], "tenant": t["slug"],
		"next_action": "An admin approves the site; the agent then fetches its certificate with the same key."}
}

// redeemedAs is the answer to a redeem already filed with this token and
// key, while its request is pending, or nil.
func redeemedAs(s *Store, digest, keySHA256 string) D {
	for _, r := range s.Objects("requests") {
		if r["kind"] == privateSiteRequest && r["status"] == "pending" && secureEqual(str(r["pairing_sha256"]), digest) && secureEqual(str(r["key_sha256"]), keySHA256) {
			return redeemAnswer(r, s.TenantN(integer(r["tenant_n"])))
		}
	}
	return nil
}

// pairingKnown is the redeem's check before the writer: found is false for
// a token that names neither a stored code nor a pending request filed with
// it and this key. A token filed before gets its answer back here, without
// the writer.
func (p *Platform) pairingKnown(token, keySHA256 string) (D, bool) {
	digest := pairingDigest(token)
	if p.Store.SiteGet(pairingCodeKind, digest) != nil {
		return nil, true
	}
	if again := redeemedAs(p.Store, digest, keySHA256); again != nil {
		return again, true
	}
	return nil, false
}
