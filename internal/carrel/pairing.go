package carrel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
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
	for _, v := range e.S.pairedSites() {
		if v.Kind == siteKindPrivate && v.Owner == n && (v.State == sitePending || v.State == siteActive) {
			fail("quota_exceeded", "You already have a private site; an admin can allow another", D{"site": v.Name, "limit": 1, "recovery": "contact_administrator"})
		}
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
	return D{"dry_run": false, "token": token, "expires_at": eventTime(c.ExpiresAt), "replaced_codes": replaced,
		"next_action": "On the Proxmox host, run carrel-agent -pair and paste this token when it asks. The token works once and is shown only now."}
}
