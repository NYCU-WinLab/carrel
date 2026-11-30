package carrel

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"
)

// Pairing tokens (#1091, PLAN 8.4). A member mints a code for their personal
// tenant; a site agent redeems it once over public HTTPS. The token is 256
// random bits and only its SHA-256 is stored, so a dump of the database
// cannot pair a site.

const pairingTTL = time.Hour

func pairingHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// PairingMint makes a new code for a tenant, replacing its pending one, and
// returns the token and its expiry. The token exists only in the result. A
// member keeps 1 private site, so a tenant that has one is refused.
func (s *Store) PairingMint(tenant int, ttl time.Duration) (string, time.Time, error) {
	if err := s.outsideTransaction(); err != nil {
		return "", time.Time{}, err
	}
	var held int
	if err := s.q.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM paired_sites WHERE kind=? AND tenant=? AND state!=?`, siteKindPrivate, tenant, siteRevoked).Scan(&held); err != nil {
		return "", time.Time{}, err
	}
	if held > 0 {
		return "", time.Time{}, fmt.Errorf("this member already has a private site; a second one needs a request an admin approves")
	}
	token := random(32)
	at := time.Now()
	exp := at.Add(ttl)
	if _, err := s.q.ExecContext(context.Background(), `DELETE FROM pairing_tokens WHERE expires_at<=?`, at.Unix()); err != nil {
		return "", time.Time{}, err
	}
	if _, err := s.q.ExecContext(context.Background(), `INSERT OR REPLACE INTO pairing_tokens(tenant,hash,created_at,expires_at) VALUES(?,?,?,?)`, tenant, pairingHash(token), at.Unix(), exp.Unix()); err != nil {
		return "", time.Time{}, err
	}
	return token, exp, nil
}

// PairingCancel drops a tenant's pending code and says whether there was one.
func (s *Store) PairingCancel(tenant int) (bool, error) {
	if err := s.outsideTransaction(); err != nil {
		return false, err
	}
	res, err := s.q.ExecContext(context.Background(), `DELETE FROM pairing_tokens WHERE tenant=?`, tenant)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// PairingRedeem spends a token and returns the tenant it was minted for. One
// DELETE ... RETURNING does the check and the spend together, so of any
// number of concurrent redeems exactly one wins. An unknown, spent, cancelled
// or expired token gets the same error.
func (s *Store) PairingRedeem(token string) (int, error) {
	if err := s.outsideTransaction(); err != nil {
		return 0, err
	}
	var tenant int
	err := s.q.QueryRowContext(context.Background(), `DELETE FROM pairing_tokens WHERE hash=? AND expires_at>? RETURNING tenant`, pairingHash(token), time.Now().Unix()).Scan(&tenant)
	if err != nil {
		return 0, fmt.Errorf("the pairing code is not valid")
	}
	return tenant, nil
}

// caFingerprint is the SHA-256 of the CA at the end of the agent listener's
// chain file, as colon-separated hex. Empty when none is configured or when
// the last certificate is not a CA (a leaf-only file): a missing pin is safe
// and visible, a leaf pin breaks at the next renewal.
func (c Config) caFingerprint() string {
	if c.AgentCertFile == "" {
		return ""
	}
	data, err := os.ReadFile(c.AgentCertFile)
	if err != nil {
		return ""
	}
	return chainCAFingerprint(data)
}

func chainCAFingerprint(data []byte) string {
	var der []byte
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			der = b.Bytes
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || !cert.BasicConstraintsValid || !cert.IsCA {
		return ""
	}
	h := sha256.Sum256(der)
	parts := make([]string, len(h))
	for i, b := range h {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// SitePair mints the code for the caller's personal tenant. Project tenants
// are refused (PLAN 8.4). The code is shown once, here.
func (e *Execution) SitePair(tool string, a D, t D) D {
	if !strings.HasPrefix(str(t["subject"]), "user:") {
		fail("forbidden", "Only a personal tenant can pair a private site; omit tenant", D{"recovery": "revise_request"})
	}
	n := integer(t["n"])
	if tool == "site_pair_cancel" {
		cancelled := false
		if !boolean(a["dry_run"]) {
			var err error
			if cancelled, err = e.S.PairingCancel(n); err != nil {
				panic(err)
			}
		}
		return D{"cancelled": cancelled, "dry_run": boolean(a["dry_run"])}
	}
	if boolean(a["dry_run"]) {
		return D{"dry_run": true, "expires_in_seconds": int(pairingTTL.Seconds())}
	}
	token, exp, err := e.S.PairingMint(n, pairingTTL)
	if err != nil {
		fail("quota_exceeded", err.Error(), D{"recovery": "revise_request"})
	}
	code := D{"control_plane_url": e.P.Config.Origin, "token": token, "expires_at": exp.UTC().Format(time.RFC3339)}
	if fp := e.P.Config.caFingerprint(); fp != "" {
		code["ca_fingerprint"] = fp
	}
	return D{"pairing": code, "note": "Shown once. A new code replaces this one; site_pair_cancel drops it."}
}
