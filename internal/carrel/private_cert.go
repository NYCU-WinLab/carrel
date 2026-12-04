package carrel

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A private site's agent signs in with a client certificate from a CA of
// its own (#1153): private_site_ca_cert_file and private_site_ca_key_file.
// It is neither the lab step-ca nor the pairing CA, so its certificates
// never pass the lab agentAllowed (which needs the step-ca provisioner) and
// it never signs a server certificate the agents' pin accepts.
//
// The agent fetches its certificate by sending its redeem again, with the
// same token and key, once an admin has approved the site. Sending it again
// before the certificate expires renews it.

// privateCertLifetime is how long a private site's certificate lasts. The
// agent renews it by sending its redeem again, well before then.
const privateCertLifetime = 7 * 24 * time.Hour

// privateCertURI names the site and node in a certificate's URI SAN.
func privateCertURI(site int, node string) *url.URL {
	return &url.URL{Scheme: "urn", Opaque: fmt.Sprintf("carrel:site:%d:%s", site, node)}
}

// privateCertSite reads the site id and node back from a URI SAN.
func privateCertSite(u *url.URL) (int, string, bool) {
	if u == nil || u.Scheme != "urn" {
		return 0, "", false
	}
	parts := strings.Split(u.Opaque, ":")
	if len(parts) != 4 || parts[0] != "carrel" || parts[1] != "site" || !nodeName.MatchString(parts[3]) {
		return 0, "", false
	}
	id, err := strconv.Atoi(parts[2])
	if err != nil || id <= 0 || strconv.Itoa(id) != parts[2] {
		return 0, "", false
	}
	return id, parts[3], true
}

type privateCA struct {
	once   sync.Once
	cert   *x509.Certificate
	signer crypto.Signer
	pool   *x509.CertPool
	err    error
}

// loadPrivateCA reads the private site CA: exactly 1 CA certificate that may
// sign certificates, and its key. It must not be the pairing CA or a lab
// root agents chain to.
func loadPrivateCA(c Config) (*x509.Certificate, crypto.Signer, error) {
	pair, err := tls.LoadX509KeyPair(c.PrivateSiteCACertFile, c.PrivateSiteCAKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("private_site_ca_cert_file and private_site_ca_key_file: %w", err)
	}
	if len(pair.Certificate) != 1 {
		return nil, nil, errors.New("private_site_ca_cert_file must hold exactly 1 certificate")
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, errors.New("private_site_ca_cert_file must hold a CA certificate that may sign certificates")
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, nil, errors.New("private_site_ca_key_file must hold a signing key")
	}
	// Another CA's certificate, or one reissued for its key, is refused:
	// a key shared with the pairing CA or the lab root would join the
	// trust domains.
	for name, path := range map[string]string{"pairing_ca_file": c.PairingCAFile, "agent_client_ca_file": c.AgentClientCAFile} {
		if path == "" {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue // its own check reports it
		}
		for rest := raw; ; {
			var block *pem.Block
			if block, rest = pem.Decode(rest); block == nil {
				break
			}
			other, err := x509.ParseCertificate(block.Bytes)
			if bytes.Equal(block.Bytes, ca.Raw) || err == nil && bytes.Equal(other.RawSubjectPublicKeyInfo, ca.RawSubjectPublicKeyInfo) {
				return nil, nil, fmt.Errorf("private_site_ca_cert_file must not be, or share a key with, the CA in %s", name)
			}
		}
	}
	return ca, signer, nil
}

// validatePrivateSiteCA checks the private site CA's settings: both or
// neither, and a CA of its own.
func (c Config) validatePrivateSiteCA() error {
	if (c.PrivateSiteCACertFile == "") != (c.PrivateSiteCAKeyFile == "") {
		return errors.New("private_site_ca_cert_file and private_site_ca_key_file are set together")
	}
	if c.PrivateSiteCACertFile == "" {
		return nil
	}
	_, _, err := loadPrivateCA(c)
	return err
}

// privateSiteCA is the private site CA, read once, or nil when it is not set
// up or cannot be read.
func (p *Platform) privateSiteCA() *privateCA {
	p.privCA.once.Do(func() {
		if p.Config.PrivateSiteCACertFile == "" {
			p.privCA.err = errors.New("no private site CA")
			return
		}
		p.privCA.cert, p.privCA.signer, p.privCA.err = loadPrivateCA(p.Config)
		if p.privCA.err == nil {
			p.privCA.pool = x509.NewCertPool()
			p.privCA.pool.AddCert(p.privCA.cert)
		}
	})
	if p.privCA.err != nil {
		return nil
	}
	return &p.privCA
}

// issue signs a client certificate for the key in csr: client
// use only, the carrel node name as its common name and the site and node in
// its URI SAN. Nothing else is copied from the request.
func (ca *privateCA) issue(csr string, site int, node string, now time.Time) (string, time.Time, error) {
	block, _ := pem.Decode([]byte(csr))
	if block == nil {
		return "", time.Time{}, errors.New("no certificate request")
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", time.Time{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", time.Time{}, err
	}
	// An expired or not yet valid CA signs nothing an agent could use.
	if now.Before(ca.cert.NotBefore) || !now.Before(ca.cert.NotAfter) {
		return "", time.Time{}, errors.New("the private site CA is not valid now")
	}
	expires := now.Add(privateCertLifetime)
	if expires.After(ca.cert.NotAfter) {
		expires = ca.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: pairedNodeName(site, node)},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     expires,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{privateCertURI(site, node)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, req.PublicKey, ca.signer)
	if err != nil {
		return "", time.Time{}, err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), expires, nil
}

// approvedRequest is the approved private site request this token and key
// filed, or nil.
func approvedRequest(s *Store, digest, keySHA256 string) D {
	for _, r := range s.Objects("requests") {
		if r["kind"] == privateSiteRequest && r["status"] == "approved" && secureEqual(str(r["pairing_sha256"]), digest) && secureEqual(str(r["key_sha256"]), keySHA256) {
			return r
		}
	}
	return nil
}

// privateSiteOf is the private site with this id among rows, in any state.
func privateSiteOf(rows []site, id int) (site, bool) {
	for _, v := range rows {
		if v.ID == id && v.Kind == siteKindPrivate {
			return v, true
		}
	}
	return site{}, false
}

// privateSiteCertificate answers a redeem sent again after approval: a
// fresh certificate while the site is active. It gives status 0 when the
// token and key name no approved request, so the redeem goes on as before;
// a site no longer active gets the refusal an unknown token gets.
func (p *Platform) privateSiteCertificate(token, keySHA256 string, now time.Time) (D, int) {
	if !plausiblePairingToken(token) {
		return nil, 0
	}
	r := approvedRequest(p.Store, pairingDigest(token), keySHA256)
	if r == nil {
		return nil, 0
	}
	id := integer(r["site_id"])
	// The hold first, then the rows: a row read before a hold check could
	// be the archive's, from before a revocation (#1246).
	if p.restoreHeld() {
		return pairingRefused, 403
	}
	// The rows, not the cache: approval reloads the cache only after it
	// commits, and a fetch in between must not read the site as missing.
	v, ok := privateSiteOf(p.Store.queryPairedSites(), id)
	if !ok || v.State != siteActive || len(v.Nodes) != 1 || v.Nodes[0].Name != str(r["node"]) {
		return pairingRefused, 403
	}
	ca := p.privateSiteCA()
	if ca == nil {
		return D{"ok": false, "error": D{"code": "backend_unavailable", "message": "Certificate signing is not set up; retry later"}}, 503
	}
	cert, expires, err := ca.issue(str(r["csr"]), id, v.Nodes[0].Name, now)
	if err != nil {
		return D{"ok": false, "error": D{"code": "backend_unavailable", "message": "The certificate could not be signed; retry later"}}, 503
	}
	// Again after signing, hold first (#1246): a revocation or a hold put
	// back while this redeem signed must not hand out a certificate.
	if p.restoreHeld() {
		return pairingRefused, 403
	}
	if again, ok := privateSiteOf(p.Store.queryPairedSites(), id); !ok || again.State != siteActive ||
		len(again.Nodes) != 1 || again.Nodes[0].Name != v.Nodes[0].Name {
		return pairingRefused, 403
	}
	return D{"ok": true, "state": "active", "site": v.Name, "site_id": id, "node": pairedNodeName(id, v.Nodes[0].Name),
		"certificate": cert, "ca": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})),
		"expires_at":  expires.UTC().Format(time.RFC3339),
		"next_action": "Sign in with this certificate; send the redeem again before expires_at to renew it."}, 200
}

// privateCertificate checks a private site agent's client certificate at
// now: it chains to the private site CA only, for client use, names exactly
// 1 site and node, and that site is active, holds that node, and was
// approved for this certificate's key. node is the carrel node name the
// agent claims as. It returns when the certificate expires.
func (p *Platform) privateCertificate(ctx context.Context, state *tls.ConnectionState, node string, now time.Time) (time.Time, bool) {
	ca := p.privateSiteCA()
	if ca == nil || state == nil || len(state.PeerCertificates) == 0 {
		return time.Time{}, false
	}
	leaf := state.PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return time.Time{}, false
	}
	if len(leaf.URIs) != 1 || len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.EmailAddresses) != 0 {
		return time.Time{}, false
	}
	id, raw, ok := privateCertSite(leaf.URIs[0])
	if !ok || pairedNodeName(id, raw) != node {
		return time.Time{}, false
	}
	// The usable sites only: storedSites drops a row whose carrel node name
	// a lab node already uses, and the hub knows agents by that name, so a
	// dropped row signing in would take the lab node's jobs.
	v, ok := privateSiteOf(p.privateSites(siteActive), id)
	if !ok || len(v.Nodes) != 1 || v.Nodes[0].Name != node {
		return time.Time{}, false
	}
	key := pairingPin(leaf.RawSubjectPublicKeyInfo)
	for _, r := range p.Store.ObjectsContext(ctx, "requests", v.Owner) {
		if r["kind"] == privateSiteRequest && r["status"] == "approved" && integer(r["site_id"]) == id && secureEqual(str(r["key_sha256"]), key) {
			return leaf.NotAfter, true
		}
	}
	return time.Time{}, false
}

// privateAgentAllowed admits the agent of an active private site on the
// pairing listener, by the certificate its approval issued. It never reads
// lab nodes' entries, and a lab certificate or token is never accepted.
func (p *Platform) privateAgentAllowed(r *http.Request, node string) bool {
	expires, ok := p.privateCertificate(r.Context(), r.TLS, node, time.Now())
	if ok && !rechecking(r) {
		p.Hub.Certificate(node, expires)
	}
	return ok
}
