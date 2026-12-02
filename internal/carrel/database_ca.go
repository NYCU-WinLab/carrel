package carrel

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// The database CA (#644) signs 2 kinds of certificate, both from a request
// whose key never leaves the guest:
//
//   - a database machine's server certificate, its address as the IP SAN,
//     so a client checks it with sslmode=verify-full;
//   - a client certificate whose common name is the database role, for a
//     machine the database's owner let in with database_access. Postgres
//     maps the common name to the role (pg_hba "cert") and refuses it once
//     it expires.
//
// It is a CA of its own: not the private site CA, the pairing CA or the lab
// root, so none of their certificates reaches a database and none of its
// certificates passes their checks.

// databaseClientLifetime is how long a client certificate lasts. The guest
// asks again when less than half of it is left.
const databaseClientLifetime = 24 * time.Hour

// databaseServerLifetime is how long a server certificate lasts.
const databaseServerLifetime = 7 * 24 * time.Hour

// loadDatabaseCA reads the database CA: exactly 1 CA certificate that may
// sign certificates, and its key, apart from every other CA carrel knows.
func loadDatabaseCA(c Config) (*x509.Certificate, crypto.Signer, error) {
	pair, err := tls.LoadX509KeyPair(c.DatabaseCACertFile, c.DatabaseCAKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("database_ca_cert_file and database_ca_key_file: %w", err)
	}
	if len(pair.Certificate) != 1 {
		return nil, nil, errors.New("database_ca_cert_file must hold exactly 1 certificate")
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, errors.New("database_ca_cert_file must hold a CA certificate that may sign certificates")
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, nil, errors.New("database_ca_key_file must hold a signing key")
	}
	others := map[string]string{"pairing_ca_file": c.PairingCAFile, "agent_client_ca_file": c.AgentClientCAFile, "private_site_ca_cert_file": c.PrivateSiteCACertFile}
	for name, path := range others {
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
				return nil, nil, fmt.Errorf("database_ca_cert_file must not be, or share a key with, the CA in %s", name)
			}
		}
	}
	return ca, signer, nil
}

// validateDatabaseCA checks the database CA's settings: both or neither,
// and a CA of its own.
func (c Config) validateDatabaseCA() error {
	if (c.DatabaseCACertFile == "") != (c.DatabaseCAKeyFile == "") {
		return errors.New("database_ca_cert_file and database_ca_key_file are set together")
	}
	if c.DatabaseCACertFile == "" {
		return nil
	}
	_, _, err := loadDatabaseCA(c)
	return err
}

// databaseCA is the database CA, read once, or nil when it is not set up or
// cannot be read.
func (p *Platform) databaseCA() *privateCA {
	p.dbCA.once.Do(func() {
		if p.Config.DatabaseCACertFile == "" {
			p.dbCA.err = errors.New("no database CA")
			return
		}
		p.dbCA.cert, p.dbCA.signer, p.dbCA.err = loadDatabaseCA(p.Config)
	})
	if p.dbCA.err != nil {
		return nil
	}
	return &p.dbCA
}

// pem is the CA certificate, for the guests to trust.
func (ca *privateCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

// databaseCert signs the key in csr, whose own signature must check. Only
// the key is taken from the request: a client certificate gets the role as
// its common name; a server certificate gets the address as its IP SAN.
// The lifetime ends no later than the CA's.
func (ca *privateCA) databaseCert(csr, role string, server net.IP, now time.Time) (string, error) {
	block, _ := pem.Decode([]byte(csr))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return "", errors.New("no certificate request")
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", err
	}
	if err := req.CheckSignature(); err != nil {
		return "", err
	}
	if now.Before(ca.cert.NotBefore) || !now.Before(ca.cert.NotAfter) {
		return "", errors.New("the database CA is not valid now")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    now.Add(-5 * time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if server != nil {
		tmpl.Subject = pkix.Name{CommonName: server.String()}
		tmpl.IPAddresses = []net.IP{server}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.NotAfter = now.Add(databaseServerLifetime)
	} else {
		if !databaseName.MatchString(role) {
			return "", errors.New("invalid role")
		}
		tmpl.Subject = pkix.Name{CommonName: role}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		tmpl.NotAfter = now.Add(databaseClientLifetime)
	}
	if tmpl.NotAfter.After(ca.cert.NotAfter) {
		tmpl.NotAfter = ca.cert.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, req.PublicKey, ca.signer)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}
