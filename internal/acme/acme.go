// Package acme obtains certificates from an ACME directory, such as Let's
// Encrypt, through DNS-01, and keeps every issued pair in its own directory:
// archive/<name>/<generation>, with live/<name> a relative symlink to the
// current one. A rename replaces the link, so a reader that resolves it once
// always gets a matching pair, and a restored backup keeps working at another
// path.
//
// The DNS provider is the caller's: it writes and removes the challenge
// record through DNS.
package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	xacme "golang.org/x/crypto/acme"
)

// DNS writes a challenge TXT record. Present removes any record a failed run
// left behind, writes value, and returns a function that removes it again.
// It may panic instead of failing: this package runs it on the caller's
// goroutine and recovers nothing, so the panic reaches the caller.
type DNS interface {
	Present(name, record, value string) (cleanup func())
}

// Issuer runs ACME orders against one directory with one account.
type Issuer struct {
	Directory  string
	Email      string
	HTTP       *http.Client
	AccountKey string // path of the account key, made and registered on first use
	DNS        DNS
	// LookupTXT is the resolver the challenge waits on; nil is the system's.
	LookupTXT func(context.Context, string) ([]string, error)
}

// Obtain runs one order for domain with a fresh P-256 key and returns the
// PEM full chain and private key.
func (i Issuer) Obtain(ctx context.Context, domain string) ([]byte, []byte, error) {
	client, err := i.client(ctx)
	if err != nil {
		return nil, nil, err
	}
	order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(domain))
	if err != nil {
		return nil, nil, fmt.Errorf("order: %w", err)
	}
	for _, u := range order.AuthzURLs {
		if err := i.authorize(ctx, client, u); err != nil {
			return nil, nil, err
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{domain}}, key)
	if err != nil {
		return nil, nil, err
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return nil, nil, fmt.Errorf("order not ready: %w", err)
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, nil, fmt.Errorf("finalize: %w", err)
	}
	var fullchain []byte
	for _, der := range chain {
		fullchain = append(fullchain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return fullchain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// authorize answers one DNS-01 challenge. The TXT record lives only for the
// validation.
func (i Issuer) authorize(ctx context.Context, client *xacme.Client, u string) error {
	z, err := client.GetAuthorization(ctx, u)
	if err != nil {
		return fmt.Errorf("authorization: %w", err)
	}
	if z.Status == xacme.StatusValid {
		return nil
	}
	n := slices.IndexFunc(z.Challenges, func(c *xacme.Challenge) bool { return c.Type == "dns-01" })
	if n < 0 {
		return errors.New("no dns-01 challenge offered")
	}
	value, err := client.DNS01ChallengeRecord(z.Challenges[n].Token)
	if err != nil {
		return err
	}
	// A wildcard authorization names the base domain.
	record := "_acme-challenge." + strings.TrimPrefix(z.Identifier.Value, "*.")
	cleanup := i.DNS.Present(z.Identifier.Value, record, value)
	// A record left behind is removed by the next issuance.
	defer cleanup()
	if err := i.WaitTXT(ctx, record, value); err != nil {
		return err
	}
	if _, err := client.Accept(ctx, z.Challenges[n]); err != nil {
		return fmt.Errorf("accept: %w", err)
	}
	if _, err := client.WaitAuthorization(ctx, z.URI); err != nil {
		return fmt.Errorf("validation: %w", err)
	}
	return nil
}

// WaitTXT polls the resolver until it serves the challenge value. It asks
// only after the record exists, so no negative answer is cached first.
func (i Issuer) WaitTXT(ctx context.Context, record, value string) error {
	lookup := i.LookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	for {
		// The trailing dot skips the resolv.conf search list.
		if values, err := lookup(ctx, record+"."); err == nil && slices.Contains(values, value) {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("challenge record not visible through DNS")
		case <-time.After(2 * time.Second):
		}
	}
}

// client loads the account key, creating and registering it on first use.
func (i Issuer) client(ctx context.Context) (*xacme.Client, error) {
	path := i.AccountKey
	var key *ecdsa.PrivateKey
	if b, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("invalid ACME account key")
		}
		if key, err = x509.ParseECPrivateKey(block.Bytes); err != nil {
			return nil, err
		}
	} else if os.IsNotExist(err) {
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		// Written beside and renamed: a crash never leaves half a key.
		if err := os.WriteFile(path+".next", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600); err != nil {
			return nil, err
		}
		if err := os.Rename(path+".next", path); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	client := &xacme.Client{Key: key, DirectoryURL: i.Directory, HTTPClient: i.HTTP}
	account := &xacme.Account{}
	if i.Email != "" {
		account.Contact = []string{"mailto:" + i.Email}
	}
	// Registering an existing key is a lookup; it costs one request per issuance.
	if _, err := client.Register(ctx, account, xacme.AcceptTOS); err != nil && !errors.Is(err, xacme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("account: %w", err)
	}
	return client, nil
}

// ErrInvalidPair is returned by Store for files that do not form a pair.
var ErrInvalidPair = errors.New("certificate files do not form a valid pair")

// Store writes a new generation of name under base and points live/<name>
// at it. The two generations before it stay for a reader's current copy.
func Store(base, name string, fullchain, key []byte) error {
	if _, err := tls.X509KeyPair(fullchain, key); err != nil {
		return ErrInvalidPair
	}
	generation := strconv.FormatInt(time.Now().UnixNano(), 10)
	dir := filepath.Join(base, "archive", name, generation)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), fullchain, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), key, 0600); err != nil {
		return err
	}
	link := filepath.Join(base, "live", name)
	if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
		return err
	}
	next := link + ".next"
	_ = os.Remove(next)
	if err := os.Symlink(filepath.Join("..", "archive", name, generation), next); err != nil {
		return err
	}
	if err := os.Rename(next, link); err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(base, "archive", name))
	if err != nil {
		return err
	}
	// Generation names are fixed-width nanosecond times, so they sort by age.
	// The new one stays even if the clock stepped back.
	for len(entries) > 3 {
		if entries[0].Name() != generation {
			if err := os.RemoveAll(filepath.Join(base, "archive", name, entries[0].Name())); err != nil {
				return err
			}
		}
		entries = entries[1:]
	}
	return nil
}

// LivePair resolves the current pair of name under base.
func LivePair(base, name string) (string, string, bool) {
	dir, err := filepath.EvalSymlinks(filepath.Join(base, "live", name))
	if err != nil {
		return "", "", false
	}
	return filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"), true
}

// RenewalDue is true once a third of the certificate's lifetime is left, the
// point Let's Encrypt recommends for any validity period.
func RenewalDue(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return true
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return true
	}
	return time.Until(cert.NotAfter) < cert.NotAfter.Sub(cert.NotBefore)/3
}
