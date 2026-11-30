package carrel

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// The pairing listener (#1092, PLAN 8.4) is public: a member's Proxmox host
// reaches it through a DNAT from the lab public address before any tunnel
// exists. It serves only the redeem route and the agent routes of stored
// private sites, never a lab node, and sits behind no proxy, so the socket
// address is the caller's address.

const (
	// maxPairingBody bounds a redeem: a token, a node name and a CSR.
	maxPairingBody = 16 << 10
	// pairingBurst redeems from one address (an IPv6 /64) at once, then one
	// every pairingEvery.
	pairingBurst = 5
	pairingEvery = 12 * time.Second
	// pairingAddresses bounds the limiter's memory; past it, a new address
	// is refused until an old one has refilled.
	pairingAddresses = 4096
	// privateSiteRequest is the request kind a redeem files; an admin
	// approves it (#1093).
	privateSiteRequest = "private_site"
)

// pairingRefused is the one answer for every token that does not pair:
// unknown, expired, replayed, cancelled or malformed. It says nothing about
// which.
var pairingRefused = D{"ok": false, "error": D{"code": "forbidden", "message": "The pairing token is invalid or expired; mint a new one with site_pair"}}

// validatePairing checks the pairing listener's settings: all or none, a
// listener of its own, an https URL with no path, and a certificate that
// chains to the pinned CA and names the URL's host.
func (c Config) validatePairing() error {
	set := 0
	for _, v := range []string{c.PairingListen, c.PairingURL, c.PairingCertFile, c.PairingKeyFile, c.PairingCAFile} {
		if v != "" {
			set++
		}
	}
	if set == 0 {
		return nil
	}
	if set != 5 {
		return errors.New("pairing_listen, pairing_url, pairing_cert_file, pairing_key_file and pairing_ca_file are set together")
	}
	if _, err := netip.ParseAddrPort(c.PairingListen); err != nil {
		return errors.New("pairing_listen must be an address and port, such as 10.200.0.3:8444")
	}
	if c.PairingListen == c.AgentListen {
		return errors.New("pairing_listen must differ from agent_listen: lab nodes never use the public listener")
	}
	if _, _, err := PairingCA(c); err != nil {
		return err
	}
	return nil
}

// pairingHost is the host of pairing_url, or an error when the URL is not
// https://host[:port] with nothing after it.
func pairingHost(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("pairing_url must be https://host:port with no path, such as https://140.113.60.184:8444")
	}
	return u.Hostname(), nil
}

// PairingCA reads pairing_ca_file, which holds exactly 1 CA certificate,
// and checks that pairing_cert_file chains to it and names pairing_url's
// host. It returns the CA and the SHA-256 of its DER, which the pairing code
// pins.
func PairingCA(c Config) (*x509.Certificate, string, error) {
	host, err := pairingHost(c.PairingURL)
	if err != nil {
		return nil, "", err
	}
	raw, err := os.ReadFile(c.PairingCAFile)
	if err != nil {
		return nil, "", fmt.Errorf("pairing_ca_file: %w", err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, "", errors.New("pairing_ca_file must hold exactly 1 PEM certificate")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA {
		return nil, "", errors.New("pairing_ca_file must hold a CA certificate")
	}
	pair, err := tls.LoadX509KeyPair(c.PairingCertFile, c.PairingKeyFile)
	if err != nil {
		return nil, "", fmt.Errorf("pairing_cert_file and pairing_key_file: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, "", fmt.Errorf("pairing_cert_file: %w", err)
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca)
	for _, der := range pair.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			intermediates.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return nil, "", fmt.Errorf("pairing_cert_file must chain to pairing_ca_file and name %s: %w", host, err)
	}
	sum := sha256.Sum256(ca.Raw)
	return ca, hex.EncodeToString(sum[:]), nil
}

// ipLimiter is a token bucket per address, an IPv6 address counting as its
// /64. Each PairingHandler has its own.
type ipLimiter struct {
	mu    sync.Mutex
	now   func() time.Time
	burst float64
	every time.Duration
	max   int
	seen  map[netip.Prefix]*ipBucket
}

type ipBucket struct {
	tokens float64
	at     time.Time
}

func newIPLimiter(now func() time.Time, burst int, every time.Duration, max int) *ipLimiter {
	return &ipLimiter{now: now, burst: float64(burst), every: every, max: max, seen: map[netip.Prefix]*ipBucket{}}
}

func limiterKey(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p
}

// refill tops b up to now and reports whether it is full.
func (l *ipLimiter) refill(b *ipBucket, now time.Time) bool {
	b.tokens += float64(now.Sub(b.at)) / float64(l.every)
	b.at = now
	if b.tokens >= l.burst {
		b.tokens = l.burst
		return true
	}
	return false
}

// allow takes 1 token from a's bucket.
func (l *ipLimiter) allow(a netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, key := l.now(), limiterKey(a)
	b := l.seen[key]
	if b == nil {
		if len(l.seen) >= l.max {
			// A full bucket holds nothing worth keeping.
			for k, v := range l.seen {
				if l.refill(v, now) {
					delete(l.seen, k)
				}
			}
			if len(l.seen) >= l.max {
				return false
			}
		}
		b = &ipBucket{tokens: l.burst, at: now}
		l.seen[key] = b
	}
	l.refill(b, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// plausiblePairingToken is a cheap check before the store is touched: the
// prefix and the length newPairingToken makes.
func plausiblePairingToken(token string) bool {
	return len(token) == len(pairingTokenPrefix)+43 && strings.HasPrefix(token, pairingTokenPrefix)
}

// checkPairingCSR reads the agent's certificate request: 1 PEM block, an
// ECDSA P-256 or Ed25519 key, a valid signature. The names it asks for are
// ignored: the control plane names the site (#1093). It returns the SHA-256
// of the request's public key, so a later poll can be bound to that key.
func checkPairingCSR(raw string) (string, error) {
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(strings.TrimSpace(string(rest))) != 0 {
		return "", errors.New("csr must be 1 PEM certificate request")
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", errors.New("csr could not be read")
	}
	switch k := req.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return "", errors.New("csr key must be ECDSA P-256 or Ed25519")
		}
	case ed25519.PublicKey:
	default:
		return "", errors.New("csr key must be ECDSA P-256 or Ed25519")
	}
	if err := req.CheckSignature(); err != nil {
		return "", errors.New("csr signature does not verify")
	}
	sum := sha256.Sum256(req.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]), nil
}

// PairingHandler serves the pairing listener (pairing_listen).
func (p *Platform) PairingHandler() http.Handler {
	return p.pairingHandler(newIPLimiter(time.Now, pairingBurst, pairingEvery, pairingAddresses))
}

func (p *Platform) pairingHandler(limit *ipLimiter) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sites/v1/pair", func(w http.ResponseWriter, r *http.Request) {
		from, err := netip.ParseAddr(remoteIP(r))
		if err != nil || !limit.allow(from) {
			w.Header().Set("Retry-After", fmt.Sprint(int(pairingEvery.Seconds())))
			jsonResponse(w, 429, D{"ok": false, "error": D{"code": "rate_limited", "message": "Too many pairing attempts from this address; wait and retry"}})
			return
		}
		var in struct {
			Token string `json:"token"`
			CSR   string `json:"csr"`
			Node  string `json:"node"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPairingBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			var big *http.MaxBytesError
			if errors.As(err, &big) {
				jsonResponse(w, 413, D{"ok": false, "error": D{"code": "invalid", "message": fmt.Sprintf("A pairing request is at most %d bytes", maxPairingBody)}})
				return
			}
			jsonResponse(w, 400, D{"ok": false, "error": D{"code": "invalid", "message": "The body must be JSON with token, csr and node"}})
			return
		}
		// A bad body never spends a token: the token is taken last.
		key, err := checkPairingCSR(in.CSR)
		if err != nil {
			jsonResponse(w, 400, D{"ok": false, "error": D{"code": "invalid", "message": err.Error()}})
			return
		}
		if !nodeName.MatchString(in.Node) || len(pairedNodeName(maxPrivateSites, in.Node)) > maxPairedNodeName {
			jsonResponse(w, 400, D{"ok": false, "error": D{"code": "invalid", "message": "node must be the Proxmox node name: lower-case letters, digits and hyphens"}})
			return
		}
		if !plausiblePairingToken(in.Token) {
			jsonResponse(w, 403, pairingRefused)
			return
		}
		var out D
		if problem := attemptLogged("pairing", func() { out = p.redeemPairing(r.Context(), in.Token, in.CSR, key, in.Node, from) }); problem != nil {
			f := obj(failureResult(problem)["error"])
			switch f["code"] {
			case "forbidden":
				jsonResponse(w, 403, pairingRefused)
			case "quota_exceeded":
				jsonResponse(w, 409, D{"ok": false, "error": f})
			default:
				slog.Error("pairing_redeem_failed", "from", from.String(), "code", str(f["code"]))
				jsonResponse(w, 503, D{"ok": false, "error": D{"code": "backend_unavailable", "message": "Pairing is unavailable; retry later"}})
			}
			return
		}
		jsonResponse(w, 202, out)
	})
	// Agent routes for stored private sites only; a lab node's token or
	// certificate is never accepted here.
	p.agentRoutes(mux, p.privateAgentAllowed)
	return mux
}

// privateAgentAllowed admits the agent of a stored private site. Such an
// agent signs in with the certificate its approval issues (#1093); until
// then, none is admitted. It never reads lab nodes' entries.
func (p *Platform) privateAgentAllowed(r *http.Request, node string) bool {
	return false
}
