package carrel

import (
	"bytes"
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
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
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
	// pairingBurst redeems from one address (an IPv6 /56) at once, then one
	// every pairingEvery.
	pairingBurst = 5
	pairingEvery = 12 * time.Second
	// pairingAddresses bounds the limiter's memory, per address family;
	// past it, a new address of that family is refused until an old one has
	// refilled.
	pairingAddresses = 4096
	// pairingRedeems is how many redeems may wait for the writer at once.
	pairingRedeems = 8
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
	if c.AgentListen != "" && listenersOverlap(c.PairingListen, c.AgentListen) {
		return errors.New("pairing_listen must not overlap agent_listen: lab nodes never use the public listener")
	}
	if _, _, err := loadPairing(c, time.Time{}); err != nil {
		return err
	}
	return nil
}

// listenersOverlap reports whether 2 bind addresses share a port on the
// same address, or on any address when one is unspecified.
func listenersOverlap(a, b string) bool {
	x, err1 := netip.ParseAddrPort(a)
	y, err2 := netip.ParseAddrPort(b)
	if err1 != nil || err2 != nil || x.Port() != y.Port() {
		return false
	}
	ax, ay := x.Addr().Unmap(), y.Addr().Unmap()
	return ax == ay || ax.IsUnspecified() || ay.IsUnspecified()
}

// pairingHost is the host of pairing_url, or an error when the URL is not
// https://host[:port] with nothing after it.
func pairingHost(raw string) (string, error) {
	u, err := url.Parse(raw)
	bad := err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.HasSuffix(raw, "#")
	if !bad && u.Port() != "" {
		port, perr := strconv.Atoi(u.Port())
		bad = perr != nil || port < 1 || port > 65535
	}
	if bad {
		return "", errors.New("pairing_url must be https://host:port with no path, such as https://140.113.60.184:8444")
	}
	return u.Hostname(), nil
}

// loadPairing reads pairing_ca_file, which holds exactly 1 CA certificate,
// and the listener's certificate, which must chain to it and name
// pairing_url's host. It returns the certificate to serve, with the CA at the
// end of its chain so an agent that knows only the fingerprint can verify
// it, and the SHA-256 of the CA's DER, which the pairing code pins.
//
// at is the time the chain must be valid at; the zero time checks only its
// shape, so an expired certificate turns pairing off without stopping carrel
// or its offline modes at Validate.
func loadPairing(c Config, at time.Time) (tls.Certificate, string, error) {
	host, err := pairingHost(c.PairingURL)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	raw, err := os.ReadFile(c.PairingCAFile)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("pairing_ca_file: %w", err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		return tls.Certificate{}, "", errors.New("pairing_ca_file must hold exactly 1 PEM certificate")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA {
		return tls.Certificate{}, "", errors.New("pairing_ca_file must hold a CA certificate")
	}
	pair, err := tls.LoadX509KeyPair(c.PairingCertFile, c.PairingKeyFile)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("pairing_cert_file and pairing_key_file: %w", err)
	}
	if err := verifyPairingChain(pair.Certificate, ca, host, at); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("pairing_cert_file must chain to pairing_ca_file and name %s: %w", host, err)
	}
	if !bytes.Equal(pair.Certificate[len(pair.Certificate)-1], ca.Raw) {
		pair.Certificate = append(pair.Certificate, ca.Raw)
	}
	return pair, pairingPin(ca.Raw), nil
}

func pairingPin(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// verifyPairingChain checks a served chain (leaf first) against the CA it
// must end in, for host. An agent runs the same check with the CA it found
// in the chain by the pinned fingerprint.
func verifyPairingChain(chain [][]byte, ca *x509.Certificate, host string, at time.Time) error {
	if len(chain) == 0 {
		return errors.New("no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return err
	}
	if at.IsZero() {
		at = leaf.NotBefore
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca)
	for _, der := range chain[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			intermediates.AddCert(c)
		}
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: at, DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

type pairingIdentity struct {
	once sync.Once
	cert tls.Certificate
	pin  string
	err  error
}

// pairing is the listener's certificate and pin, read once: site_pair
// publishes the pin of the certificate the listener serves, even if the
// files change while carrel runs.
func (p *Platform) pairing() (tls.Certificate, string, error) {
	p.pairingID.once.Do(func() {
		p.pairingID.cert, p.pairingID.pin, p.pairingID.err = loadPairing(p.Config, time.Now())
	})
	return p.pairingID.cert, p.pairingID.pin, p.pairingID.err
}

// PairingListening records that the pairing listener is serving; until
// then site_pair mints nothing, since no token could be redeemed.
func (p *Platform) PairingListening() { p.pairingOn.Store(true) }

// PairingTLS is the pairing listener's TLS configuration.
func (p *Platform) PairingTLS() (*tls.Config, error) {
	cert, _, err := p.pairing()
	if err != nil {
		return nil, err
	}
	// A private site's agent signs in with a client certificate (#1153);
	// it is asked for, never required, so a redeem works without one, and
	// privateAgentAllowed checks it on every request.
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}, nil
}

// PairingConnections caps the pairing listener's open connections, counted
// before the TLS handshake, so a burst cannot take the file descriptors the
// agent and MCP listeners need. PairingPerSource caps 1 address (an IPv6
// /56), so 1 source cannot hold every slot.
const (
	PairingConnections = 64
	PairingPerSource   = 4
)

// LimitListener accepts at most n connections at once and at most perSource
// from 1 address; past the total, Accept waits for one to close, and past
// the source's share the new connection is closed at once.
func LimitListener(l net.Listener, n, perSource int) net.Listener {
	return &limitListener{Listener: l, slots: make(chan struct{}, n), perSource: perSource, open: map[netip.Prefix]int{}}
}

type limitListener struct {
	net.Listener
	slots     chan struct{}
	perSource int
	mu        sync.Mutex
	open      map[netip.Prefix]int
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		l.slots <- struct{}{}
		c, err := l.Listener.Accept()
		if err != nil {
			<-l.slots
			return nil, err
		}
		key, ok := connSource(c)
		l.mu.Lock()
		full := ok && l.open[key] >= l.perSource
		if !full && ok {
			l.open[key]++
		}
		l.mu.Unlock()
		if full {
			c.Close()
			<-l.slots
			continue
		}
		return &limitConn{Conn: c, release: func() {
			if ok {
				l.mu.Lock()
				if l.open[key]--; l.open[key] <= 0 {
					delete(l.open, key)
				}
				l.mu.Unlock()
			}
			<-l.slots
		}}, nil
	}
}

func connSource(c net.Conn) (netip.Prefix, bool) {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Prefix{}, false
	}
	return limiterKey(ap.Addr()), true
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// ipLimiter is a token bucket per address, an IPv6 address counting as its
// /56. IPv4 and IPv6 each hold up to max addresses, so a large IPv6 range
// cannot crowd out IPv4 callers. Each PairingHandler has its own.
type ipLimiter struct {
	mu    sync.Mutex
	now   func() time.Time
	burst float64
	every time.Duration
	max   int
	seen  map[netip.Prefix]*ipBucket
	// count is the addresses held per family: [0] IPv4, [1] IPv6.
	count [2]int
	// pruned is when a full table was last swept; a sweep runs at most once
	// per every, so refusals under a flood do not scan the table each time.
	pruned time.Time
}

type ipBucket struct {
	tokens float64
	at     time.Time
}

func newIPLimiter(now func() time.Time, burst int, every time.Duration, max int) *ipLimiter {
	return &ipLimiter{now: now, burst: float64(burst), every: every, max: max, seen: map[netip.Prefix]*ipBucket{}}
}

// limiterKey is the address a caller counts as: an IPv4 address, or the
// /56 of an IPv6 address (a common size for 1 customer's allocation).
func limiterKey(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 32
	if a.Is6() {
		bits = 56
	}
	p, _ := a.Prefix(bits)
	return p
}

func family(p netip.Prefix) int {
	if p.Addr().Is6() {
		return 1
	}
	return 0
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
		f := family(key)
		if l.count[f] >= l.max && now.Sub(l.pruned) >= l.every {
			// A full bucket holds nothing worth keeping.
			l.pruned = now
			for k, v := range l.seen {
				if l.refill(v, now) {
					delete(l.seen, k)
					l.count[family(k)]--
				}
			}
		}
		if l.count[f] >= l.max {
			return false
		}
		b = &ipBucket{tokens: l.burst, at: now}
		l.seen[key] = b
		l.count[f]++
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

// checkPairingCSR reads the agent's certificate request: exactly 1 PEM
// block with only whitespace around it, an ECDSA P-256 or Ed25519 key, a
// valid signature. The names it asks for are ignored: the control plane
// names the site (#1093). It returns the request re-encoded from its DER,
// so nothing else the agent sent is stored, and the SHA-256 of its public
// key, so a later poll can be bound to that key.
func checkPairingCSR(raw string) (string, string, error) {
	trimmed := strings.TrimSpace(raw)
	block, rest := pem.Decode([]byte(trimmed))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(rest) != 0 || !strings.HasPrefix(trimmed, "-----BEGIN CERTIFICATE REQUEST-----") {
		return "", "", errors.New("csr must be exactly 1 PEM certificate request")
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", "", errors.New("csr could not be read")
	}
	switch k := req.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() || req.SignatureAlgorithm != x509.ECDSAWithSHA256 {
			return "", "", errors.New("csr key must be ECDSA P-256 signed with SHA-256, or Ed25519")
		}
	case ed25519.PublicKey:
		if req.SignatureAlgorithm != x509.PureEd25519 {
			return "", "", errors.New("csr key must be ECDSA P-256 signed with SHA-256, or Ed25519")
		}
	default:
		return "", "", errors.New("csr key must be ECDSA P-256 or Ed25519")
	}
	if err := req.CheckSignature(); err != nil {
		return "", "", errors.New("csr signature does not verify")
	}
	canonical := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: req.Raw}))
	return canonical, pairingPin(req.RawSubjectPublicKeyInfo), nil
}

// PairingHandler serves the pairing listener (pairing_listen).
func (p *Platform) PairingHandler() http.Handler {
	return p.pairingHandler(newIPLimiter(time.Now, pairingBurst, pairingEvery, pairingAddresses))
}

func (p *Platform) pairingHandler(limit *ipLimiter) http.Handler {
	slots := make(chan struct{}, pairingRedeems)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sites/v1/pair", func(w http.ResponseWriter, r *http.Request) {
		from, err := netip.ParseAddr(remoteIP(r))
		if err != nil || !limit.allow(from) {
			w.Header().Set("Retry-After", fmt.Sprint(int(pairingEvery.Seconds())))
			// A refused source does not keep its connection either.
			w.Header().Set("Connection", "close")
			jsonResponse(w, 429, D{"ok": false, "error": D{"code": "rate_limited", "message": "Too many pairing attempts from this address; wait and retry"}})
			return
		}
		// The whole body is read under the cap first: a valid object with
		// anything after it, or a body past the cap, never reaches a token.
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPairingBody))
		if err != nil {
			var big *http.MaxBytesError
			if errors.As(err, &big) {
				jsonResponse(w, 413, D{"ok": false, "error": D{"code": "invalid", "message": fmt.Sprintf("A pairing request is at most %d bytes", maxPairingBody)}})
				return
			}
			jsonResponse(w, 400, D{"ok": false, "error": D{"code": "invalid", "message": "The body could not be read"}})
			return
		}
		var in struct {
			Token string `json:"token"`
			CSR   string `json:"csr"`
			Node  string `json:"node"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || dec.Decode(&struct{}{}) != io.EOF {
			jsonResponse(w, 400, D{"ok": false, "error": D{"code": "invalid", "message": "The body must be 1 JSON object with token, csr and node"}})
			return
		}
		// A bad body never spends a token: the token is taken last.
		csr, key, err := checkPairingCSR(in.CSR)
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
		// A redeem sent again after approval fetches the site's
		// certificate (#1153); it reads the store and never waits for the
		// writer.
		if out, code := p.privateSiteCertificate(in.Token, key, time.Now()); code != 0 {
			jsonResponse(w, code, out)
			return
		}
		// Only a token that names a stored code, or a pending request this
		// token already filed, goes on to the writer; the rest are refused
		// on a read, so a stranger never queues behind a long operation.
		if out, found := p.pairingKnown(in.Token, key); !found {
			// An approval may have committed between the 2 lookups: look
			// for the certificate once more before refusing.
			if out, code := p.privateSiteCertificate(in.Token, key, time.Now()); code != 0 {
				jsonResponse(w, code, out)
				return
			}
			jsonResponse(w, 403, pairingRefused)
			return
		} else if out != nil {
			jsonResponse(w, 202, out)
			return
		}
		// Redeems wait for the writer, which a long operation step can hold;
		// only a few wait at once, and the rest are told to retry.
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.Header().Set("Retry-After", "5")
			jsonResponse(w, 503, D{"ok": false, "error": D{"code": "backend_unavailable", "message": "Pairing is busy; retry shortly"}})
			return
		}
		var out D
		if problem := attemptLogged("pairing", func() { out = p.redeemPairing(r.Context(), in.Token, csr, key, in.Node, from) }); problem != nil {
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
