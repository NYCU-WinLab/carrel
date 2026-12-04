package main

// Private site pairing (#1149, PLAN 8.4). A member runs carrel-agent -pair
// on their Proxmox host with what site_pair showed: the token on stdin, the
// pairing URL and the CA's SHA-256 as flags. The agent makes a key, trusts
// the pairing listener by that pin alone, and redeems the token. It sends
// the same token and key again until an admin approves the site, then writes
// its certificate, the pinned CA and agent.json. A private site's agent
// renews its certificate the same way: it sends its redeem again.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// pairPoll is how long the agent waits between redeems while the site waits
// for an admin; a variable so tests run fast.
var pairPoll = 30 * time.Second

// pairing is what -pair needs.
type pairing struct {
	Config string // where agent.json goes; the other files go beside it
	URL    string
	Pin    string // ca_sha256 from site_pair
	Node   string // the Proxmox node name
	Token  string
}

func (p pairing) file(name string) string { return filepath.Join(filepath.Dir(p.Config), name) }

// pairAnswer is the pairing listener's answer.
type pairAnswer struct {
	OK          bool   `json:"ok"`
	State       string `json:"state"`
	Request     string `json:"request"`
	Node        string `json:"node"`
	Certificate string `json:"certificate"`
	CA          string `json:"ca"`
	ExpiresAt   string `json:"expires_at"`
	Error       struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// errPin is a pairing listener the pin does not trust; retrying cannot help.
var errPin = errors.New("the pairing listener does not match ca_sha256")

// pinnedTransport trusts a server whose chain holds the CA with this pin and
// whose leaf chains to that CA for host. It keeps the CA it found in *ca.
func pinnedTransport(pin, host string, ca *[]byte) *http.Transport {
	verify := func(raw [][]byte, _ [][]*x509.Certificate) error {
		for _, der := range raw[1:] {
			sum := sha256.Sum256(der)
			if hex.EncodeToString(sum[:]) != strings.ToLower(pin) {
				continue
			}
			root, err := x509.ParseCertificate(der)
			if err != nil {
				return err
			}
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(root)
			for _, d := range raw[1:] {
				if c, err := x509.ParseCertificate(d); err == nil {
					intermediates.AddCert(c)
				}
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: host,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
				return fmt.Errorf("%w: %v", errPin, err)
			}
			*ca = der
			return nil
		}
		return errPin
	}
	// The pin replaces the system roots: no other CA is trusted.
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: verify, MinVersion: tls.VersionTLS13}}
}

// pairKey reads the key -pair made before, so a redeem sent again uses the
// same key, or makes and writes a new one.
func pairKey(path string) (*ecdsa.PrivateKey, error) {
	if raw, err := readOwnSecret(path); err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("%s holds no key", path)
		}
		return x509.ParseECPrivateKey(block.Bytes)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := replaceFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// trustedDir makes the configuration directory if it is missing and
// returns its real path. That directory must be the running user's and no
// group or other user may write it, and each directory above it must belong
// to root or the running user and be writable by no one else unless it is
// sticky (#1164): another user who could rename a directory on the path
// could swap it between a check and its use.
//
// The mode check reads mode bits only. On Linux the group bits of a
// directory with named ACL entries show the ACL mask, so an effective ACL
// write grant is refused, but a default ACL is not checked. A path with `..`
// is refused (see noDotDot).
func trustedDir(dir string) (string, error) {
	if err := noDotDot(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	for d, leaf := real, true; ; d, leaf = filepath.Dir(d), false {
		info, err := os.Lstat(d)
		if err != nil {
			return "", err
		}
		if err := checkDir(d, info, leaf, os.Geteuid()); err != nil {
			return "", err
		}
		if d == filepath.Dir(d) {
			return real, nil
		}
	}
}

// noDotDot refuses a path with a `..` element. filepath.Clean, and so
// filepath.Dir and filepath.Abs, remove `link/..` lexically while the kernel
// follows the link first, so the raw path must be checked before any of them.
func noDotDot(path string) error {
	if slices.Contains(strings.Split(filepath.ToSlash(path), "/"), "..") {
		return fmt.Errorf("%s must not contain ..; give the full path", path)
	}
	return nil
}

// checkDir applies the trust rules to 1 directory; euid is the running user.
func checkDir(d string, info os.FileInfo, leaf bool, euid int) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	owner := ok && int(st.Uid) == euid
	switch {
	case !info.IsDir() || !ok:
		return fmt.Errorf("%s must be a directory", d)
	case leaf && (!owner || info.Mode().Perm()&0o022 != 0):
		return fmt.Errorf("%s must be a directory of this user that no group or other user can write", d)
	case !leaf && (!owner && st.Uid != 0 || info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0):
		return fmt.Errorf("%s, above the configuration directory, must belong to root or this user and be writable by no one else (or sticky)", d)
	}
	return nil
}

// readOwnSecret reads a secret through one open file and checks that file,
// not the path: a regular file, not a link, of the running user, that no
// group or other user can read (#1164).
func readOwnSecret(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s must be a regular file only its owner can read (0600), not a link", path)
		}
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must be a regular file of this user only its owner can read (0600)", path)
	}
	return io.ReadAll(io.LimitReader(f, 64<<10))
}

func replaceFile(path string, content []byte, mode os.FileMode) error {
	if err := stageFile(path, content, mode); err != nil {
		return err
	}
	return os.Rename(path+".next", path)
}

// redeemCSR is a certificate request for key. The control plane ignores the
// names in it.
func redeemCSR(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// postRedeem sends 1 redeem and reads the answer; wait is the Retry-After
// the listener asked for.
func postRedeem(ctx context.Context, client *http.Client, base, token, csr, node string) (int, pairAnswer, time.Duration, error) {
	var out pairAnswer
	body, _ := json.Marshal(map[string]string{"token": token, "csr": csr, "node": node})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/sites/v1/pair", bytes.NewReader(body))
	if err != nil {
		return 0, out, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, out, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, out, 0, err
	}
	_ = json.Unmarshal(raw, &out)
	var wait time.Duration
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		wait = time.Duration(s) * time.Second
	}
	return resp.StatusCode, out, wait, nil
}

// pair redeems the token and waits for approval, then writes the
// certificate, the pinned CA and agent.json. It can be run again with the
// same token after an interruption: the key stays, so the redeem returns the
// same request.
func pair(ctx context.Context, p pairing) error {
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("the pairing URL must be https://host:port")
	}
	if len(p.Pin) != 64 {
		return errors.New("ca_sha256 must be the 64 hex digits site_pair showed")
	}
	if !strings.HasPrefix(p.Token, "cpt_") {
		return errors.New("the token on stdin must be the cpt_ token site_pair showed")
	}
	// Every file, agent.json too, goes in the checked directory, named by
	// its real path: a link in -config cannot point a write
	// elsewhere. A .. is refused on the raw path, before filepath.Dir
	// cleans it away.
	if err := noDotDot(p.Config); err != nil {
		return err
	}
	dir, err := trustedDir(filepath.Dir(p.Config))
	if err != nil {
		return err
	}
	p.Config = filepath.Join(dir, filepath.Base(p.Config))
	if err := p.mayWrite(); err != nil {
		return err
	}
	key, err := pairKey(p.file("private-site.key"))
	if err != nil {
		return err
	}
	csr, err := redeemCSR(key)
	if err != nil {
		return err
	}
	var ca []byte
	client := &http.Client{Timeout: 60 * time.Second, Transport: pinnedTransport(p.Pin, u.Hostname(), &ca),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		code, out, wait, err := postRedeem(ctx, client, p.URL, p.Token, csr, p.Node)
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, errPin) {
				return err
			}
			slog.Warn("pair_retry", "error", err)
		case code == http.StatusOK:
			return p.finish(out, ca)
		case code == http.StatusAccepted:
			slog.Info("pair_waiting", "request", out.Request, "next", "an admin approves the site with request_approve")
		case code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable:
			slog.Warn("pair_retry", "status", code, "message", out.Error.Message)
		default:
			return fmt.Errorf("pairing refused (%d %s): %s", code, out.Error.Code, out.Error.Message)
		}
		sleep(ctx, max(wait, pairPoll))
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// mayWrite refuses to replace an agent.json that is not a private site's,
// or one it cannot read.
func (p pairing) mayWrite() error {
	raw, err := os.ReadFile(p.Config)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", p.Config, err)
	}
	var c config
	if json.Unmarshal(raw, &c) != nil || c.PairingTokenFile == "" {
		return fmt.Errorf("%s exists and is not a private site's configuration; move it away first", p.Config)
	}
	return nil
}

// finish writes what the approved site needs to sign in.
func (p pairing) finish(out pairAnswer, ca []byte) error {
	// Approval can take days: check again that nothing else took the
	// directory or the file.
	if dir, err := trustedDir(filepath.Dir(p.Config)); err != nil {
		return err
	} else if dir != filepath.Dir(p.Config) {
		return fmt.Errorf("%s moved while pairing waited", filepath.Dir(p.Config))
	}
	if err := p.mayWrite(); err != nil {
		return err
	}
	if out.Node == "" || out.Certificate == "" || len(ca) == 0 {
		return errors.New("the control plane's answer has no certificate")
	}
	files := []struct {
		path    string
		content []byte
		mode    os.FileMode
	}{
		{p.file("pairing-token"), []byte(p.Token + "\n"), 0o600},
		{p.file("pairing-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca}), 0o644},
		{p.file("private-site.pem"), []byte(out.Certificate), 0o644},
	}
	for _, f := range files {
		if err := replaceFile(f.path, f.content, f.mode); err != nil {
			return err
		}
	}
	c := config{Control: strings.TrimRight(p.URL, "/"), CAFile: p.file("pairing-ca.pem"), Node: out.Node,
		CertFile: p.file("private-site.pem"), KeyFile: p.file("private-site.key"),
		PairingTokenFile: p.file("pairing-token"), PairingNode: p.Node, GuestRelay: ":8080",
		SiteKeyFile: "/etc/carrel/wg/site.pub"}
	raw, _ := json.MarshalIndent(c, "", "  ")
	if err := replaceFile(p.Config, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	slog.Info("paired", "node", out.Node, "expires", out.ExpiresAt, "config", p.Config)
	return nil
}

// renewPrivate renews a private site's certificate by sending its redeem
// again, over the agent's own client, which trusts the pinned CA only.
func (a *agent) renewPrivate(ctx context.Context) error {
	token, err := os.ReadFile(a.cfg.PairingTokenFile)
	if err != nil {
		return err
	}
	key, err := pairKey(a.cfg.KeyFile)
	if err != nil {
		return err
	}
	csr, err := redeemCSR(key)
	if err != nil {
		return err
	}
	// A listener that stops answering must not hold renewal forever.
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	code, out, _, err := postRedeem(ctx, a.client, a.cfg.Control, strings.TrimSpace(string(token)), csr, a.cfg.PairingNode)
	if err != nil {
		return err
	}
	if code != http.StatusOK || out.Certificate == "" {
		return fmt.Errorf("renewal refused (%d %s): %s", code, out.Error.Code, out.Error.Message)
	}
	if err := a.saveCertificate([]byte(out.Certificate), nil); err != nil {
		return err
	}
	if t, ok := a.client.Transport.(*http.Transport); ok {
		t.CloseIdleConnections()
	}
	return nil
}
