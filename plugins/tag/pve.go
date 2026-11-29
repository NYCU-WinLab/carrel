package tag

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config is where the plugin finds the PVE API. It comes from the
// environment, never from carrel's own config.
type Config struct {
	URL   string // CARREL_PVE_URL
	Token string // CARREL_PVE_TOKEN: USER@REALM!TOKENID=SECRET
	Node  string // CARREL_PVE_NODE: the node name PVE knows
	CA    string // CARREL_PVE_CA: the cluster CA, PEM
}

// ConfigFromEnv reads the 4 CARREL_PVE_* variables and fills the defaults.
func ConfigFromEnv() Config {
	c := Config{
		URL:   os.Getenv("CARREL_PVE_URL"),
		Token: os.Getenv("CARREL_PVE_TOKEN"),
		Node:  os.Getenv("CARREL_PVE_NODE"),
		CA:    os.Getenv("CARREL_PVE_CA"),
	}
	if c.URL == "" {
		c.URL = "https://localhost:8006"
	}
	if c.CA == "" {
		c.CA = "/etc/carrel/plugins/tag-ca.pem"
	}
	return c
}

// missing names the first setting a call cannot do without, or "".
func (c Config) missing() string {
	switch {
	case c.Token == "":
		return "CARREL_PVE_TOKEN is not set"
	case c.Node == "":
		return "CARREL_PVE_NODE is not set"
	}
	return ""
}

// pveError is an answer from PVE that is not 2xx: PVE received the request
// and refused it.
type pveError struct {
	Status  int
	Message string
}

func (e *pveError) Error() string { return fmt.Sprintf("PVE answered %d: %s", e.Status, e.Message) }

// pve calls the PVE HTTP API.
type pve struct {
	cfg    Config
	mu     sync.Mutex
	client *http.Client
}

// http builds the client on first use, so a missing CA file shows in Probe
// and not as a crash at start.
func (p *pve) http() (*http.Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client != nil {
		return p.client, nil
	}
	pem, err := os.ReadFile(p.cfg.CA)
	if err != nil {
		return nil, fmt.Errorf("cannot read the PVE CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no PEM certificate", p.cfg.CA)
	}
	p.client = &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}
	return p.client, nil
}

// do sends one request and decodes the "data" of the answer into out.
func (p *pve) do(ctx context.Context, method, path string, form url.Values, out any) error {
	client, err := p.http()
	if err != nil {
		return err
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(p.cfg.URL, "/")+"/api2/json"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+strings.TrimPrefix(p.cfg.Token, "PVEAPIToken="))
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(resp.Status)
		var e struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Message != "" {
			msg = e.Message
		}
		return &pveError{Status: resp.StatusCode, Message: msg}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, &struct {
		Data any `json:"data"`
	}{Data: out})
}

// guestConfig is what a guest's config says about its tags.
type guestConfig struct {
	Tags   string `json:"tags"`
	Digest string `json:"digest"`
}

func guestPath(node, kind string, vmid int) string {
	return "/nodes/" + url.PathEscape(node) + "/" + kind + "/" + strconv.Itoa(vmid) + "/config"
}

// config reads the guest's config. kind is PVE's: qemu or lxc.
func (p *pve) config(ctx context.Context, node, kind string, vmid int) (guestConfig, error) {
	var c guestConfig
	if err := p.do(ctx, http.MethodGet, guestPath(node, kind, vmid), nil, &c); err != nil {
		return c, err
	}
	if c.Digest == "" {
		return c, errors.New("PVE sent no digest with the config")
	}
	return c, nil
}

// setTags writes the tags in one synchronous PUT. digest is the one the GET
// gave: PVE refuses the write when the config changed since. No tags at all
// is a delete of the option.
func (p *pve) setTags(ctx context.Context, node, kind string, vmid int, tags []string, digest string) error {
	form := url.Values{"digest": {digest}}
	if len(tags) == 0 {
		form.Set("delete", "tags")
	} else {
		form.Set("tags", strings.Join(tags, ";"))
	}
	return p.do(ctx, http.MethodPut, guestPath(node, kind, vmid), form, nil)
}

// permissions reads the token's privileges on /vms.
func (p *pve) permissions(ctx context.Context) (map[string]int, error) {
	var all map[string]map[string]int
	if err := p.do(ctx, http.MethodGet, "/access/permissions?path=/vms", nil, &all); err != nil {
		return nil, err
	}
	return all["/vms"], nil
}
