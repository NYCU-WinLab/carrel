// Package netbox is a client for the NetBox REST API that marks every object
// it creates with an owner (NetBox 4.5+), lists only marked objects, and
// compares wanted fields with what NetBox holds. carrel's inventory sync
// (internal/carrel/netbox.go) drives it; a NetBox failure panics with Error.
package netbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/NYCU-WinLab/carrel/internal/value"
)

// Config is the "netbox" section of carrel's configuration.
type Config struct {
	URL       string
	Token     string
	TokenFile string
	Cluster   string
	VRF       string
	VMIDField string
	// DeviceField names the custom field of a NetBox device that holds the
	// Proxmox node name; empty matches the device name.
	DeviceField string
	Public      string
	// PublicTenant and PublicRole name the NetBox tenant and role of the IP
	// ranges that make up the public address pool (PLAN 6.12).
	PublicTenant string
	PublicRole   string
	// TunnelGroup names the NetBox tunnel group that holds the client VPN
	// tunnels (issue #184, phase 2); empty leaves WireGuard out of NetBox.
	TunnelGroup string
	// TenantGroup names the NetBox tenant group carrel's tenants join; empty
	// leaves them out of a group. A token scoped by the group's owner needs it.
	TenantGroup string
	// SubjectField names a text custom field of a NetBox tenant that holds
	// the tenant's Keycloak subject (`user:<sub>`, `winlab-projects/<name>`),
	// so NetBox permissions can match a signed-in member to their tenants.
	// Empty leaves it unset.
	SubjectField string
	Marker       Marker
}

// Marker is the ownership mark every created object carries: the `owner`
// field of NetBox 4.5+. Operators scope the token's permissions with it.
type Marker struct {
	Value string
	owner int
}

// Authorization is read for every pass so a rotated token needs no restart. The
// token reaches no log and no error text.
func (c Config) Authorization() string {
	token := c.Token
	if c.TokenFile != "" {
		data, err := os.ReadFile(c.TokenFile)
		if err != nil {
			panic(Error{Msg: "NetBox token file is unreadable"})
		}
		token = strings.TrimSpace(string(data))
	}
	switch {
	case strings.Contains(token, " "):
		return token
	case strings.HasPrefix(token, "nbt_"):
		return "Bearer " + token
	}
	return "Token " + token
}

// Error is a NetBox failure. Its message never holds the token.
type Error struct {
	Status int
	Msg    string
}

func (e Error) Error() string { return e.Msg }

// Describe gives a recovered panic value as text.
func Describe(err any) string {
	if e, ok := err.(error); ok {
		return e.Error()
	}
	return fmt.Sprint(err)
}

// Client talks to one NetBox. It is used by one pass at a time.
type Client struct {
	base, auth string
	http       *http.Client
	ctx        context.Context
	marker     Marker
	writes     int
}

// Do sends one request and decodes the answer; a DELETE of a missing object
// succeeds.
func (c *Client) Do(method, path string, query url.Values, body any) value.D {
	var data io.Reader
	if body != nil {
		data = bytes.NewReader(value.Encoded(body))
	}
	target := c.base + "/api/" + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(c.ctx, method, target, data)
	value.Must(err)
	req.Header.Set("Authorization", c.auth)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if method != "GET" {
		c.writes++
	}
	resp, err := c.http.Do(req)
	if err != nil {
		panic(Error{Msg: "NetBox request could not complete"})
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if method == "DELETE" && resp.StatusCode == 404 {
		return value.D{}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := errorDetail(resp.StatusCode, raw, readErr, c.auth)
		if len(detail) > 300 {
			detail = detail[:300]
		}
		panic(Error{Status: resp.StatusCode, Msg: fmt.Sprintf("NetBox %s %s returned %d: %s", method, path, resp.StatusCode, detail)})
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return value.D{}
	}
	var out value.D
	if json := decodeBytes(raw); json != nil {
		out = json
	} else {
		panic(Error{Msg: "NetBox returned an invalid response"})
	}
	return out
}

func decodeBytes(raw []byte) (d value.D) {
	defer func() {
		if recover() != nil {
			d = nil
		}
	}()
	return value.Decode(string(raw))
}

// List reads every page of a collection.
func (c *Client) List(path string, query url.Values) []value.D {
	out := []value.D{}
	for offset := 0; ; {
		q := url.Values{"limit": {"500"}, "offset": {strconv.Itoa(offset)}}
		for k, v := range query {
			q[k] = v
		}
		page := c.Do("GET", path, q, nil)
		results := value.Dicts(page["results"])
		out = append(out, results...)
		offset += len(results)
		if page["next"] == nil || len(results) == 0 {
			return out
		}
	}
}

// Create makes an object with the owner mark.
func (c *Client) Create(path string, want value.D) value.D {
	return c.Do("POST", path, nil, value.Merge(want, c.marker.fields()))
}

// Ensure makes have match want, creating the object when there is none. have
// always comes from the marked inventory.
func (c *Client) Ensure(path string, have, want value.D) value.D {
	want = value.Clone(want)
	if have == nil {
		return c.Create(path, want)
	}
	if !Same(want, have) {
		return c.Do("PATCH", fmt.Sprintf("%s%d/", path, value.Integer(have["id"])), nil, want)
	}
	return have
}

func (m Marker) fields() value.D { return value.D{"owner": value.D{"name": m.Value}} }

// Marked reports whether carrel created the object. A listing is filtered
// server side as well; this check keeps a foreign object out even when the
// server ignores a filter.
func (c *Client) Marked(o value.D) bool {
	return c.marker.owner != 0 && value.Integer(value.Obj(o["owner"])["id"]) == c.marker.owner
}

// MarkedList lists the marked objects of a collection.
func (c *Client) MarkedList(path string, extra url.Values) []value.D {
	q := url.Values{"owner_id": {strconv.Itoa(c.marker.owner)}}
	for k, v := range extra {
		q[k] = v
	}
	return value.Filter(c.List(path, q), c.Marked)
}

// Prepare resolves the owner. The NetBox operator creates it, since an owner
// needs a group. The name is compared here too: a server that ignored the
// filter must not hand carrel someone else's owner to prune.
func (c *Client) Prepare() {
	found := value.Find(c.List("users/owners/", url.Values{"name": {c.marker.Value}}), func(o value.D) bool { return o["name"] == c.marker.Value })
	if found == nil {
		panic(Error{Msg: "NetBox owner " + c.marker.Value + " does not exist; the NetBox operator creates it"})
	}
	c.marker.owner = value.Integer(found["id"])
}

// Same reports whether have already holds every field of want. Nested
// objects compare by id, choices by value.
func Same(want, have any) bool {
	switch w := want.(type) {
	case map[string]any:
		h, _ := have.(map[string]any)
		for k, v := range w {
			if !Same(v, h[k]) {
				return false
			}
		}
		return true
	case []any:
		h, _ := have.([]any)
		a, b := set(w), set(h)
		return strings.Join(a, "\x00") == strings.Join(b, "\x00")
	case float64:
		return w == value.Num(Scalar(have))
	}
	return fmt.Sprint(want) == fmt.Sprint(Scalar(have))
}

// Scalar gives a nested object as its id, a choice as its value.
func Scalar(v any) any {
	if m, ok := v.(map[string]any); ok {
		if id, ok := m["id"]; ok {
			return id
		}
		return m["value"]
	}
	return v
}

func set(xs []any) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		out = append(out, fmt.Sprint(x))
	}
	sort.Strings(out)
	return out
}

// NewClient makes a client for the NetBox at base. auth is the Authorization
// header (Config.Authorization).
func NewClient(ctx context.Context, h *http.Client, base, auth string, marker Marker) *Client {
	return &Client{base: base, auth: auth, http: h, ctx: ctx, marker: marker}
}

// Writes is the number of requests that changed something.
func (c *Client) Writes() int { return c.writes }

// errorDetail is the part of a failed response's body the error carries; the
// error reaches the audit log, so no form of the token may (#1240). A refusal
// of the credentials (401, 403) is where a server or proxy echoes them, and
// its body says nothing the status does not: it carries none. A body cut
// short may hold a token too short to recognise: it carries none either.
func errorDetail(status int, raw []byte, readErr error, auth string) string {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return "(body withheld)"
	}
	if readErr != nil {
		return "(body incomplete)"
	}
	// NetBox answers a request it refuses with 400, 404 or 409 and a JSON
	// body of its own; a proxy or gateway answers with 407 or 5xx and its
	// own text, which may echo the token encoded or cut short (#1243).
	if status != http.StatusBadRequest && status != http.StatusNotFound && status != http.StatusConflict {
		return "(body withheld)"
	}
	text, ok := netboxErrors(raw)
	if !ok {
		return "(body withheld)"
	}
	return redact(text, auth)
}

// netboxField is a field name in a NetBox error body.
var netboxField = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,63}$`)

// tokenLike says whether s holds a run that could be a token or part of one, plain, hex or
// base64: 8 or more letters, digits and token punctuation, with both a
// letter and a digit. NetBox's own messages are words.
var tokenRun = regexp.MustCompile(`[A-Za-z0-9+/=_.-]{8,}`)

func tokenLike(s string) bool {
	for _, run := range tokenRun.FindAllString(s, -1) {
		if strings.ContainsAny(run, "0123456789") && strings.IndexFunc(run, func(r rune) bool { return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' }) >= 0 {
			return true
		}
	}
	return false
}

// netboxErrors keeps only NetBox's own error text: a "detail" message, or
// field errors as {"field": ["message", ...]}, for one object or a list of
// them (a bulk request). Any other shape, and any message with a token-like
// run, withholds the whole body.
func netboxErrors(raw []byte) (string, bool) {
	var body any
	if json.Unmarshal(bytes.TrimSpace(raw), &body) != nil {
		return "", false
	}
	objects := []any{body}
	if list, ok := body.([]any); ok {
		objects = list
	}
	var out []string
	for _, o := range objects {
		fields, ok := o.(map[string]any)
		if !ok {
			return "", false
		}
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !netboxField.MatchString(k) {
				return "", false
			}
			var messages []any
			switch v := fields[k].(type) {
			case string:
				if k != "detail" {
					return "", false
				}
				messages = []any{v}
			case []any:
				messages = v
			default:
				return "", false
			}
			for _, m := range messages {
				text, ok := m.(string)
				if !ok || tokenLike(text) {
					return "", false
				}
				out = append(out, k+": "+text)
			}
		}
	}
	if len(out) == 0 {
		return "", false
	}
	return strings.Join(out, "; "), true
}

// redact removes every part of the Authorization value from body, and each
// half of a NetBox v2 token (nbt_<key>.<secret>), in any case and whatever
// spaces the configured value carries, since HTTP trims and folds the header.
func redact(body, auth string) string {
	parts := strings.Fields(auth)
	for _, p := range strings.Fields(auth) {
		parts = append(parts, strings.Split(p, ".")...)
	}
	for _, part := range parts {
		if len(part) < 8 {
			continue
		}
		// A part that is not valid UTF-8 makes no pattern, and the
		// compile error would quote it: the body goes instead.
		re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(part))
		if err != nil {
			return "(body withheld)"
		}
		body = re.ReplaceAllLiteralString(body, "[redacted]")
	}
	return body
}
