package carrel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// keycloakSub resolves a portal username to the Keycloak subject (the user's
// id). It fails closed: not configured, any HTTP failure, no user and several
// users are all errors, and it never guesses a sub. The secret is read per
// call and never logged or put in an error.

const (
	keycloakTimeout = 5 * time.Second
	keycloakMaxBody = 1 << 20
)

func (e *Execution) keycloakSub(username string) (string, error) {
	c := e.P.Config
	if c.KeycloakURL == "" || c.KeycloakRealm == "" || c.KeycloakClientID == "" || c.KeycloakClientSecretFile == "" {
		return "", errors.New("keycloak lookup is not configured")
	}
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" {
		return "", errors.New("keycloak lookup needs a username")
	}
	secret, err := os.ReadFile(c.KeycloakClientSecretFile)
	if err != nil || strings.TrimSpace(string(secret)) == "" {
		return "", errors.New("keycloak client secret is unreadable")
	}
	ctx, cancel := context.WithTimeout(e.Ctx, keycloakTimeout)
	defer cancel()
	// A redirect is never followed: it would carry the credential elsewhere.
	client := &http.Client{Timeout: keycloakTimeout, Transport: e.P.HTTP.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := strings.TrimRight(c.KeycloakURL, "/") + "/realms/" + url.PathEscape(c.KeycloakRealm)

	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.KeycloakClientID}, "client_secret": {strings.TrimSpace(string(secret))}}
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("keycloak token request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := keycloakJSON(client, req, &token); err != nil {
		return "", fmt.Errorf("keycloak token: %w", err)
	}
	if token.AccessToken == "" {
		return "", errors.New("keycloak token: empty access token")
	}

	adminURL := strings.TrimRight(c.KeycloakURL, "/") + "/admin/realms/" + url.PathEscape(c.KeycloakRealm) + "/users?exact=true&username=" + url.QueryEscape(username)
	req, err = http.NewRequestWithContext(ctx, "GET", adminURL, nil)
	if err != nil {
		return "", errors.New("keycloak user request failed")
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	var users []struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	}
	if err := keycloakJSON(client, req, &users); err != nil {
		return "", fmt.Errorf("keycloak users: %w", err)
	}
	// Keycloak stores usernames in lower case and honours exact=true. Any
	// other shape is refused: every row for the name counts, and the one id
	// must be set.
	var hits []string
	for _, u := range users {
		if u.Username == username {
			hits = append(hits, u.ID)
		}
	}
	switch len(hits) {
	case 1:
		if hits[0] == "" {
			return "", fmt.Errorf("keycloak user %q has no id", username)
		}
		return hits[0], nil
	case 0:
		return "", fmt.Errorf("keycloak has no user %q", username)
	}
	return "", fmt.Errorf("keycloak has %d users named %q", len(hits), username)
}

func keycloakJSON(client *http.Client, req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		// Keycloak's own 404 carries a JSON error; a proxy's does not.
		var e struct {
			Error *string `json:"error"`
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if json.Unmarshal(body, &e) == nil && e.Error != nil {
			return keycloakGone{}
		}
	}
	if resp.StatusCode != http.StatusOK {
		return keycloakStatusError(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, keycloakMaxBody+1))
	if err != nil {
		return errors.New("read failed")
	}
	if len(body) > keycloakMaxBody {
		return errors.New("response too large")
	}
	if err := json.Unmarshal(body, out); err != nil {
		return errors.New("bad response")
	}
	return nil
}

// keycloakStatusError is a non-200 answer from Keycloak.
type keycloakStatusError int

func (s keycloakStatusError) Error() string { return fmt.Sprintf("status %d", int(s)) }

// keycloakGone is a 404 that Keycloak itself answered.
type keycloakGone struct{}

func (keycloakGone) Error() string { return "status 404" }

// MemberState is what Keycloak says about a member's account.
type MemberState int

const (
	// MemberUnknown means Keycloak could not answer: not configured,
	// unreachable, or the client lacks rights. It is never "disabled".
	MemberUnknown MemberState = iota
	MemberEnabled
	MemberDisabled
)

// KeycloakMember is the result of keycloakMember. Groups are group paths and
// are set only when State is MemberEnabled or MemberDisabled for a found user.
type KeycloakMember struct {
	State  MemberState
	Groups []string
}

// keycloakAdmin is a signed-in client of the realm's admin API: get reads
// one URL under it into out. Its errors never carry the secret or token.
type keycloakAdmin struct {
	get func(path string, out any) error
	// roles are the client's realm-management roles, read from its token.
	roles []string
}

// fullView fails unless the client may view every user and group. With
// fine-grained permissions instead, Keycloak leaves out of a user's group
// list the groups the client may not view, and a partial list would look
// like an alumnus (#1229). The roles come from the token Keycloak issued.
func (admin keycloakAdmin) fullView() error {
	for _, r := range admin.roles {
		if r == "view-users" || r == "manage-users" || r == "realm-admin" {
			return nil
		}
	}
	return errors.New("the keycloak client has no view-users role in realm-management, so a user's group list may be partial")
}

// tokenRoles reads the realm-management client roles from an access token.
// The token came from Keycloak over TLS, so its signature is not checked.
func tokenRoles(token string) []string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims struct {
		ResourceAccess map[string]struct {
			Roles []string `json:"roles"`
		} `json:"resource_access"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return nil
	}
	return claims.ResourceAccess["realm-management"].Roles
}

// keycloakAdminClient signs in with the client credentials. It fails when
// the lookup is not configured or Keycloak gives no token.
func (e *Execution) keycloakAdminClient(ctx context.Context) (keycloakAdmin, error) {
	c := e.P.Config
	if c.KeycloakURL == "" || c.KeycloakRealm == "" || c.KeycloakClientID == "" || c.KeycloakClientSecretFile == "" {
		return keycloakAdmin{}, errors.New("keycloak lookup is not configured")
	}
	secret, err := os.ReadFile(c.KeycloakClientSecretFile)
	if err != nil || strings.TrimSpace(string(secret)) == "" {
		return keycloakAdmin{}, errors.New("keycloak client secret is unreadable")
	}
	client := &http.Client{Timeout: keycloakTimeout, Transport: e.P.HTTP.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	root := strings.TrimRight(c.KeycloakURL, "/")
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.KeycloakClientID}, "client_secret": {strings.TrimSpace(string(secret))}}
	req, err := http.NewRequestWithContext(ctx, "POST", root+"/realms/"+url.PathEscape(c.KeycloakRealm)+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return keycloakAdmin{}, errors.New("keycloak token request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := keycloakJSON(client, req, &token); err != nil {
		return keycloakAdmin{}, fmt.Errorf("keycloak token: %w", err)
	}
	if token.AccessToken == "" {
		return keycloakAdmin{}, errors.New("keycloak token: empty access token")
	}
	admin := root + "/admin/realms/" + url.PathEscape(c.KeycloakRealm)
	return keycloakAdmin{roles: tokenRoles(token.AccessToken), get: func(path string, out any) error {
		req, err := http.NewRequestWithContext(ctx, "GET", admin+path, nil)
		if err != nil {
			return errors.New("request failed")
		}
		req.Header.Set("Authorization", "Bearer "+token.AccessToken)
		return keycloakJSON(client, req, out)
	}}, nil
}

func notFound(err error) bool {
	return errors.As(err, new(keycloakGone))
}

// confirmAdminRoute checks that the admin API answers at all, so a 404 is
// Keycloak's and not a proxy's that does not forward the route (#1228
// review): a 404 counts as "gone" only when this succeeds.
func (k keycloakAdmin) confirmAdminRoute() error {
	var n int
	if err := k.get("/users/count", &n); err != nil {
		return fmt.Errorf("keycloak admin route: %w", err)
	}
	return nil
}

// keycloakMember looks up the enabled flag and group paths of the user with
// the given Keycloak subject. A 404 for the user means it is gone and counts
// as disabled. Any other failure, an answer without the enabled flag, or a
// 404 for the groups of a user just found is MemberUnknown with an error, so
// a caller never treats an outage as a disabled account (#1227).
func (e *Execution) keycloakMember(sub string) (KeycloakMember, error) {
	ctx, cancel := context.WithTimeout(e.Ctx, keycloakTimeout)
	defer cancel()
	admin, err := e.keycloakAdminClient(ctx)
	if err != nil {
		return KeycloakMember{State: MemberUnknown}, err
	}
	return admin.member(sub)
}

func (k keycloakAdmin) member(sub string) (KeycloakMember, error) {
	unknown := func(err error) (KeycloakMember, error) { return KeycloakMember{State: MemberUnknown}, err }
	sub = strings.TrimSpace(sub)
	if sub == "" {
		return unknown(errors.New("keycloak lookup needs a subject"))
	}
	userPath := "/users/" + url.PathEscape(sub)
	var user struct {
		ID      string `json:"id"`
		Enabled *bool  `json:"enabled"`
	}
	if err := k.get(userPath, &user); err != nil {
		if notFound(err) {
			if err := k.confirmAdminRoute(); err != nil {
				return unknown(err)
			}
			return KeycloakMember{State: MemberDisabled}, nil
		}
		return unknown(fmt.Errorf("keycloak user: %w", err))
	}
	if user.ID != sub {
		return unknown(errors.New("keycloak user: unexpected id"))
	}
	if user.Enabled == nil {
		return unknown(errors.New("keycloak user: no enabled flag"))
	}
	// A pointer: JSON null is no answer, not "in no group".
	var groups *[]struct {
		Path *string `json:"path"`
	}
	if err := k.get(userPath+"/groups", &groups); err != nil {
		return unknown(fmt.Errorf("keycloak groups: %w", err))
	}
	// Empty too: Keycloak leaves out the groups the client may not view, so
	// an enabled account in no group at all is more likely a narrow role
	// than a member who left (#1228 review).
	if groups == nil || (len(*groups) == 0 && *user.Enabled) {
		return unknown(errors.New("keycloak groups: no list"))
	}
	m := KeycloakMember{State: MemberDisabled}
	if *user.Enabled {
		m.State = MemberEnabled
	}
	for _, g := range *groups {
		if g.Path == nil || *g.Path == "" {
			return unknown(errors.New("keycloak groups: a group with no path"))
		}
		m.Groups = append(m.Groups, *g.Path)
	}
	return m, nil
}

// keycloakProjectMax bounds the members read for one project group.
const keycloakProjectMax = 100

// keycloakProject looks up a project group by its path and returns each
// member's account, as keycloakMember would. found is false when the group
// is gone (404). A group of more than keycloakProjectMax members is an
// error, so a truncated list never ends a project.
func (e *Execution) keycloakProject(path string) (found bool, members []KeycloakMember, err error) {
	ctx, cancel := context.WithTimeout(e.Ctx, 4*keycloakTimeout)
	defer cancel()
	admin, err := e.keycloakAdminClient(ctx)
	if err != nil {
		return false, nil, err
	}
	return admin.project(path)
}

func (admin keycloakAdmin) project(path string) (found bool, members []KeycloakMember, err error) {
	var group struct {
		ID   string `json:"id"`
		Path string `json:"path"`
	}
	escaped := []string{}
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		escaped = append(escaped, url.PathEscape(part))
	}
	if err := admin.get("/group-by-path/"+strings.Join(escaped, "/"), &group); err != nil {
		if notFound(err) {
			// Gone only if its parent answers: a proxy that does not
			// forward group-by-path must not end every project.
			if len(escaped) > 1 {
				var parent struct {
					ID string `json:"id"`
				}
				if err := admin.get("/group-by-path/"+strings.Join(escaped[:len(escaped)-1], "/"), &parent); err != nil || parent.ID == "" {
					return false, nil, errors.New("keycloak group: its parent does not answer either")
				}
			} else if err := admin.confirmAdminRoute(); err != nil {
				return false, nil, err
			}
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("keycloak group: %w", err)
	}
	if group.ID == "" || strings.Trim(group.Path, "/") != strings.Trim(path, "/") {
		return false, nil, errors.New("keycloak group: unexpected group")
	}
	var list *[]struct {
		ID string `json:"id"`
	}
	if err := admin.get(fmt.Sprintf("/groups/%s/members?first=0&max=%d&briefRepresentation=true", url.PathEscape(group.ID), keycloakProjectMax+1), &list); err != nil {
		return false, nil, fmt.Errorf("keycloak group members: %w", err)
	}
	// Empty is no answer either, as for a user's groups: a project group
	// with no members at all is left to an admin.
	if list == nil || len(*list) == 0 {
		return false, nil, errors.New("keycloak group members: no list")
	}
	users := *list
	if len(users) > keycloakProjectMax {
		return false, nil, errors.New("keycloak group members: too many to check")
	}
	for _, u := range users {
		m, err := admin.member(u.ID)
		if err != nil || m.State == MemberUnknown {
			return false, nil, fmt.Errorf("keycloak group member: %w", err)
		}
		members = append(members, m)
	}
	return true, members, nil
}
