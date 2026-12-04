package netbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NYCU-WinLab/carrel/internal/value"
)

func TestOwnerMatchesByName(t *testing.T) {
	// A server that ignores ?name= returns whatever owners it has.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(value.D{"count": 1, "results": []value.D{{"id": 9, "name": "someone-else"}}})
	}))
	t.Cleanup(srv.Close)
	c := NewClient(context.Background(), srv.Client(), srv.URL, "", Marker{Value: "carrel"})
	failed := func() (err any) { defer func() { err = recover() }(); c.Prepare(); return nil }()
	if failed == nil || c.marker.owner != 0 {
		t.Fatal(failed, c.marker.owner)
	}
}

func TestAnEchoedTokenStaysOutOfTheError(t *testing.T) {
	// A server, or a proxy before it, that echoes the request's header (#1240).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`denied for "` + h + `", ` + strings.ToLower(h) + ` and {"token":"` + strings.Fields(h)[len(strings.Fields(h))-1] + `"}`))
	}))
	t.Cleanup(srv.Close)
	const token = "0123456789abcdefABCDEF0123456789abcdef01"
	for _, c := range []Config{
		{Token: "nbt_" + token},
		{Token: token},
		{Token: token + " "},
		{Token: "Token  " + token + " "},
		{Token: "Bearer nbt_" + token},
	} {
		client := NewClient(context.Background(), srv.Client(), srv.URL, c.Authorization(), Marker{Value: "carrel"})
		failed := func() (err any) {
			defer func() { err = recover() }()
			client.Do("GET", "status/", nil, nil)
			return nil
		}()
		text := Describe(failed)
		if !strings.Contains(text, "returned 400") || strings.Contains(strings.ToLower(text), strings.ToLower(token)[:16]) {
			t.Fatalf("%q: %s", c.Token, text)
		}
	}
}

func TestARefusalCarriesNoBody(t *testing.T) {
	// A refusal of the credentials is where an echo is likely, encoded or cut (#1240).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"detail":"` + r.Header.Get("Authorization")[:20] + `"}`))
	}))
	t.Cleanup(srv.Close)
	client := NewClient(context.Background(), srv.Client(), srv.URL, "Bearer nbt_abcdefgh.0123456789abcdef0123456789abcdef", Marker{Value: "carrel"})
	failed := func() (err any) {
		defer func() { err = recover() }()
		client.Do("GET", "status/", nil, nil)
		return nil
	}()
	if text := Describe(failed); text != "NetBox GET status/ returned 403: (body withheld)" {
		t.Fatal(text)
	}
}

func TestAV2TokenSecretAloneIsRedacted(t *testing.T) {
	if got := redact("invalid secret 0123456789ABCDEF0123456789abcdef", "Bearer nbt_abcdefgh.0123456789abcdef0123456789abcdef"); strings.Contains(got, "0123456789") {
		t.Fatal(got)
	}
}

func TestATokenOfOtherBytesWithholdsTheBody(t *testing.T) {
	if got := redact("bad request", "Token \xff\xfe0123456789abcdef"); got != "(body withheld)" {
		t.Fatal(got)
	}
}

// Only NetBox's own error text reaches the error: a proxy's echo of the
// token, encoded or cut short, never does (#1243).
func TestOnlyNetBoxErrorTextReachesTheError(t *testing.T) {
	auth := "Token 0123456789abcdefABCDEF0123456789abcdef01"
	token := strings.Fields(auth)[1]
	b64 := base64.StdEncoding.EncodeToString([]byte(auth))
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{400, `{"detail":"A device with this name already exists."}`, "detail: A device with this name already exists."},
		{400, `{"slug":["Enter a valid slug."],"name":["This field is required."]}`, "name: This field is required.; slug: Enter a valid slug."},
		{400, `[{"name":["This field is required."]},{}]`, "name: This field is required."},
		{409, `{"detail":"Conflict."}`, "detail: Conflict."},
		// A NetBox-shaped body that carries a token form, in any field.
		{400, `{"token":["` + b64 + `"]}`, "(body withheld)"},
		{400, `{"detail":"denied for ` + token[:12] + `"}`, "(body withheld)"},
		{400, `{"detail":"denied for Token ` + token + `"}`, "(body withheld)"},
		{400, `{"name":[{"nested":"` + token + `"}]}`, "(body withheld)"},
		{400, `{"Bad-Key":["x"]}`, "(body withheld)"},
		// A proxy's statuses and its own text.
		{407, `{"detail":"Proxy authentication required."}`, "(body withheld)"},
		{502, `<html>upstream said ` + b64 + `</html>`, "(body withheld)"},
		{500, `{"detail":"Server error."}`, "(body withheld)"},
		{400, `denied for "` + auth + `"`, "(body withheld)"},
		{400, ``, "(body withheld)"},
	} {
		got := errorDetail(c.status, []byte(c.body), nil, auth)
		if got != c.want {
			t.Errorf("%d %s: got %q, want %q", c.status, c.body, got, c.want)
		}
		if strings.Contains(strings.ToLower(got), strings.ToLower(token[:8])) {
			t.Errorf("%d %s: a part of the token got through: %q", c.status, c.body, got)
		}
	}
}
