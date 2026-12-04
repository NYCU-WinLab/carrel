package netbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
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

// No body reaches the error, whatever its status or shape: an echo of the
// token can hide in any form and any field (#1243).
func TestNoBodyReachesTheError(t *testing.T) {
	auth := "Token 0123456789abcdefABCDEF0123456789abcdef01"
	b64 := base64.StdEncoding.EncodeToString([]byte(auth))
	for _, status := range []int{400, 404, 407, 409, 500, 502} {
		for _, body := range []string{`{"detail":"A device with this name already exists."}`, `{"` + b64 + `":["x"]}`, `<html>` + b64 + `</html>`, ``} {
			if got := errorDetail(status, []byte(body), nil); got != "(body withheld)" {
				t.Errorf("%d %s: %q", status, body, got)
			}
		}
	}
	if got := errorDetail(400, nil, io.ErrUnexpectedEOF); got != "(body incomplete)" {
		t.Error(got)
	}
}
