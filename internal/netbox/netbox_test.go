package netbox

import (
	"context"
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
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("denied for " + r.Header.Get("Authorization") + " and nbt_secret_value_1234"))
	}))
	t.Cleanup(srv.Close)
	c := NewClient(context.Background(), srv.Client(), srv.URL, "Bearer nbt_secret_value_1234", Marker{Value: "carrel"})
	failed := func() (err any) { defer func() { err = recover() }(); c.Do("GET", "status/", nil, nil); return nil }()
	text := Describe(failed)
	if !strings.Contains(text, "returned 403") || strings.Contains(text, "nbt_secret") {
		t.Fatal(text)
	}
}
