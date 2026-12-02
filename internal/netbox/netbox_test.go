package netbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
