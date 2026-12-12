package varnir

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The returned document is the agreed (double) form, not the first node's raw
// digits: 2^53+1 from node 1 and 2^53 from nodes 2-3 agree, and the number
// that comes back is 2^53.
func TestNodeReadReturnsAgreedDoubleNotRawDigits(t *testing.T) {
	id := strings.Repeat("9", 64)
	mk := func(n string) string {
		return `[{"_id":"` + id + `","_rev":"1-a","n":` + n + `},{"_id":"` + id + `:stream","_rev":"1-b","umid":"u"}]`
	}
	first := hostileNodes(t, mk("9007199254740993"), 1)
	rest := hostileNodes(t, mk("9007199254740992"), 2)
	got, err := ReadStreamsFromNodes(context.Background(), &http.Client{}, []string{first[0], rest[0], rest[1]}, []string{id}, 2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !got[id].OK {
		t.Fatalf("not agreed: %s", got[id].Reason)
	}
	if n, ok := got[id].Doc["n"].(float64); !ok || n != 9007199254740992 {
		t.Errorf("returned n = %#v, want float64 9007199254740992", got[id].Doc["n"])
	}
}
