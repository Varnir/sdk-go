package varnir

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func hostileNodes(t *testing.T, text string, n int) []string {
	t.Helper()
	nodes := make([]string, n)
	for i := range nodes {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(text))
		}))
		t.Cleanup(srv.Close)
		nodes[i] = srv.URL
	}
	return nodes
}

func stateEl(id, extra string) string {
	return fmt.Sprintf(`{"_id":"%s","_rev":"1-a","n":%s},{"_id":"%s:stream","_rev":"1-b","umid":"u"}`, id, extra, id)
}

// A number float64 cannot carry costs only the id it sits in; a sibling id in
// the same reply is still answered (the reference parses the reply whole).
func TestNodeReadOverflowSilencesOnlyItsOwnId(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	nodes := hostileNodes(t, "["+stateEl(a, "1e999")+","+stateEl(b, "7")+"]", 3)
	got, err := ReadStreamsFromNodes(context.Background(), &http.Client{}, nodes, []string{a, b}, 2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got[a].OK {
		t.Errorf("id with 1e999 was accepted")
	}
	if !got[b].OK {
		t.Errorf("sibling id was lost: %s", got[b].Reason)
	}
}

func deepArrays(depth int) string {
	return strings.Repeat("[", depth) + strings.Repeat("]", depth)
}

// Depth counts from the [_rev, umid, state] array: state is level 1, so a
// value nested 511 levels inside it sits at 512 (accepted) and 512 at 513.
func TestNodeReadDepthLimit512(t *testing.T) {
	id := strings.Repeat("c", 64)
	for _, tc := range []struct {
		inner int
		ok    bool
	}{{511, true}, {512, false}} {
		text := fmt.Sprintf(`[{"_id":"%s","_rev":"1-a","deep":%s},{"_id":"%s:stream","_rev":"1-b","umid":"u"}]`, id, deepArrays(tc.inner), id)
		nodes := hostileNodes(t, text, 3)
		got, err := ReadStreamsFromNodes(context.Background(), &http.Client{}, nodes, []string{id}, 2, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if got[id].OK != tc.ok {
			t.Errorf("nesting %d: ok = %v, want %v (%s)", tc.inner, got[id].OK, tc.ok, got[id].Reason)
		}
	}
}
