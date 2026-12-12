package varnir

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func surrogateReply(id, escape string) string {
	return `[{"_id":"` + id + `","_rev":"1-a","s":"` + escape + `"},{"_id":"` + id + `:stream","_rev":"1-b","umid":"u"}]`
}

// encoding/json folds every lone surrogate into U+FFFD, so \ud800 and \ud801
// would agree. Fails if parseNodeJSON is replaced by the standard decoder.
func TestNodeReadLoneSurrogatesStayDistinct(t *testing.T) {
	id := strings.Repeat("d", 64)
	a := hostileNodes(t, surrogateReply(id, `\ud800`), 2)
	b := hostileNodes(t, surrogateReply(id, `\ud801`), 1)
	got, err := ReadStreamsFromNodes(context.Background(), &http.Client{}, []string{a[0], a[1], b[0]}, []string{id}, 2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !got[id].OK {
		t.Fatalf("two nodes with the same lone surrogate must agree: %s", got[id].Reason)
	}
	// One node on each surrogate, the third silent: no quorum.
	dead := "http://127.0.0.1:1"
	got, err = ReadStreamsFromNodes(context.Background(), &http.Client{}, []string{a[0], b[0], dead}, []string{id}, 2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got[id].OK {
		t.Fatal("\\ud800 and \\ud801 must not agree")
	}
	// Hex case in the escape does not matter; a real pair is one code point.
	if v, _ := parseNodeJSON([]byte(`"😀"`)); v != "😀" {
		t.Errorf("surrogate pair = %q", v)
	}
	if s, _ := CanonicalJSONSorted("\xed\xa0\x80"); s != `"\ud800"` {
		t.Errorf("lone surrogate canonicalised as %s", s)
	}
}

// Non-JSON literals and trailing text silence the whole reply; duplicate keys
// keep the last; -0 is 0; 2^53+1 is 2^53.
func TestParseNodeJSONStrictAndLastWins(t *testing.T) {
	for _, bad := range []string{`[NaN]`, `[Infinity]`, `[-Infinity]`, `[+1]`, `[.5]`, `[1.]`, `[01]`, `[1,]`, `[1`, `[] x`, `[]]`, `["a\x"]`, "[\"a\nb\"]", `{"a":1,}`, ``} {
		if _, err := parseNodeJSON([]byte(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	v, err := parseNodeJSON([]byte(`{"n":1,"n":2}`))
	if err != nil || v.(map[string]any)["n"].(json.Number) != "2" {
		t.Errorf("duplicate key: %v %v", v, err)
	}
	if s, _ := CanonicalJSONSorted(mustFloat(t, "-0")); s != "0" {
		t.Errorf("-0 canonicalised as %s", s)
	}
	if mustFloat(t, "9007199254740993") != mustFloat(t, "9007199254740992") {
		t.Error("2^53+1 and 2^53 differ")
	}
}

func mustFloat(t *testing.T, s string) float64 {
	t.Helper()
	v, err := numbersToFloat(json.Number(s), 1)
	if err != nil {
		t.Fatal(err)
	}
	return v.(float64)
}

// No unbounded recursion: 100 000 nested levels is no answer, not a crash.
func TestNodeReadHundredThousandLevelsIsNoAnswer(t *testing.T) {
	id := strings.Repeat("f", 64)
	text := `[{"_id":"` + id + `","_rev":"1-a","d":` + deepArrays(100000) + `},{"_id":"` + id + `:stream","_rev":"1-b","umid":"u"}]`
	got, err := ReadStreamsFromNodes(context.Background(), &http.Client{}, hostileNodes(t, text, 3), []string{id}, 2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got[id].OK {
		t.Error("100000 levels was accepted")
	}
}

// A body past 8 MB is no answer (spec rule 2).
func TestNodeReadBodyCap(t *testing.T) {
	big := `["` + strings.Repeat("a", maxNodeReadBody) + `"]`
	_, reason := askNode(context.Background(), &http.Client{}, hostileNodes(t, big, 1)[0], []byte(`{}`), 10*time.Second)
	if !strings.Contains(reason, "larger than") {
		t.Errorf("reason = %q, want over-cap", reason)
	}
	// An endless body with a long deadline: the cap, not the deadline, ends it.
	endless := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat(" ", 65536))
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer endless.Close()
	start := time.Now()
	_, reason = askNode(context.Background(), &http.Client{}, endless.URL, []byte(`{}`), 60*time.Second)
	if !strings.Contains(reason, "larger than") || time.Since(start) > 20*time.Second {
		t.Errorf("endless body: reason %q after %v, want the cap to end it", reason, time.Since(start))
	}
	if _, reason = askNode(context.Background(), &http.Client{}, hostileNodes(t, `[]`, 1)[0], []byte(`{}`), 5*time.Second); reason != "" {
		t.Errorf("small reply refused: %q", reason)
	}
}

// Spec rule 2: a node streaming bytes forever is cut off at the deadline, the
// connection is closed (the server's write fails), and 50 back-to-back reads
// leave no goroutines or heap behind.
func TestNodeReadEndlessBodyIsTornDown(t *testing.T) {
	var open, closed atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		open.Add(1)
		defer closed.Add(1)
		w.WriteHeader(200)
		w.Write([]byte("["))
		chunk := []byte(strings.Repeat(" ", 4096))
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(time.Millisecond):
			}
		}
	}))
	defer srv.Close()
	id := strings.Repeat("e", 64)
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	httpc := &http.Client{Transport: tr}
	runtime.GC()
	before := runtime.NumGoroutine()
	var mem0, mem1 runtime.MemStats
	runtime.ReadMemStats(&mem0)
	const reads = 50
	for i := 0; i < reads; i++ {
		start := time.Now()
		got, err := ReadStreamsFromNodes(context.Background(), httpc, []string{srv.URL, srv.URL}, []string{id}, 2, 40*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		if got[id].OK {
			t.Fatal("endless body produced an answer")
		}
		if d := time.Since(start); d > 400*time.Millisecond {
			t.Fatalf("read %d took %v, deadline was 40ms", i, d)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for closed.Load() < open.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if open.Load() != 2*reads || closed.Load() != open.Load() {
		t.Errorf("server saw %d requests, %d finished: connections not closed at the deadline", open.Load(), closed.Load())
	}
	tr.CloseIdleConnections()
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	runtime.ReadMemStats(&mem1)
	if after := runtime.NumGoroutine(); after > before+10 {
		t.Errorf("goroutines grew %d -> %d over %d reads", before, after, reads)
	}
	if grew := int64(mem1.HeapAlloc) - int64(mem0.HeapAlloc); grew > 32<<20 {
		t.Errorf("heap grew by %d bytes over %d reads", grew, reads)
	}
}
