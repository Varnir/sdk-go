package varnir

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A body inside the 8 MB cap must not cost far more than 8 MB to parse
// (spec "Hostile replies", rule 8). Heap is sampled while four nodes send the
// same body at once; without the value budget "1,1,..." grows to hundreds of MB.
func TestNodeReadParsedSizeBudget(t *testing.T) {
	const mb = 1024 * 1024
	id := strings.Repeat("5", 64)
	reply := func(filler string) string {
		return fmt.Sprintf(`[{"_id":"%s","_rev":"3-aa","n":%s},{"_id":"%s:stream","_rev":"1-m","umid":"u"}]`, id, filler, id)
	}
	var keys strings.Builder
	for i := 0; i < 600_000; i++ {
		fmt.Fprintf(&keys, `"%d":1,`, i)
	}
	shapes := []struct{ name, filler string }{
		{"numbers", "[" + strings.Repeat("1,", 4*mb-1000) + "1]"},
		{"empty arrays", "[" + strings.Repeat("[],", 2_700_000) + "[]]"},
		{"tiny keys", "{" + keys.String() + `"z":1}`},
	}
	for _, sh := range shapes {
		text := reply(sh.filler)
		if len(text) > maxNodeReadBody || len(text) < 3*mb {
			t.Fatalf("%s: body is %d bytes, want 3 MB..8 MB", sh.name, len(text))
		}
		nodes := hostileNodes(t, text, 4)
		runtime.GC()
		var base runtime.MemStats
		runtime.ReadMemStats(&base)
		var peak atomic.Uint64
		var stop atomic.Bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			var m runtime.MemStats
			for !stop.Load() {
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak.Load() {
					peak.Store(m.HeapAlloc)
				}
				time.Sleep(2 * time.Millisecond)
			}
		}()
		got, err := ReadStreamsFromNodes(context.Background(), &http.Client{}, nodes, []string{id}, 2, 30*time.Second)
		stop.Store(true)
		<-done
		if err != nil {
			t.Fatal(err)
		}
		if got[id].OK || !strings.Contains(got[id].Reason, "more than 1000000 values") {
			t.Errorf("%s: ok=%v reason=%q", sh.name, got[id].OK, got[id].Reason)
		}
		used := int64(peak.Load()) - int64(base.HeapAlloc)
		t.Logf("%s: %d MB body, peak heap +%d MB", sh.name, len(text)/mb, used/mb)
		// Four nodes, each at most the budget's tree (~100 MB) plus its body copies.
		if limit := int64(4 * (100*mb + 2*len(text))); used > limit {
			t.Errorf("%s: peak heap +%d MB exceeds %d MB", sh.name, used/mb, limit/mb)
		}
	}
}

func TestNodeReadHonestLargeStateStillAgreed(t *testing.T) {
	id := strings.Repeat("5", 64)
	text := fmt.Sprintf(`[{"_id":"%s","_rev":"3-aa","n":[%s1]},{"_id":"%s:stream","_rev":"1-m","umid":"u"}]`, id, strings.Repeat("1,", 200_000), id)
	nodes := hostileNodes(t, text, 4)
	got, err := ReadStreamsFromNodes(context.Background(), &http.Client{}, nodes, []string{id}, 2, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !got[id].OK {
		t.Errorf("honest 200000-value state not agreed: %s", got[id].Reason)
	}
}
