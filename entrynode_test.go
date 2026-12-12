package varnir

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// The entry-node vectors shared with the tenant gateway's test/entry-node.test.ts,
// the minigate and the TypeScript SDK: label = <char> x 64, positions in
// the order they are tried. If this port picked a different node from the
// tenant gateway, two writers of one shard would enter at different nodes and
// neither would commit.
func TestEntryNodeOrderMatchesTheSharedVectors(t *testing.T) {
	vectors := map[string][]int{"a": {2, 0, 1, 3}, "b": {3, 1, 2, 0}, "c": {0, 1, 3, 2}, "d": {1, 3, 2, 0}, "e": {0, 3, 1, 2}}
	nodes := []string{"node1", "node2", "node3", "node4"}
	for c, order := range vectors {
		got := EntryNodeOrder(nodes, strings.Repeat(c, 64))
		for i, pos := range order {
			if got[i] != nodes[pos] {
				t.Errorf("label %s: order = %v, want positions %v", c, got, order)
				break
			}
		}
	}
	// The label is lower-cased, so an upper-case tenant id picks the same node.
	if TenantEntryLabel(strings.Repeat("A", 64)) != strings.Repeat("a", 64) {
		t.Error("TenantEntryLabel must lower-case")
	}
	// Positions, not URLs: renaming the nodes does not change which position is first.
	renamed := []string{"https://x1", "https://x2", "https://x3", "https://x4"}
	if EntryNodeOrder(renamed, strings.Repeat("a", 64))[0] != "https://x3" {
		t.Error("rendezvous order must depend on positions, not URLs")
	}
}

// scriptedLedger answers POST / from replies (in order; the last repeats).
type scriptedLedger struct {
	srv   *httptest.Server
	mu    sync.Mutex
	calls int
}

func newScriptedLedger(t *testing.T, replies ...string) *scriptedLedger {
	t.Helper()
	s := &scriptedLedger{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		i := s.calls
		s.calls++
		s.mu.Unlock()
		if i >= len(replies) {
			i = len(replies) - 1
		}
		w.Write([]byte(replies[i]))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *scriptedLedger) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

const (
	replyBusy      = `{"$summary":{"commit":0,"errors":["Busy Locks"]}}`
	replyExists    = `{"$summary":{"commit":0,"errors":["Transaction Exists"]}}`
	replyOK        = `{"$umid":"u1","$summary":{"commit":1},"$streams":{"new":[],"updated":[]}}`
	replyContract  = `{"$summary":{"commit":0,"errors":["balance too low"]}}`
	streamTestSeed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func streamTransport(delays *[]time.Duration, nodes ...string) *Transport {
	tr := NewTransport(nodes...)
	tr.random = func() float64 { return 1 } // jitter at its top: 100% of the delay
	tr.sleep = func(ctx context.Context, d time.Duration) error {
		*delays = append(*delays, d)
		return nil
	}
	return tr
}

func testEnvelope() *al.Object {
	return al.NewObject().Set("$sigs", al.NewObject().Set("id", "sig")).Set("$tx", al.NewObject().Set("$entry", "transfer"))
}

func TestSubmitToStreamNodeEntersAtTheLabelsNodeAndRetriesLockRefusals(t *testing.T) {
	scripted := newScriptedLedger(t, replyBusy, replyBusy, replyOK)
	other := newScriptedLedger(t, replyOK)
	// Rendezvous order depends on position: pick the 2-node layout whose entry is `scripted`.
	var nodes []string
	for _, layout := range [][]string{{scripted.srv.URL, other.srv.URL}, {other.srv.URL, scripted.srv.URL}} {
		if EntryNodeOrder(layout, streamTestSeed)[0] == scripted.srv.URL {
			nodes = layout
		}
	}
	if nodes == nil {
		t.Fatal("no layout puts the scripted node first")
	}

	var delays []time.Duration
	res, err := streamTransport(&delays, "http://unused").SubmitToStreamNode(context.Background(), nodes, streamTestSeed, testEnvelope())
	if err != nil || res.UMID != "u1" {
		t.Fatalf("result = %+v, err = %v", res, err)
	}
	if scripted.count() != 3 || other.count() != 0 {
		t.Errorf("entry node got %d sends, other node %d; want 3 and 0 (a lock refusal is retried at the SAME node)", scripted.count(), other.count())
	}
	// 250 ms, then 500 ms, jitter at 100%.
	if len(delays) != 2 || delays[0] != 250*time.Millisecond || delays[1] != 500*time.Millisecond {
		t.Errorf("waits = %v, want [250ms 500ms]", delays)
	}
}

func TestSubmitToStreamNodeGivesUpAfterFourSendsAndNeverRetriesOtherRefusals(t *testing.T) {
	busy := newScriptedLedger(t, replyBusy)
	var delays []time.Duration
	_, err := streamTransport(&delays).SubmitToStreamNode(context.Background(), []string{busy.srv.URL}, streamTestSeed, testEnvelope())
	ve, ok := err.(*Error)
	if !ok || !strings.Contains(ve.Message, "Busy Locks") {
		t.Fatalf("err = %v, want the lock refusal as it is", err)
	}
	if busy.count() != 4 {
		t.Errorf("sends = %d, want 4 in all", busy.count())
	}

	refused := newScriptedLedger(t, replyContract)
	delays = nil
	_, err = streamTransport(&delays).SubmitToStreamNode(context.Background(), []string{refused.srv.URL}, streamTestSeed, testEnvelope())
	if code := codeOf(t, err); code != ErrInsufficientBalance {
		t.Fatalf("code = %s, want INSUFFICIENT_BALANCE", code)
	}
	if refused.count() != 1 || len(delays) != 0 {
		t.Errorf("a contract refusal was sent %d times with waits %v; want once, no waits", refused.count(), delays)
	}
}

// A refusal after a node failed to answer is never retried: the earlier node
// may have committed the transaction and only lost the reply.
func TestSubmitToStreamNodeDoesNotRetryALockRefusalAfterATransportFailure(t *testing.T) {
	busy := newScriptedLedger(t, replyBusy)
	var calls atomic.Int32
	dead := transportFailureServer(t, &calls)
	var nodes []string
	for _, layout := range [][]string{{dead, busy.srv.URL}, {busy.srv.URL, dead}} {
		if EntryNodeOrder(layout, streamTestSeed)[0] == dead {
			nodes = layout
		}
	}
	if nodes == nil {
		t.Fatal("no layout puts the dead node first")
	}
	var delays []time.Duration
	_, err := streamTransport(&delays).SubmitToStreamNode(context.Background(), nodes, streamTestSeed, testEnvelope())
	ve, ok := err.(*Error)
	if !ok || !ve.AfterTransportFailure {
		t.Fatalf("err = %v, want a refusal flagged AfterTransportFailure", err)
	}
	if busy.count() != 1 || len(delays) != 0 {
		t.Errorf("sent %d times, waits %v; want once, no waits", busy.count(), delays)
	}
}

// On a resend, "Transaction Exists" means the first send may have committed.
func TestTransactionExistsOnAResendIsAnUnknownOutcome(t *testing.T) {
	ledger := newScriptedLedger(t, replyBusy, replyExists)
	var delays []time.Duration
	_, err := streamTransport(&delays).SubmitToStreamNode(context.Background(), []string{ledger.srv.URL}, streamTestSeed, testEnvelope())
	ve, ok := err.(*Error)
	if !ok || !ve.AfterTransportFailure || !strings.Contains(ve.Message, "Transaction Exists") {
		t.Fatalf("err = %+v, want Transaction Exists flagged AfterTransportFailure", err)
	}

	// On the FIRST send it is just a refusal, not flagged.
	first := newScriptedLedger(t, replyExists)
	_, err = streamTransport(&delays).SubmitToStreamNode(context.Background(), []string{first.srv.URL}, streamTestSeed, testEnvelope())
	if ve, ok := err.(*Error); !ok || ve.AfterTransportFailure {
		t.Fatalf("err = %+v, want an unflagged refusal on the first send", err)
	}
}

func TestLockRetryWaitIsCancelledByTheContext(t *testing.T) {
	busy := newScriptedLedger(t, replyBusy)
	ctx, cancel := context.WithCancel(context.Background())
	tr := NewTransport(busy.srv.URL)
	tr.random = func() float64 { return 1 }
	tr.sleep = func(ctx context.Context, d time.Duration) error { cancel(); return ctx.Err() }
	_, err := tr.SubmitToStreamNode(ctx, []string{busy.srv.URL}, streamTestSeed, testEnvelope())
	if err != context.Canceled {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if busy.count() != 1 {
		t.Errorf("sends = %d, want 1", busy.count())
	}
}
