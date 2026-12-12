package varnir

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Send() routes by settlement mode: it settles on the ledger (no L1 gas) when
// `to` is a Varnir identity, or an address of a Varnir wallet the ledger can
// still credit; otherwise it takes (or, under SettlementL1, always takes) the
// pre-existing L1 withdrawal path.
//
// Ported from the TS reference's test/send-routing.test.ts
// - these are the same 8 cases (case 7 and case 8 each split into their
// 'auto'/'ledger' sub-cases, as separate Go tests), plus two gateway-failover
// tests the controller notes call for directly on Transport.GetChecked.
//
// One deliberate deviation, matching the reference's own: the L1 path's POST
// carries $entry "sign" - the contract's own vote() rewrites it to "presign"
// server-side - so these assert "sign", the value this client actually sends.

var sendRoutingRecipientIdentity = strings.Repeat("f", 64)

// routeStub is a single httptest server that answers both the wallet-lookup
// GET and the ledger POST, the way this SDK's other tests stub HTTP - real
// httptest.Server, not a fake RoundTripper - because send()'s routing needs a
// genuine HTTP status on the lookup, and GetChecked reads status.
type routeStub struct {
	t *testing.T

	mu sync.Mutex

	// lookupStatus/lookupBody answer every GET .../wallets/by-address/...
	// request, unless lookupHijack is set, in which case the connection is
	// closed mid-response to simulate a real network failure rather than an
	// HTTP answer.
	lookupStatus int
	lookupBody   string
	lookupHijack bool
	lookupCalls  int

	// postResponder decides each ledger POST's $summary, keyed by 1-based
	// call index - nil means "always commit". sent captures every posted
	// envelope's $tx in order.
	postResponder func(tx map[string]any, callIndex int) (commit int, errs []string)
	sent          []map[string]any
}

func newRouteStub(t *testing.T) *routeStub {
	t.Helper()
	// The common case when a test does not care about the lookup: a 404,
	// "not a Varnir address" - the gateway's real 404 body (see the port
	// brief's controller notes).
	return &routeStub{t: t, lookupStatus: http.StatusNotFound, lookupBody: `{"status":404,"error":"not found"}`}
}

func (s *routeStub) start() *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/wallets/by-address/") {
			s.mu.Lock()
			s.lookupCalls++
			hijack := s.lookupHijack
			status := s.lookupStatus
			body := s.lookupBody
			s.mu.Unlock()

			if hijack {
				hj, ok := w.(http.Hijacker)
				if !ok {
					s.t.Fatal("test server does not support hijacking")
				}
				conn, _, err := hj.Hijack()
				if err != nil {
					s.t.Fatalf("hijack: %v", err)
				}
				conn.Close() // an abrupt close - a real network failure, not an HTTP answer
				return
			}
			w.WriteHeader(status)
			w.Write([]byte(body))
			return
		}

		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			var envelope map[string]any
			_ = json.Unmarshal(raw, &envelope)

			s.mu.Lock()
			s.sent = append(s.sent, envelope)
			idx := len(s.sent)
			responder := s.postResponder
			s.mu.Unlock()

			commit, errs := 1, []string(nil)
			if responder != nil {
				tx, _ := envelope["$tx"].(map[string]any)
				commit, errs = responder(tx, idx)
			}
			resp := map[string]any{
				"$umid":    fmt.Sprintf("umid-%d", idx),
				"$summary": map[string]any{"commit": commit, "errors": errs},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}

		// Benign empty answer for the advisory /orders read (assertWithinAvailable)
		// and anything else these tests do not care about.
		w.Write([]byte(`[]`))
	}))
	return srv
}

// sentTx returns the $tx object of the i-th posted envelope (0-indexed).
func (s *routeStub) sentTx(i int) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i >= len(s.sent) {
		s.t.Fatalf("expected at least %d posted transaction(s), got %d", i+1, len(s.sent))
	}
	tx, _ := s.sent[i]["$tx"].(map[string]any)
	return tx
}

func (s *routeStub) sentCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sent)
}

func (s *routeStub) lookupCallCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookupCalls
}

func nested(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		asMap, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = asMap[k]
	}
	return cur
}

// --- Case 1: `to` is a 64-hex identity - settles on the ledger, no lookup. ---
func TestSendCase1_IdentityDirectSettlesOnLedgerNoLookup(t *testing.T) {
	stub := newRouteStub(t)
	srv := stub.start()
	defer srv.Close()

	c := testClient(t, srv.URL)
	transfer, err := c.Send(context.Background(), "niles", sendRoutingRecipientIdentity, "1", "")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	tx := stub.sentTx(0)
	if tx["$entry"] != "transfer" {
		t.Errorf("$entry = %v, want %q", tx["$entry"], "transfer")
	}
	if got := nested(tx, "$o", "to", "$stream"); got != sendRoutingRecipientIdentity {
		t.Errorf("$o.to.$stream = %v, want %q", got, sendRoutingRecipientIdentity)
	}
	if got := nested(tx, "$o", "to", "wallet"); got != nil {
		t.Errorf("$o.to.wallet = %v, want absent - the recipient was named directly, not resolved", got)
	}
	if stub.lookupCallCount() != 0 {
		t.Errorf("the lookup was called %d times, want 0", stub.lookupCallCount())
	}
	if transfer.SettledOn != "ledger" {
		t.Errorf("SettledOn = %q, want %q", transfer.SettledOn, "ledger")
	}
}

// --- Case 2: `to` is an address that resolves to a Varnir wallet. ---
func TestSendCase2_ResolvableAddressSettlesOnLedger(t *testing.T) {
	stub := newRouteStub(t)
	stub.lookupStatus = http.StatusOK
	stub.lookupBody = `{"id":"W","owner":"B"}`
	srv := stub.start()
	defer srv.Close()

	const address = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
	c := testClient(t, srv.URL)
	transfer, err := c.Send(context.Background(), "niles", address, "1", "")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	tx := stub.sentTx(0)
	if tx["$entry"] != "transfer" {
		t.Errorf("$entry = %v, want %q", tx["$entry"], "transfer")
	}
	if got := nested(tx, "$o", "to", "$stream"); got != "B" {
		t.Errorf("$o.to.$stream = %v, want %q (the resolved owner)", got, "B")
	}
	if got := nested(tx, "$o", "to", "wallet"); got != "W" {
		t.Errorf("$o.to.wallet = %v, want %q (the resolved wallet)", got, "W")
	}
	if got := nested(tx, "$i", "owner", "toAddress"); got != address {
		t.Errorf("$i.owner.toAddress = %v, want %q (the address that was looked up)", got, address)
	}
	if transfer.SettledOn != "ledger" {
		t.Errorf("SettledOn = %q, want %q", transfer.SettledOn, "ledger")
	}
}

// --- Case 3: the lookup 404s - falls back to the pre-existing L1 path. ---
func TestSendCase3_A404LookupFallsBackToL1(t *testing.T) {
	stub := newRouteStub(t) // default: 404
	srv := stub.start()
	defer srv.Close()

	const address = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
	c := testClient(t, srv.URL)
	transfer, err := c.Send(context.Background(), "niles", address, "1", "")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	tx := stub.sentTx(0)
	if tx["$entry"] != "sign" {
		t.Errorf("$entry = %v, want %q (today's L1 path - the client's own entry)", tx["$entry"], "sign")
	}
	if got := nested(tx, "$i", "owner", "to"); got != address {
		t.Errorf("$i.owner.to = %v, want %q (the L1 body still names the raw address)", got, address)
	}
	if transfer.SettledOn != "l1" {
		t.Errorf("SettledOn = %q, want %q", transfer.SettledOn, "l1")
	}
}

// --- Case 4: the lookup resolves to an unassigned pool wallet (owner: null) - L1 path. ---
func TestSendCase4_UnassignedPoolWalletFallsBackToL1(t *testing.T) {
	stub := newRouteStub(t)
	stub.lookupStatus = http.StatusOK
	stub.lookupBody = `{"owner":null}`
	srv := stub.start()
	defer srv.Close()

	c := testClient(t, srv.URL)
	transfer, err := c.Send(context.Background(), "niles", "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", "")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	tx := stub.sentTx(0)
	if tx["$entry"] != "sign" {
		t.Errorf("$entry = %v, want %q", tx["$entry"], "sign")
	}
	if transfer.SettledOn != "l1" {
		t.Errorf("SettledOn = %q, want %q", transfer.SettledOn, "l1")
	}
}

// --- Case 5: SettlementL1 skips the lookup entirely, even for a resolvable address. ---
func TestSendCase5_SettlementL1SkipsTheLookupEntirely(t *testing.T) {
	stub := newRouteStub(t)
	stub.lookupStatus = http.StatusOK
	stub.lookupBody = `{"id":"W","owner":"B"}`
	srv := stub.start()
	defer srv.Close()

	c := testClient(t, srv.URL)
	transfer, err := c.Send(context.Background(), "niles", "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", "", SettlementL1)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	tx := stub.sentTx(0)
	if tx["$entry"] != "sign" {
		t.Errorf("$entry = %v, want %q", tx["$entry"], "sign")
	}
	if stub.lookupCallCount() != 0 {
		t.Errorf("the lookup was called %d times, want 0 - SettlementL1 never attempts it", stub.lookupCallCount())
	}
	if transfer.SettledOn != "l1" {
		t.Errorf("SettledOn = %q, want %q", transfer.SettledOn, "l1")
	}
}

// --- Case 6: SettlementLedger with a 404 lookup - refuses, sends nothing. ---
func TestSendCase6_SettlementLedgerWithNoRouteRefuses(t *testing.T) {
	stub := newRouteStub(t) // default: 404
	srv := stub.start()
	defer srv.Close()

	const address = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
	c := testClient(t, srv.URL)
	_, err := c.Send(context.Background(), "niles", address, "1", "", SettlementLedger)
	if err == nil {
		t.Fatal("SettlementLedger with no ledger route did not refuse")
	}
	var ve *Error
	if !errors.As(err, &ve) || ve.Code != ErrValidation {
		t.Fatalf("error = %v, want a *Error with code VALIDATION", err)
	}
	wantMessage := fmt.Sprintf("%s is not a Varnir identity or wallet on %s, and settlement 'ledger' does not allow L1", address, "niles")
	if ve.Message != wantMessage {
		t.Errorf("message = %q, want %q", ve.Message, wantMessage)
	}
	if stub.sentCount() != 0 {
		t.Errorf("%d transaction(s) were posted, want 0 - nothing should have been sent", stub.sentCount())
	}
}

// --- Case 7: the lookup itself fails (a real network error, not a 404). ---

func TestSendCase7_AutoFallsBackToL1WhenTheLookupItselfFails(t *testing.T) {
	// 'auto' must not block a payment on a lookup outage - falls back to L1.
	stub := newRouteStub(t)
	stub.lookupHijack = true
	srv := stub.start()
	defer srv.Close()

	c := testClient(t, srv.URL)
	transfer, err := c.Send(context.Background(), "niles", "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", "")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	tx := stub.sentTx(0)
	if tx["$entry"] != "sign" {
		t.Errorf("$entry = %v, want %q", tx["$entry"], "sign")
	}
	if transfer.SettledOn != "l1" {
		t.Errorf("SettledOn = %q, want %q", transfer.SettledOn, "l1")
	}
}

func TestSendCase7_LedgerNeverDowngradesOnALookupOutage(t *testing.T) {
	// 'ledger' never silently downgrades to L1 - the same failure throws.
	stub := newRouteStub(t)
	stub.lookupHijack = true
	srv := stub.start()
	defer srv.Close()

	c := testClient(t, srv.URL)
	_, err := c.Send(context.Background(), "niles", "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", "", SettlementLedger)
	if err == nil {
		t.Fatal("SettlementLedger did not rethrow a lookup outage")
	}
	if stub.sentCount() != 0 {
		t.Errorf("%d transaction(s) were posted, want 0", stub.sentCount())
	}
}

// --- Case 8: the address resolves, but the wallet's owner was recovered. ---

func TestSendCase8_AutoFallsBackToL1WhenTheOwnerWasRecovered(t *testing.T) {
	newIdentity := strings.Repeat("c", 64)
	stub := newRouteStub(t)
	stub.lookupStatus = http.StatusOK
	stub.lookupBody = `{"id":"W","owner":"B"}`
	stub.postResponder = func(tx map[string]any, callIndex int) (int, []string) {
		if callIndex == 1 {
			return 0, []string{fmt.Sprintf("Identity recovered - new identity is %s", newIdentity)}
		}
		return 1, nil
	}
	srv := stub.start()
	defer srv.Close()

	c := testClient(t, srv.URL)
	transfer, err := c.Send(context.Background(), "niles", "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", "")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if stub.sentCount() != 2 {
		t.Fatalf("issued %d transaction(s), want exactly 2: the ledger credit, then the L1 fallback", stub.sentCount())
	}
	if got := stub.sentTx(0)["$entry"]; got != "transfer" {
		t.Errorf("first attempt $entry = %v, want %q (the ledger credit)", got, "transfer")
	}
	if got := stub.sentTx(1)["$entry"]; got != "sign" {
		t.Errorf("second attempt $entry = %v, want %q (the L1 fallback)", got, "sign")
	}
	if transfer.SettledOn != "l1" {
		t.Errorf("SettledOn = %q, want %q", transfer.SettledOn, "l1")
	}
}

func TestSendCase8_LedgerRethrowsTheRecoveredIdentityRefusal(t *testing.T) {
	newIdentity := strings.Repeat("c", 64)
	stub := newRouteStub(t)
	stub.lookupStatus = http.StatusOK
	stub.lookupBody = `{"id":"W","owner":"B"}`
	stub.postResponder = func(tx map[string]any, callIndex int) (int, []string) {
		return 0, []string{fmt.Sprintf("Identity recovered - new identity is %s", newIdentity)}
	}
	srv := stub.start()
	defer srv.Close()

	c := testClient(t, srv.URL)
	_, err := c.Send(context.Background(), "niles", "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", "", SettlementLedger)
	if err == nil {
		t.Fatal("SettlementLedger did not rethrow the recovered-identity refusal")
	}
	if !strings.Contains(err.Error(), "Identity recovered") {
		t.Errorf("error = %v, does not mention the recovered identity", err)
	}
	if stub.sentCount() != 1 {
		t.Errorf("issued %d transaction(s), want exactly 1 (no L1 fallback)", stub.sentCount())
	}
}

// --- Gateway failover on the checked (status-sensitive) lookup path. Per the
// port brief's controller notes: a port that stopped at the first non-2xx
// failed review. ---

func TestGetCheckedAdvancesPastA404ToTheNextGateway(t *testing.T) {
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"status":404,"error":"not found"}`))
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"id":"W","owner":"B"}`))
	}))
	defer second.Close()

	transport := NewTransport(first.URL, second.URL)
	raw, err := transport.GetChecked(context.Background(), "/wallets/by-address/TRX-NILE/0xdead")
	if err != nil {
		t.Fatalf("a 404 from the first gateway must not stop failover to the second: %v", err)
	}
	if !strings.Contains(string(raw), `"owner":"B"`) {
		t.Errorf("did not resolve from the second gateway: %s", raw)
	}
}

func TestGetCheckedSurfacesTheLastStatusOnceEveryGatewayHasFailed(t *testing.T) {
	// 500 then 404 must be reported as not-found - the LAST status, not the
	// first, and not a generic transport failure either.
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"status":404,"error":"not found"}`))
	}))
	defer second.Close()

	transport := NewTransport(first.URL, second.URL)
	_, err := transport.GetChecked(context.Background(), "/wallets/by-address/TRX-NILE/0xdead")
	var httpErr *GatewayHTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("error = %T(%v), want a *GatewayHTTPError - errors.As must be able to detect a 404", err, err)
	}
	if httpErr.Status != 404 {
		t.Errorf("Status = %d, want 404 (the LAST gateway's answer, not the first gateway's 500)", httpErr.Status)
	}
}
