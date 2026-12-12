package varnir

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	al "github.com/activeledger/SDK-Golang/v2"
)

// TestCommitDecidesSuccessNotErrors is the most important test in this package.
//
// `$summary.errors` can be non-empty on a transaction that committed - a node
// that voted late or disagreed and lost still lands there. An SDK that reads
// it as the failure test reports a successful payment as failed, and the
// caller's natural next move is to send it again. This asserts the money case:
// commit > 0 WITH errors present is a SUCCESS.
func TestCommitDecidesSuccessNotErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		// Committed, and also carrying errors. Both at once, which is the case
		// a naive reading gets wrong.
		w.Write([]byte(`{"$summary":{"commit":1,"errors":["node 3 voted late"]},"$umid":"UMID-OK"}`))
	}))
	defer srv.Close()

	umid, err := NewTransport(srv.URL).Submit(context.Background(), al.NewObject().Set("x", 1))
	if err != nil {
		t.Fatalf("a committed transaction was reported as failed - this is the double-send bug: %v", err)
	}
	if umid != "UMID-OK" {
		t.Errorf("umid = %q, want %q", umid, "UMID-OK")
	}
}

func TestNoCommitIsARejectionCarryingTheReason(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(`{"$summary":{"commit":0,"errors":["Vote Failure - \"POLICY_PER_TX_EXCEEDED\""]}}`))
	}))
	defer srv.Close()

	_, err := NewTransport(srv.URL).Submit(context.Background(), al.NewObject().Set("x", 1))
	if err == nil {
		t.Fatal("a transaction that committed nothing was reported as success")
	}
	ve, ok := err.(*Error)
	if !ok {
		t.Fatalf("error is not a *Error: %T", err)
	}
	if ve.Code != ErrPolicyPerTxExceeded {
		t.Errorf("code = %q, want %q", ve.Code, ErrPolicyPerTxExceeded)
	}
	if !ve.Policy {
		t.Error("a spend-policy refusal is not flagged as one - the caller cannot tell a bounded key from a broken one")
	}
}

// A dead node must not look like a rejected transaction: the caller's response
// to each is completely different.
func TestAnUnreachableNodeIsNotARejection(t *testing.T) {
	_, err := NewTransport("http://127.0.0.1:1").Submit(context.Background(), al.NewObject().Set("x", 1))
	ve, ok := err.(*Error)
	if !ok {
		t.Fatalf("error is not a *Error: %T", err)
	}
	if ve.Code != ErrNodeUnreachable {
		t.Errorf("code = %q, want %q", ve.Code, ErrNodeUnreachable)
	}
	if !ve.Retryable {
		t.Error("an unreachable node should be retryable")
	}
}

// Failover: the first node being down must not decide the outcome.
func TestItWalksToTheNextNode(t *testing.T) {
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"$summary":{"commit":1,"errors":[]},"$umid":"UMID-SECOND"}`))
	}))
	defer good.Close()

	umid, err := NewTransport("http://127.0.0.1:1", good.URL).Submit(context.Background(), al.NewObject().Set("x", 1))
	if err != nil {
		t.Fatalf("failover did not reach the healthy node: %v", err)
	}
	if umid != "UMID-SECOND" {
		t.Errorf("umid = %q, want %q", umid, "UMID-SECOND")
	}
}

// The classifier's ORDER is load-bearing; these are the orderings that were
// paid for in the other ports.
// Cloudflare fronts the public testnet nodes and refuses a missing or script-default
// agent on some stacks (Python urllib: error 1010). Checked live on 2026-11-08 with
// one read-only POST /a/stream to node1-testnet.varnir.site: Go's default
// "Go-http-client/1.1" got 200, the same as a named agent, so the submit path keeps
// Go's default and sends only content-type besides (the recorded-request vectors pin
// that header set). This guards the submit path against sending NO agent. If the live
// check ever refuses Go's default, set userAgent in Transport.post and postTo and
// re-record the vectors.
func TestSubmitSendsAUserAgent(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(`{"$summary":{"commit":1},"$umid":"U"}`))
	}))
	defer srv.Close()

	if _, err := NewTransport(srv.URL).Submit(context.Background(), al.NewObject().Set("x", 1)); err != nil {
		t.Fatal(err)
	}
	if got == "" {
		t.Error("the submit path sent no User-Agent: Cloudflare refuses that")
	}
}

func TestClassifierOrderingConstraints(t *testing.T) {
	cases := []struct {
		message string
		want    ErrorCode
		why     string
	}{
		{"Approval mismatched", ErrTreasuryGated,
			"must beat ALREADY_SETTLED - it is an authority problem, not a settled state"},
		{"Signature Expired", ErrExpired,
			"must beat NOT_OWNER - the key IS theirs and worked yesterday; they need to re-date, not re-provision"},
		{"Balance to low", ErrInsufficientBalance,
			"the contract's own typo, matched as written rather than as meant"},
		{"Stream name exists", ErrAlreadySettled,
			"onboard is idempotent - an existing stream is a success, not a failure"},
		{`Vote Failure - "POLICY_COSIGN_REQUIRED"`, ErrPolicyCosignRequired, "policy codes arrive verbatim"},
		{"something nobody has seen", ErrContractRejected,
			"unrecognised must be the honest fallback, not a guess"},
	}
	for _, c := range cases {
		if got := ClassifyRejection(c.message); got != c.want {
			t.Errorf("ClassifyRejection(%q) = %q, want %q — %s", c.message, got, c.want, c.why)
		}
	}
}
