package varnir

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/activeledger/SDK-Golang/v2/eckeys"
)

func testClient(t *testing.T, nodeURL string) *Client {
	t.Helper()
	pair, err := eckeys.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	priv, err := pair.PrivateKey()
	if err != nil {
		t.Fatalf("private key: %v", err)
	}
	c, err := New(Options{
		Identity:         vecIdentity,
		PrivateKey:       priv,
		Nodes:            []string{nodeURL},
		TransferContract: "transfercontract",
		KeysContract:     "keyscontract",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// TestAHeldTransferIsNotReportedAsSent is the money-safety case.
//
// Over the key's co-sign threshold the ledger records a proposal and NOTHING
// MOVES. An SDK that surfaced that as success would have the caller tell a
// user their payment went through when it has not; one that surfaced it as a
// plain error would have them retry a transfer that is already waiting. It is
// neither - it is a third outcome, and SendResult makes the caller look.
func TestAHeldTransferIsNotReportedAsSent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"$summary":{"commit":0,"errors":["Vote Failure - \"POLICY_COSIGN_REQUIRED\""]}}`))
	}))
	defer srv.Close()

	res, err := testClient(t, srv.URL).Send(context.Background(), "niles", "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1.5", "")
	if err != nil {
		t.Fatalf("a co-sign hold was reported as an error: %v", err)
	}
	if res.Settled {
		t.Error("a held transfer reported Settled - the caller would tell a user money moved when it did not")
	}
	if !res.Held {
		t.Error("a held transfer did not report Held")
	}
}

func TestASettledTransferReportsSettled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"$summary":{"commit":1,"errors":[]},"$umid":"UMID-SENT"}`))
	}))
	defer srv.Close()

	res, err := testClient(t, srv.URL).Send(context.Background(), "niles", "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1.5", "")
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if !res.Settled || res.Held {
		t.Errorf("settled=%v held=%v, want settled", res.Settled, res.Held)
	}
	if res.UMID != "UMID-SENT" {
		t.Errorf("umid = %q", res.UMID)
	}
}

// Amounts are scaled against the CHAIN's decimals, not a default. niles is
// 6dp; getting this wrong moves a millionth or a million times the intended
// amount.
func TestAmountIsScaledAgainstTheChain(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, _ := io.ReadAll(r.Body)
		body = string(buf)
		w.Write([]byte(`{"$summary":{"commit":1,"errors":[]},"$umid":"U"}`))
	}))
	defer srv.Close()

	if _, err := testClient(t, srv.URL).Send(context.Background(), "niles", "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1.5", ""); err != nil {
		t.Fatalf("send: %v", err)
	}
	// 1.5 TRX at 6 decimals is 1500000.
	if !strings.Contains(body, `"amount":"1500000"`) {
		t.Errorf("amount was not scaled to the chain's 6 decimals:\n%s", body)
	}
}

// A Falcon key must be refused when the client is CONSTRUCTED, not at the
// first signature - by then the caller has lost the moment where they could
// still have chosen a different key.
func TestNewRefusesAFalconKeyUpFront(t *testing.T) {
	_, err := New(Options{
		Identity:   vecIdentity,
		PrivateKey: Falcon512 + ":c2VjcmV0:cHVibGlj",
		Nodes:      []string{"http://example.invalid"},
	})
	if err == nil {
		t.Fatal("a falcon-512 key was accepted - every write would then fail")
	}
	if !strings.Contains(err.Error(), "ml-dsa-65") {
		t.Errorf("the refusal does not name the alternative:\n%v", err)
	}
}
