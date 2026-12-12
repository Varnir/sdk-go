package varnir

// Paying a hub ledger invoice from a balance: the shared pay-invoice.json
// vectors (3 builds, 41 checks) and PayInvoice end to end against the invoice
// world's mock ledger.

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

type payInvoiceVectors struct {
	Builds []struct {
		Name  string `json:"name"`
		Input struct {
			Contract  string `json:"contract"`
			Payer     string `json:"payer"`
			Invoice   string `json:"invoice"`
			Wallet    string `json:"wallet"`
			Creator   string `json:"creator"`
			Network   string `json:"network"`
			Token     string `json:"token"`
			Amount    string `json:"amount"`
			Namespace string `json:"namespace"`
		} `json:"input"`
		ExpireAt int64  `json:"expireAt"`
		JSON     string `json:"json"`
	} `json:"builds"`
	Checks []struct {
		Name      string         `json:"name"`
		InvoiceID string         `json:"invoiceId"`
		Payer     string         `json:"payer"`
		Now       int64          `json:"now"`
		Invoice   map[string]any `json:"invoice"`
		Wallet    map[string]any `json:"wallet"`
		PayerDoc  map[string]any `json:"payerDoc"`
		Expected  *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"expected"`
		ExpectedFields map[string]any `json:"expectedFields"`
	} `json:"checks"`
}

func loadPayInvoiceVectors(t *testing.T) payInvoiceVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/pay-invoice.json")
	if err != nil {
		t.Fatalf("reading testdata/pay-invoice.json: %v (run copy-vectors.sh)", err)
	}
	var v payInvoiceVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parsing testdata/pay-invoice.json: %v", err)
	}
	return v
}

func TestPayInvoiceVectorCounts(t *testing.T) {
	v := loadPayInvoiceVectors(t)
	if len(v.Builds) != 3 || len(v.Checks) != 41 {
		t.Fatalf("vector counts changed: builds %d (want 3), checks %d (want 41)", len(v.Builds), len(v.Checks))
	}
}

func TestPayInvoiceVectorBuildBytes(t *testing.T) {
	for _, c := range loadPayInvoiceVectors(t).Builds {
		i := c.Input
		tx := PayInvoiceTx(PayInvoiceArgs{
			Contract: i.Contract, Payer: i.Payer, Invoice: i.Invoice, Wallet: i.Wallet, Creator: i.Creator,
			Network: i.Network, Token: i.Token, Amount: i.Amount, Namespace: i.Namespace, Expire: c.ExpireAt,
		})
		got, err := Canonical(tx)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		// The key order IS the signed bytes.
		if got != c.JSON {
			t.Errorf("%s:\n got %s\nwant %s", c.Name, got, c.JSON)
		}
	}
}

func TestPayInvoiceVectorChecks(t *testing.T) {
	for _, c := range loadPayInvoiceVectors(t).Checks {
		var refusal *PayInvoiceRefusal
		var gotFields map[string]any
		problem, fields := PayInvoiceDocProblem(c.InvoiceID, c.Payer, c.Invoice, c.Now)
		refusal = problem
		if problem == nil {
			gotFields = map[string]any{"wallet": fields.Wallet, "creator": fields.Creator, "network": fields.Network,
				"token": fields.Token, "amount": fields.Amount}
			refusal = PayInvoiceFundsProblem(c.InvoiceID, *fields, c.Wallet, c.PayerDoc)
		}
		switch {
		case c.Expected == nil && refusal != nil:
			t.Errorf("%s: refused %s %q, want none", c.Name, refusal.Code, refusal.Message)
		case c.Expected != nil && refusal == nil:
			t.Errorf("%s: not refused, want %s", c.Name, c.Expected.Code)
		case c.Expected != nil && (string(refusal.Code) != c.Expected.Code || refusal.Message != c.Expected.Message):
			t.Errorf("%s: got %s %q, want %s %q", c.Name, refusal.Code, refusal.Message, c.Expected.Code, c.Expected.Message)
		}
		if !reflect.DeepEqual(gotFields, c.ExpectedFields) {
			t.Errorf("%s: fields %v, want %v", c.Name, gotFields, c.ExpectedFields)
		}
	}
}

// -- PayInvoice against the mock ledger ----------------------------------------

var (
	payCreator = strings.Repeat("5e", 32)
	payKey     = "niles:#native:2500000"
)

// payWorld is an invoice world with a payable hub invoice, its merchant wallet
// index and a funded payer. TransferContract shares the world's contract id so
// the world records the payinvoice it is sent.
func payWorld(t *testing.T) *invoiceWorld {
	t.Helper()
	w := newInvoiceWorld(t)
	w.client.TransferContract = invContract
	w.streams[invINV] = map[string]any{
		"kind": "varnir.invoice", "state": "open", "creator": payCreator, "wallet": invW1, "key": payKey,
		"network": "niles", "token": "#native", "amount": "2500000", "expires": float64(time.Now().Add(time.Hour).UnixMilli()),
	}
	w.putWallet(invW1, map[string]any{"openInvoices": map[string]any{
		payKey: map[string]any{"invoiceId": invINV, "expires": float64(time.Now().Add(time.Hour).UnixMilli())},
	}})
	w.streams[vecIdentity] = map[string]any{"layer2": map[string]any{"niles": map[string]any{"#native": map[string]any{"balance": "9000000"}}}}
	return w
}

func (w *invoiceWorld) pay() (*PaidInvoice, error) {
	return w.client.PayInvoice(context.Background(), invINV)
}

func TestPayInvoiceBuildsSignsAndSends(t *testing.T) {
	w := payWorld(t)
	got, err := w.pay()
	if err != nil {
		t.Fatal(err)
	}
	if len(w.sent) != 1 {
		t.Fatalf("sent %d", len(w.sent))
	}
	s := w.sent[0]
	if keys := jsonKeys(t, s.txRaw); !reflect.DeepEqual(keys, []string{"$namespace", "$contract", "$entry", "$i", "$o", "$expire"}) {
		t.Fatalf("key order = %v", keys)
	}
	if s.tx["$entry"] != "payinvoice" || s.tx["$contract"] != invContract+"@1" {
		t.Fatalf("tx = %v", s.tx)
	}
	wantI := map[string]any{"owner": map[string]any{"$stream": vecIdentity, "network": "niles", "token": "#native",
		"amount": "2500000", "invoiceId": invINV, "ref": invINV}}
	wantO := map[string]any{"invoice": map[string]any{"$stream": invINV}, "wallet": map[string]any{"$stream": invW1},
		"to": map[string]any{"$stream": payCreator}}
	if !reflect.DeepEqual(s.tx["$i"], wantI) || !reflect.DeepEqual(s.tx["$o"], wantO) {
		t.Fatalf("$i = %v, $o = %v", s.tx["$i"], s.tx["$o"])
	}
	if len(s.sigs) != 1 || !VerifyPayload(s.txRaw, s.sigs[vecIdentity].(string), w.client.PublicKey) {
		t.Fatalf("$sigs = %v", s.sigs)
	}
	if got.InvoiceID != invINV || got.UMID != w.umid(1) || len(w.api) != 0 {
		t.Fatalf("result %+v api %d", got, len(w.api))
	}
}

func TestPayInvoiceRefusesBeforeSigning(t *testing.T) {
	cases := []struct {
		name  string
		setup func(w *invoiceWorld)
		code  ErrorCode
	}{
		{"missing", func(w *invoiceWorld) { delete(w.streams, invINV) }, ErrNotFound},
		{"not an invoice", func(w *invoiceWorld) { w.streams[invINV] = map[string]any{"kind": "varnir.wallet"} }, ErrNotFound},
		{"own invoice", func(w *invoiceWorld) { w.streams[invINV]["creator"] = vecIdentity }, ErrValidation},
		{"paid", func(w *invoiceWorld) { w.streams[invINV]["state"] = "paid" }, ErrAlreadySettled},
		{"expired", func(w *invoiceWorld) { w.streams[invINV]["expires"] = float64(1000) }, ErrAlreadySettled},
		{"not in the wallet index", func(w *invoiceWorld) { w.streams[invW1]["openInvoices"] = map[string]any{} }, ErrAlreadySettled},
		{"held already", func(w *invoiceWorld) {
			w.openOf(invW1)[payKey].(map[string]any)["reserved"] = strings.Repeat("dd", 32)
		}, ErrValidation},
		{"balance too low", func(w *invoiceWorld) {
			w.streams[vecIdentity] = map[string]any{"layer2": map[string]any{"niles": map[string]any{"#native": map[string]any{"balance": "2499999"}}}}
		}, ErrInsufficientBalance},
		{"payer unreadable", func(w *invoiceWorld) { delete(w.streams, vecIdentity) }, ErrInsufficientBalance},
		{"nodes down", func(w *invoiceWorld) { w.unreadable[invINV] = true }, ErrNodeUnreachable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := payWorld(t)
			tc.setup(w)
			_, err := w.pay()
			wantCodeOf(t, err, tc.code)
			if len(w.sent) != 0 {
				t.Fatal("something was signed")
			}
		})
	}
}

func TestPayInvoiceNeedsItsInputsAndConfig(t *testing.T) {
	w := payWorld(t)
	_, err := w.client.PayInvoice(context.Background(), "INV123")
	wantCodeOf(t, err, ErrValidation)
	w.client.TransferContract = ""
	_, err = w.pay()
	e := wantCodeOf(t, err, ErrValidation)
	if !strings.Contains(e.Message, "TransferContract") {
		t.Fatalf("message = %q", e.Message)
	}
	w = payWorld(t)
	w.client.LedgerNodes = nil
	_, err = w.pay()
	wantCodeOf(t, err, ErrValidation)
	w = payWorld(t)
	w.production() // production quorum: one configured node is too few
	_, err = w.pay()
	wantCodeOf(t, err, ErrValidation)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}

func TestPayInvoiceLostReplyThatCommittedIsAlreadySettled(t *testing.T) {
	w := payWorld(t)
	w.onSubmit = func(map[string]any) {
		w.streams[invINV]["state"], w.streams[invINV]["paidBy"] = "paid", vecIdentity
	}
	w.refusals, w.refusalsAfterTransport = []string{"Varnir.CryptoTransfer - something refused after a node timed out"}, true
	_, err := w.pay()
	wantCodeOf(t, err, ErrAlreadySettled)
}

func TestPayInvoiceLostReplyThatIsNotPaidIsOutcomeUnknown(t *testing.T) {
	w := payWorld(t)
	w.refusals, w.refusalsAfterTransport = []string{"Varnir.CryptoTransfer - something refused after a node timed out"}, true
	_, err := w.pay()
	wantCodeOf(t, err, ErrOutcomeUnknown)
}

func TestPayInvoiceALedgerRefusalIsNotRewritten(t *testing.T) {
	w := payWorld(t)
	w.refusals = []string{"Varnir.CryptoTransfer - payinvoice is not enabled"}
	_, err := w.pay()
	e := asError(t, err)
	if e.Code == ErrOutcomeUnknown || e.Code == ErrAlreadySettled {
		t.Fatalf("got %s: %s", e.Code, e.Message)
	}
}

func TestPayInvoiceNoTransactionIdIsOutcomeUnknown(t *testing.T) {
	w := payWorld(t)
	w.noUmid = true
	_, err := w.pay()
	wantCodeOf(t, err, ErrOutcomeUnknown)
}
