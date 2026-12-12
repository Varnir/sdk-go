package varnir

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// newWalletsRecorder answers each chain's pool claim with its own wallet, and
// the invoice POST with a fixed invoice.
func newWalletsRecorder() *recorder {
	return newRecorder(map[string]string{
		"/pregen-pool/claim/sep/":   `{"id":"W-SEP","address":"0xsep","key_method":"standard"}`,
		"/pregen-pool/claim/niles/": `{"id":"W-NILE","address":"Tnile","key_method":"standard"}`,
		"/api/invoices":             `{"id":"INV1","url":"/pay/INV1"}`,
	})
}

func invoicePosts(rec *recorder) []captured {
	posts := []captured{}
	for _, r := range rec.requests {
		if r.Verb == "POST" && r.Path == "/api/invoices" {
			posts = append(posts, r)
		}
	}
	return posts
}

func claims(rec *recorder) []string {
	paths := []string{}
	for _, r := range rec.requests {
		if strings.HasPrefix(r.Path, "/pregen-pool/claim/") {
			paths = append(paths, r.Path)
		}
	}
	return paths
}

func TestCreateScannerInvoiceNewWalletsMakesOneWalletPerDistinctChain(t *testing.T) {
	ctx := context.Background()
	rec := newWalletsRecorder()
	c := vectorClient(t, rec)

	invoice, err := c.CreateScannerInvoice(ctx, CreateScannerInvoiceOptions{
		// "SEP" is the same network as "sep" (its ledger code): dropped.
		NewWallets: &CreateInvoiceNewWallets{Chains: []string{"sep", "niles", "SEP"}},
		Name:       "Invoice 1",
		Amount:     "1.5",
		Currency:   "USDT",
	})
	if err != nil {
		t.Fatalf("CreateScannerInvoice: %v", err)
	}

	got := claims(rec)
	if len(got) != 2 || !strings.HasPrefix(got[0], "/pregen-pool/claim/sep/") ||
		!strings.HasPrefix(got[1], "/pregen-pool/claim/niles/") ||
		!strings.HasSuffix(got[0], "/standard?identity="+vecIdentity) {
		t.Fatalf("claims = %v, want one sep then one niles, key method standard", got)
	}

	posts := invoicePosts(rec)
	if len(posts) != 1 {
		t.Fatalf("want one POST /api/invoices, got %s", describe(rec.requests))
	}
	body := posts[0].Body
	if !strings.HasSuffix(body, `,"newWallets":true}`) {
		t.Fatalf("body must end with newWallets:true, got %s", body)
	}
	var parsed struct {
		WalletIDs  []string `json:"walletIds"`
		NewWallets bool     `json:"newWallets"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatal(err)
	}
	if strings.Join(parsed.WalletIDs, ",") != "W-SEP,W-NILE" || !parsed.NewWallets {
		t.Fatalf("body = %s, want walletIds [W-SEP W-NILE] and newWallets true", body)
	}
	if len(invoice.Wallets) != 2 || invoice.Wallets[0].ID != "W-SEP" || invoice.Wallets[1].Address != "Tnile" {
		t.Fatalf("invoice.Wallets = %+v", invoice.Wallets)
	}
}

func TestCreateScannerInvoiceNewWalletsAssignsEveryWalletInOneTransaction(t *testing.T) {
	ctx := context.Background()
	rec := newWalletsRecorder()
	c := vectorClient(t, rec)

	if _, err := c.CreateScannerInvoice(ctx, CreateScannerInvoiceOptions{
		NewWallets: &CreateInvoiceNewWallets{Chains: []string{"sep", "niles"}},
		Name:       "x",
		Amount:     "1",
		Currency:   "USDT",
	}); err != nil {
		t.Fatalf("CreateScannerInvoice: %v", err)
	}
	txs := ledgerPosts(rec)
	if len(txs) != 1 {
		t.Fatalf("want ONE AssignOwner for both wallets, got %d: %s", len(txs), describe(rec.requests))
	}
	// Both wallets in claim order; the first keeps the single-wallet label.
	want := `"$i":{"owner":{"$stream":"` + vecIdentity + `","personal":true}},` +
		`"$o":{"wallet":{"$stream":"W-SEP"},"wallet2":{"$stream":"W-NILE"}},"$expire":`
	if !strings.Contains(txs[0].Body, want) {
		t.Fatalf("AssignOwner body = %s, want it to contain %s", txs[0].Body, want)
	}
	if !strings.HasPrefix(txs[0].Body, `{"$sigs":{"`+vecIdentity+`":`) {
		t.Fatalf("AssignOwner must be signed for the identity stream, got %s", txs[0].Body)
	}
}

// assignRefusals refuses the first `times` ledger transactions with
// `message`, then defers to rec.
type assignRefusals struct {
	rec     *recorder
	message string
	times   int
	refused int
}

func (a *assignRefusals) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := a.rec.RoundTrip(req)
	if err == nil && req.Method == http.MethodPost && req.URL.EscapedPath() == "" && a.refused < a.times {
		a.refused++
		resp.Body = io.NopCloser(strings.NewReader(`{"$summary":{"commit":0,"errors":["` + a.message + `"]}}`))
	}
	return resp, err
}

func newWalletsWithRefusals(t *testing.T, message string, times int) (*Client, *recorder) {
	rec := newWalletsRecorder()
	c := vectorClient(t, rec)
	c.Transport.HTTP = &http.Client{Transport: &assignRefusals{rec: rec, message: message, times: times}}
	return c, rec
}

var twoChainInvoice = CreateScannerInvoiceOptions{
	NewWallets: &CreateInvoiceNewWallets{Chains: []string{"sep", "niles"}},
	Name:       "x",
	Amount:     "1",
	Currency:   "USDT",
}

func TestCreateScannerInvoiceNewWalletsReclaimsWhenAKeyIsAlreadyAssigned(t *testing.T) {
	c, rec := newWalletsWithRefusals(t, "Key already assigned", 1)
	invoice, err := c.CreateScannerInvoice(context.Background(), twoChainInvoice)
	if err != nil {
		t.Fatalf("CreateScannerInvoice: %v", err)
	}
	if n := len(ledgerPosts(rec)); n != 2 {
		t.Fatalf("want the refused AssignOwner then a retry, got %d: %s", n, describe(rec.requests))
	}
	// Every wallet is claimed afresh, not only the one that clashed.
	if got := claims(rec); len(got) != 4 {
		t.Fatalf("want both wallets claimed twice, got %v", got)
	}
	if invoice.ID != "INV1" || len(invoice.Wallets) != 2 {
		t.Fatalf("invoice = %+v", invoice)
	}
}

func TestCreateScannerInvoiceNewWalletsGivesUpAfterThreeAlreadyAssignedRefusals(t *testing.T) {
	c, rec := newWalletsWithRefusals(t, "Key already assigned", 3)
	_, err := c.CreateScannerInvoice(context.Background(), twoChainInvoice)
	if err == nil || !strings.Contains(err.Error(), "Key already assigned") {
		t.Fatalf("err = %v, want the third refusal returned", err)
	}
	if n := len(ledgerPosts(rec)); n != 3 {
		t.Fatalf("want three AssignOwner attempts, got %d: %s", n, describe(rec.requests))
	}
	if n := len(invoicePosts(rec)); n != 0 {
		t.Fatalf("no invoice may be raised without its wallets, got %d POSTs", n)
	}
}

func TestCreateScannerInvoiceNewWalletsDoesNotRetryAnotherRefusal(t *testing.T) {
	c, rec := newWalletsWithRefusals(t, "Input Signature Incorrect", 1)
	if _, err := c.CreateScannerInvoice(context.Background(), twoChainInvoice); err == nil {
		t.Fatal("want the refusal returned")
	}
	if n := len(ledgerPosts(rec)); n != 1 {
		t.Fatalf("only an already-assigned refusal is retried, got %d AssignOwner: %s", n, describe(rec.requests))
	}
	if got := claims(rec); len(got) != 2 {
		t.Fatalf("want one claim per chain, got %v", got)
	}
}

func TestCreateScannerInvoiceWithoutNewWalletsSendsNoNewWalletsKey(t *testing.T) {
	ctx := context.Background()
	rec := newWalletsRecorder()
	c := vectorClient(t, rec)

	invoice, err := c.CreateScannerInvoice(ctx, CreateScannerInvoiceOptions{Wallets: []string{"W1"}, Name: "x", Amount: "1"})
	if err != nil {
		t.Fatalf("CreateScannerInvoice: %v", err)
	}
	posts := invoicePosts(rec)
	if len(posts) != 1 || strings.Contains(posts[0].Body, "newWallets") {
		t.Fatalf("plain invoice must not carry newWallets, got %s", describe(rec.requests))
	}
	if len(claims(rec)) != 0 || invoice.Wallets != nil {
		t.Fatalf("plain invoice must create no wallets")
	}
}

func TestCreateScannerInvoiceNewWalletsRefusesBeforeAnyWalletIsCreated(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		opts CreateScannerInvoiceOptions
		want string
	}{
		"native on two chains": {
			CreateScannerInvoiceOptions{NewWallets: &CreateInvoiceNewWallets{Chains: []string{"sep", "niles"}}, Name: "x", Amount: "1"},
			"A native-coin invoice belongs to one network - give one chain, or use currency 'USDT'.",
		},
		"no chains": {
			CreateScannerInvoiceOptions{NewWallets: &CreateInvoiceNewWallets{}, Name: "x", Amount: "1", Currency: "USDT"},
			"newWallets needs at least one chain.",
		},
		"both wallets and newWallets": {
			CreateScannerInvoiceOptions{Wallets: []string{"W1"}, NewWallets: &CreateInvoiceNewWallets{Chains: []string{"sep"}}, Name: "x", Amount: "1"},
			"Give either wallets or newWallets, not both.",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := newWalletsRecorder()
			c := vectorClient(t, rec)
			_, err := c.CreateScannerInvoice(ctx, tc.opts)
			ve, ok := err.(*Error)
			if !ok || ve.Code != ErrValidation || ve.Message != tc.want {
				t.Fatalf("err = %v, want ErrValidation %q", err, tc.want)
			}
			if len(rec.requests) != 0 {
				t.Fatalf("must refuse before any request, got %s", describe(rec.requests))
			}
		})
	}
}

// laggingIndex refuses the first invoice POST the way the API does while a
// new wallet has not reached the wallet index yet, then defers to rec.
type laggingIndex struct {
	rec     *recorder
	refused int
}

func (l *laggingIndex) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := l.rec.RoundTrip(req)
	if err == nil && req.Method == http.MethodPost && req.URL.Path == "/api/invoices" && l.refused == 0 {
		l.refused++
		resp.StatusCode = http.StatusBadRequest
		resp.Body = io.NopCloser(strings.NewReader(`{"error":"Every wallet must belong to this identity."}`))
	}
	return resp, err
}

func TestCreateScannerInvoiceNewWalletsRetriesWhileTheWalletIndexLags(t *testing.T) {
	saved := newWalletInvoiceRetryDelay
	newWalletInvoiceRetryDelay = time.Millisecond
	defer func() { newWalletInvoiceRetryDelay = saved }()

	ctx := context.Background()
	rec := newWalletsRecorder()
	c := vectorClient(t, rec)
	c.Transport.HTTP = &http.Client{Transport: &laggingIndex{rec: rec}}

	invoice, err := c.CreateScannerInvoice(ctx, CreateScannerInvoiceOptions{
		NewWallets: &CreateInvoiceNewWallets{Chains: []string{"niles"}},
		Name:       "x",
		Amount:     "1",
	})
	if err != nil {
		t.Fatalf("CreateScannerInvoice: %v", err)
	}
	posts := invoicePosts(rec)
	if len(posts) != 2 || posts[0].Body != posts[1].Body || invoice.ID != "INV1" {
		t.Fatalf("want the same body sent twice then success, got %s", describe(rec.requests))
	}
}

func TestCreateScannerInvoiceWithExistingWalletsDoesNotRetryAnOwnershipRefusal(t *testing.T) {
	ctx := context.Background()
	rec := newWalletsRecorder()
	c := vectorClient(t, rec)
	c.Transport.HTTP = &http.Client{Transport: &laggingIndex{rec: rec}}

	if _, err := c.CreateScannerInvoice(ctx, CreateScannerInvoiceOptions{Wallets: []string{"W1"}, Name: "x", Amount: "1"}); err == nil {
		t.Fatal("want the ownership refusal returned")
	}
	if n := len(invoicePosts(rec)); n != 1 {
		t.Fatalf("an invoice on existing wallets must not be retried, got %d POSTs", n)
	}
}
