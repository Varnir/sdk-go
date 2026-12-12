package varnir

// Invoices on the ledger: CreateInvoice / CancelInvoice. A faithful Go port of
// the Python reference suite (tests/test_ledger_invoices.py),
// against the fake world in ledger_invoices_world_test.go. Signing is real.

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func nativeOpts(name, amount string) CreateInvoiceOptions {
	return CreateInvoiceOptions{Chain: "niles", Name: name, Amount: amount}
}

// oneWallet is the world most tests start from: W1 listed, and a fresh wallet.
func oneWallet(t *testing.T) *invoiceWorld {
	w := newInvoiceWorld(t)
	w.list(invW1)
	w.putWallet(invW1, nil)
	return w
}

// retryWorld is oneWallet plus a retry token two minutes ahead.
func retryWorld(t *testing.T) (*invoiceWorld, int64) {
	return oneWallet(t), now() + 120_000
}

// openEntries puts open invoices at these amounts on a wallet.
func (w *invoiceWorld) openEntries(wid string, expires int64, amounts ...string) {
	if expires == 0 {
		expires = now() + 3_600_000
	}
	idx := map[string]any{}
	for _, a := range amounts {
		idx[InvoiceIndexKey("TRX-NILE", "#native", a)] = map[string]any{"invoiceId": "i" + a, "expires": expires}
	}
	w.putWallet(wid, map[string]any{"openInvoices": idx})
}

// -- the happy path -----------------------------------------------------------

func TestReusesTheAccountsWalletAndSignsTheLedgerCreate(t *testing.T) {
	w := oneWallet(t)
	w.apiResponse = `{"id":"` + InvoiceIDOf(w.umid(1)) + `","url":"/pay/abc"}`
	before := now()

	inv := w.mustCreate(CreateInvoiceOptions{
		Chain: "niles", Name: "Order 1042", Amount: "25.5", Reference: "order-1042",
		Description: "Two coffees", CallbackURL: "https://shop.example/hook",
	})

	if len(w.claimed) != 0 {
		t.Fatalf("an existing wallet is reused, none is reserved: claimed %v", w.claimed)
	}
	if len(w.sent) != 1 {
		t.Fatalf("sent %d", len(w.sent))
	}
	s := w.sent[0]
	if got := jsonKeys(t, s.txRaw); !reflect.DeepEqual(got, []string{"$namespace", "$contract", "$entry", "$i", "$o", "$expire"}) {
		t.Fatalf("key order = %v", got)
	}
	tx := s.tx
	if tx["$contract"] != invContract+"@1" || tx["$entry"] != "create" {
		t.Fatalf("contract/entry = %v %v", tx["$contract"], tx["$entry"])
	}
	owner := tx["$i"].(map[string]any)["owner"].(map[string]any)
	if owner["$stream"] != vecIdentity {
		t.Fatalf("owner = %v", owner)
	}
	if got := jsonKeys(t, rawField(t, rawField(t, rawField(t, s.txRaw, "$i"), "owner"), "invoice")); !reflect.DeepEqual(got, []string{"network", "token", "amount", "expires"}) {
		t.Fatalf("invoice key order = %v", got)
	}
	in := invoiceOf(tx)
	if in["network"] != "TRX-NILE" || in["token"] != "#native" || in["amount"] != "25500000" {
		t.Fatalf("invoice = %v", in)
	}
	exp := int64(in["expires"].(float64))
	if !(before+29*86_400_000 < exp && exp <= before+30*86_400_000) {
		t.Fatalf("expires %d not about 30 days from %d", exp, before)
	}
	if walletOfTx(tx) != invW1 || len(tx["$o"].(map[string]any)) != 1 {
		t.Fatalf("$o = %v", tx["$o"])
	}
	if len(s.sigs) != 1 || s.sigs[vecIdentity] == nil {
		t.Fatalf("$sigs is keyed by the stream id: %v", s.sigs)
	}
	// The signature verifies over the canonical bytes of the transaction as sent.
	if !VerifyPayload(s.txRaw, s.sigs[vecIdentity].(string), w.client.PublicKey) {
		t.Fatal("the signature does not verify over the bytes sent")
	}

	// The display copy: only what the ledger does not hold.
	if len(w.api) != 1 || !w.api[0].signed {
		t.Fatalf("api = %+v", w.api)
	}
	want := map[string]any{
		"owner": vecIdentity, "ledgerInvoiceId": InvoiceIDOf(w.umid(1)), "name": "Order 1042",
		"description": "Two coffees", "reference": "order-1042", "callbackUrl": "https://shop.example/hook",
	}
	if !reflect.DeepEqual(w.api[0].fields, want) {
		t.Fatalf("display copy = %v", w.api[0].fields)
	}
	if got := jsonKeys(t, w.api[0].body); !reflect.DeepEqual(got, []string{"owner", "ledgerInvoiceId", "name", "description", "reference", "callbackUrl"}) {
		t.Fatalf("display copy key order = %v", got)
	}
	if inv.ID != InvoiceIDOf(w.umid(1)) || inv.URL != "https://scanner.varnir.site/pay/abc" || inv.Path != "/pay/abc" {
		t.Fatalf("id/url/path = %s %s %s", inv.ID, inv.URL, inv.Path)
	}
	if inv.Address != "addr-a1" || inv.Chain != "niles" || inv.Token != "#native" {
		t.Fatalf("address/chain/token = %s %s %s", inv.Address, inv.Chain, inv.Token)
	}
	if inv.Amount != "25.5" || inv.RawAmount != "25500000" || inv.AmountAdjusted {
		t.Fatalf("amounts = %s %s %v", inv.Amount, inv.RawAmount, inv.AmountAdjusted)
	}
	if inv.WalletID != invW1 || inv.UMID != w.umid(1) || !inv.Registered || inv.ExpiresAt != exp {
		t.Fatalf("wallet/umid/registered = %s %s %v", inv.WalletID, inv.UMID, inv.Registered)
	}
	if len(inv.Wallets) != 1 || inv.Wallets[0].ID != invW1 {
		t.Fatalf("wallets = %+v", inv.Wallets)
	}
}

func TestATokenIsFoundBySymbolAndScaledAtItsDecimals(t *testing.T) {
	w := oneWallet(t)
	w.tokenDoc = `{"tokens":{"TRX-NILE":{"` + invUSDT + `":{"symbol":"USDT","decimals":6}},"SEP":{"1c7d":{"symbol":"USDT","decimals":6}}}}`
	inv := w.mustCreate(CreateInvoiceOptions{Chain: "niles", Name: "x", Amount: "2.5", Currency: "usdt"})
	in := invoiceOf(w.txAt(-1))
	if in["token"] != invUSDT || in["amount"] != "2500000" || inv.Token != invUSDT {
		t.Fatalf("invoice = %v, result token %s", in, inv.Token)
	}
}

func TestAnAmbiguousOrUnknownSymbolIsRefusedBeforeAnythingIsSigned(t *testing.T) {
	w := oneWallet(t)
	_, err := w.create(CreateInvoiceOptions{Chain: "niles", Name: "x", Amount: "1", Currency: "USDT"})
	wantCodeOf(t, err, ErrValidation)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}

func TestAnExplicitWalletIsReadFromTheLedgerAndMustBeTheAccounts(t *testing.T) {
	w := newInvoiceWorld(t)
	w.putWallet(invW2, map[string]any{"owner": strings.Repeat("f", 64)})
	_, err := w.create(CreateInvoiceOptions{WalletID: invW2, Name: "x", Amount: "1"})
	wantCodeOf(t, err, ErrNotOwner)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}

	w.putWallet(invW2, nil)
	inv := w.mustCreate(CreateInvoiceOptions{WalletID: invW2, Name: "x", Amount: "1"})
	if inv.Chain != "niles" || walletOfTx(w.txAt(-1)) != invW2 {
		t.Fatalf("chain %s wallet %s", inv.Chain, walletOfTx(w.txAt(-1)))
	}
}

func TestWithNoWalletOneIsClaimedOnceAndThenReused(t *testing.T) {
	w := newInvoiceWorld(t)
	w.mustCreate(nativeOpts("x", "1"))
	if !reflect.DeepEqual(w.claimed, []string{"niles"}) || walletOfTx(w.txAt(-1)) != invW3 {
		t.Fatalf("claimed %v wallet %s", w.claimed, walletOfTx(w.txAt(-1)))
	}
}

func TestNewWalletAlwaysClaims(t *testing.T) {
	w := oneWallet(t)
	o := nativeOpts("x", "1")
	o.NewWallet = true
	w.mustCreate(o)
	if !reflect.DeepEqual(w.claimed, []string{"niles"}) {
		t.Fatalf("claimed %v", w.claimed)
	}
}

// -- the same amount twice ----------------------------------------------------

func TestATakenAmountMovesToTheNextFreeOneAndSaysSo(t *testing.T) {
	w := oneWallet(t)
	w.openEntries(invW1, 0, "1000000", "1000001")
	o := nativeOpts("x", "1")
	o.OnAmountTaken = AmountTakenNextFree
	inv := w.mustCreate(o)
	if amountOfTx(w.txAt(-1)) != "1000002" {
		t.Fatalf("signed %s", amountOfTx(w.txAt(-1)))
	}
	if inv.Amount != "1.000002" || inv.RawAmount != "1000002" || !inv.AmountAdjusted {
		t.Fatalf("result = %s %s %v", inv.Amount, inv.RawAmount, inv.AmountAdjusted)
	}
}

func TestATakenAmountIsDeclinedByDefault(t *testing.T) {
	w := oneWallet(t)
	w.openEntries(invW1, 0, "1000000")
	_, err := w.create(nativeOpts("x", "1"))
	e := asError(t, err)
	if e.NextFreeAmount != "1000001" || len(w.sent) != 0 {
		t.Fatalf("next free %q sent %d", e.NextFreeAmount, len(w.sent))
	}
}

func TestAnExpiredEntryDoesNotClash(t *testing.T) {
	w := oneWallet(t)
	w.openEntries(invW1, now()-1, "1000000")
	inv := w.mustCreate(nativeOpts("x", "1"))
	if inv.RawAmount != "1000000" || inv.AmountAdjusted {
		t.Fatalf("result = %s %v", inv.RawAmount, inv.AmountAdjusted)
	}
}

func TestRefuseModeRaisesWithTheFreeAmountAndSignsNothing(t *testing.T) {
	w := oneWallet(t)
	w.openEntries(invW1, 0, "1000000")
	o := nativeOpts("x", "1")
	o.OnAmountTaken = AmountTakenRefuse
	_, err := w.create(o)
	if e := asError(t, err); e.NextFreeAmount != "1000001" || len(w.sent) != 0 {
		t.Fatalf("next free %q sent %d", e.NextFreeAmount, len(w.sent))
	}
}

func TestAClashTheLedgerNamesIsFollowed(t *testing.T) {
	// The wallet read was stale: the ledger refuses and names the free amount.
	w := oneWallet(t)
	w.refusals = []string{"Invoices - INVOICE_AMOUNT_TAKEN 1000001: an open invoice on this wallet already asks for 1000000"}
	o := nativeOpts("x", "1")
	o.OnAmountTaken = AmountTakenNextFree
	inv := w.mustCreate(o)
	if got := []string{amountOfTx(w.txAt(0)), amountOfTx(w.txAt(1))}; !reflect.DeepEqual(got, []string{"1000000", "1000001"}) {
		t.Fatalf("signed %v", got)
	}
	if !inv.AmountAdjusted || inv.RawAmount != "1000001" {
		t.Fatalf("result = %v %s", inv.AmountAdjusted, inv.RawAmount)
	}
}

func TestTheLedgersClashInRefuseModeIsRaisedAsItCame(t *testing.T) {
	w := oneWallet(t)
	w.refusals = []string{"Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"}
	o := nativeOpts("x", "1")
	o.OnAmountTaken = AmountTakenRefuse
	_, err := w.create(o)
	if e := asError(t, err); e.NextFreeAmount != "1000001" || len(w.sent) != 1 {
		t.Fatalf("next free %q sent %d", e.NextFreeAmount, len(w.sent))
	}
}

// -- other refusals -----------------------------------------------------------

func TestAFullWalletMovesToTheNextThenClaimsOne(t *testing.T) {
	w := newInvoiceWorld(t)
	w.list(invW1, invW2)
	w.putWallet(invW1, nil)
	w.putWallet(invW2, nil)
	full := "Invoices - INVOICE_WALLET_FULL: this wallet already has 20 open invoices; use another wallet, or cancel one"
	w.refusals = []string{full, full}
	inv := w.mustCreate(nativeOpts("x", "1"))
	if got := w.wallets(); !reflect.DeepEqual(got, []string{invW1, invW2, invW3}) {
		t.Fatalf("tried %v", got)
	}
	if !reflect.DeepEqual(w.claimed, []string{"niles"}) || inv.WalletID != invW3 {
		t.Fatalf("claimed %v wallet %s", w.claimed, inv.WalletID)
	}
}

func TestAFullExplicitWalletIsAnErrorNotANewWallet(t *testing.T) {
	w := newInvoiceWorld(t)
	w.putWallet(invW1, nil)
	w.refusals = []string{"Invoices - INVOICE_WALLET_FULL: x"}
	_, err := w.create(CreateInvoiceOptions{WalletID: invW1, Name: "x", Amount: "1"})
	if e := asError(t, err); !strings.Contains(e.Message, "INVOICE_WALLET_FULL") || len(w.claimed) != 0 {
		t.Fatalf("message %q claimed %v", e.Message, w.claimed)
	}
}

func TestAWalletThatCannotTakeInvoicesIsSkippedWithoutARequest(t *testing.T) {
	w := newInvoiceWorld(t)
	w.list(invW1, invW2)
	w.putWallet(invW1, map[string]any{"retired": true})
	w.putWallet(invW2, map[string]any{"depositFeeRule": map[string]any{"tenantId": "t"}})
	w.mustCreate(nativeOpts("x", "1"))
	if got := w.wallets(); !reflect.DeepEqual(got, []string{invW3}) {
		t.Fatalf("signed for %v", got)
	}
}

func TestATenancyMemberRefusedByTheLedgerIsNeverSentToAGateway(t *testing.T) {
	w := oneWallet(t)
	w.refusals = []string{"Invoices - this identity belongs to a tenancy: its invoices belong to that tenancy and carry its fees, so create them through the tenancy's gateway."}
	_, err := w.create(nativeOpts("x", "1"))
	if e := wantCodeOf(t, err, ErrContractRejected); !strings.HasPrefix(e.Message, "The ledger counts this identity as a tenancy member") || strings.Contains(e.Message, "prepare-invoice") {
		t.Fatalf("message %q", e.Message)
	}
	if len(w.api) != 0 {
		t.Fatal("the scanner was asked")
	}
}

func TestARefusalForWantOfALiveTenancyKeySaysMemberSignedInvoicesAreNotAllowed(t *testing.T) {
	w := oneWallet(t)
	w.refusals = []string{"Invoices - a tenancy invoice needs a live tenancy key's signature on the shard ($i.tenant): create it through the tenancy's gateway, or, if the tenancy allows member-signed invoices, name the shard in $o.tenant"}
	_, err := w.create(nativeOpts("x", "1"))
	if e := wantCodeOf(t, err, ErrContractRejected); !strings.HasPrefix(e.Message, "This identity belongs to a tenancy that does not allow member-signed invoices") {
		t.Fatalf("message %q", e.Message)
	}
}

func TestANonOwnerKeyIsNotOwner(t *testing.T) {
	w := oneWallet(t)
	w.refusals = []string{"Invoices - only the identity's own owner key may create an invoice"}
	_, err := w.create(nativeOpts("x", "1"))
	wantCodeOf(t, err, ErrNotOwner)
}

func TestNoInvoicesContractConfiguredPointsAtTheScannerFallback(t *testing.T) {
	w := newInvoiceWorld(t)
	w.client.InvoicesContract = ""
	_, err := w.create(nativeOpts("x", "1"))
	e := wantCodeOf(t, err, ErrValidation)
	if !strings.Contains(e.Message, "CreateScannerInvoice") || !strings.Contains(e.Message, "InvoicesContract") {
		t.Fatalf("message = %q", e.Message)
	}
	_, err = w.client.CancelInvoice(context.Background(), strings.Repeat("d4", 32))
	wantCodeOf(t, err, ErrValidation)
}

func TestBadInputIsRefusedBeforeAnyRequest(t *testing.T) {
	cases := map[string]CreateInvoiceOptions{
		"no name":             {Name: "", Amount: "1", Chain: "niles"},
		"no chain":            {Name: "x", Amount: "1"},
		"zero amount":         {Name: "x", Amount: "0", Chain: "niles"},
		"too many decimals":   {Name: "x", Amount: "1.0000001", Chain: "niles"},
		"expires in the past": {Name: "x", Amount: "1", Chain: "niles", ExpiresIn: -5 * time.Second},
		"beyond 90 days":      {Name: "x", Amount: "1", Chain: "niles", ExpiresIn: 91 * 24 * time.Hour},
		"both expiries":       {Name: "x", Amount: "1", Chain: "niles", ExpiresIn: 5 * time.Second, ExpiresAt: 1},
		"unknown mode":        {Name: "x", Amount: "1", Chain: "niles", OnAmountTaken: "pick"},
		"wallet and new":      {Name: "x", Amount: "1", WalletID: invW1, NewWallet: true},
		"unknown chain":       {Name: "x", Amount: "1", Chain: "nowhere"},
	}
	for name, o := range cases {
		t.Run(name, func(t *testing.T) {
			w := newInvoiceWorld(t)
			_, err := w.create(o)
			wantCodeOf(t, err, ErrValidation)
			if len(w.sent) != 0 || len(w.api) != 0 || len(w.claimed) != 0 {
				t.Fatalf("a request was made: sent %d api %d claimed %v", len(w.sent), len(w.api), w.claimed)
			}
		})
	}
}

func TestExpiresInSetsTheInvoicesExpiry(t *testing.T) {
	w := oneWallet(t)
	at := now()
	o := nativeOpts("x", "1")
	o.ExpiresIn = time.Hour
	inv := w.mustCreate(o)
	if d := inv.ExpiresAt - (at + 3_600_000); d < -5_000 || d > 5_000 {
		t.Fatalf("expires %d, want about %d", inv.ExpiresAt, at+3_600_000)
	}
	if int64(invoiceOf(w.txAt(-1))["expires"].(float64)) != inv.ExpiresAt {
		t.Fatal("the signed expiry differs from the result's")
	}
}

// -- the display copy ---------------------------------------------------------

func TestARefusedRegistrationStillReturnsTheInvoiceThatExists(t *testing.T) {
	w := oneWallet(t)
	w.apiRefusals = []string{"This reference id is already in use by another invoice."}
	o := nativeOpts("x", "1")
	o.Reference = "dup"
	inv := w.mustCreate(o)
	if len(w.sent) != 1 || inv.Registered || !strings.Contains(inv.RegistrationError, "already in use") || inv.ID != InvoiceIDOf(w.umid(1)) {
		t.Fatalf("sent %d registered %v err %q", len(w.sent), inv.Registered, inv.RegistrationError)
	}
	// Fix the reference and register again: the ledger invoice is not created twice.
	shown, err := w.client.RegisterInvoice(context.Background(), inv.ID, RegisterInvoiceOptions{Name: "x", Reference: "other"})
	if err != nil || shown == nil || len(w.sent) != 1 || w.api[len(w.api)-1].fields["ledgerInvoiceId"] != inv.ID {
		t.Fatalf("register again: %v %v sent %d", shown, err, len(w.sent))
	}
}

func TestRegistrationWaitsForTheScannerToSeeTheInvoice(t *testing.T) {
	w := oneWallet(t)
	w.apiRefusals = []string{
		"No such invoice on the ledger. If you have just created it, it may not have reached every node yet; try again.",
		"The ledger could not be read just now; try again.",
	}
	inv := w.mustCreate(nativeOpts("x", "1"))
	if !inv.Registered || len(w.api) != 1 || len(w.sent) != 1 {
		t.Fatalf("registered %v api %d sent %d", inv.Registered, len(w.api), len(w.sent))
	}
}

func TestRegistrationWaitsForANewWalletAndTheCreatingTransaction(t *testing.T) {
	for _, lag := range []string{
		"The invoice's wallet is not one of this identity's wallets here.",
		"The transaction that created that stream is not on the ledger.",
	} {
		t.Run(lag[:30], func(t *testing.T) {
			w := newInvoiceWorld(t)
			w.apiRefusals = []string{lag, lag}
			inv := w.mustCreate(nativeOpts("x", "1"))
			if !inv.Registered || len(w.sent) != 1 {
				t.Fatalf("registered %v sent %d", inv.Registered, len(w.sent))
			}
		})
	}
}

func TestAWrongInvoiceIdWaitsTheWholeBoundedRetryThenIsUnregistered(t *testing.T) {
	w := oneWallet(t)
	for i := 0; i < invoiceRegisterRetries+5; i++ {
		w.apiRefusals = append(w.apiRefusals, "No such invoice on the ledger.")
	}
	inv := w.mustCreate(nativeOpts("x", "1"))
	if inv.Registered || len(w.apiRefusals) != 4 {
		t.Fatalf("registered %v, refusals left %d (want 9 asks of 13, 4 left)", inv.Registered, len(w.apiRefusals))
	}
}

func TestA200WithANonJSONBodyIsAVarnirError(t *testing.T) {
	w := newInvoiceWorld(t)
	w.apiRawBody = "<html>oops</html>"
	_, err := w.client.RegisterInvoice(context.Background(), strings.Repeat("a", 64), RegisterInvoiceOptions{Name: "x"})
	asError(t, err)
}

// -- cancel -------------------------------------------------------------------

var invINV = strings.Repeat("d4", 32)

func invoiceDoc(w *invoiceWorld, extra map[string]any) map[string]any {
	doc := map[string]any{"kind": "varnir.invoice", "state": "open", "creator": vecIdentity, "wallet": invW1}
	for k, v := range extra {
		doc[k] = v
	}
	return doc
}

func (w *invoiceWorld) cancel(id string) (*InvoiceCancel, error) {
	return w.client.CancelInvoice(context.Background(), id)
}

func TestCancelBuildsAndSignsTheLedgerCancel(t *testing.T) {
	w := newInvoiceWorld(t)
	w.streams[invINV] = invoiceDoc(w, nil)
	result, err := w.cancel(invINV)
	if err != nil {
		t.Fatal(err)
	}
	s := w.sent[0]
	if got := jsonKeys(t, s.txRaw); !reflect.DeepEqual(got, []string{"$namespace", "$contract", "$entry", "$i", "$o", "$expire"}) {
		t.Fatalf("key order = %v", got)
	}
	if s.tx["$entry"] != "cancel" || s.tx["$contract"] != invContract+"@1" {
		t.Fatalf("tx = %v", s.tx)
	}
	if !reflect.DeepEqual(s.tx["$i"], map[string]any{"owner": map[string]any{"$stream": vecIdentity}}) {
		t.Fatalf("$i = %v", s.tx["$i"])
	}
	if !reflect.DeepEqual(s.tx["$o"], map[string]any{"invoice": map[string]any{"$stream": invINV}, "wallet": map[string]any{"$stream": invW1}}) {
		t.Fatalf("$o = %v", s.tx["$o"])
	}
	if len(s.sigs) != 1 || s.sigs[vecIdentity] == nil || !VerifyPayload(s.txRaw, s.sigs[vecIdentity].(string), w.client.PublicKey) {
		t.Fatalf("$sigs = %v", s.sigs)
	}
	if result.ID != invINV || result.UMID != w.umid(1) || len(w.api) != 0 {
		t.Fatalf("result %+v api %d", result, len(w.api))
	}
}

func TestCancelRefusesBeforeSigning(t *testing.T) {
	cases := []struct {
		name string
		doc  func(w *invoiceWorld) map[string]any
		code ErrorCode
	}{
		{"missing", func(w *invoiceWorld) map[string]any { return nil }, ErrNotFound},
		{"not an invoice", func(w *invoiceWorld) map[string]any { return map[string]any{"kind": "varnir.wallet"} }, ErrNotFound},
		{"someone else's", func(w *invoiceWorld) map[string]any {
			return invoiceDoc(w, map[string]any{"creator": strings.Repeat("f", 64)})
		}, ErrNotOwner},
		{"paid", func(w *invoiceWorld) map[string]any { return invoiceDoc(w, map[string]any{"state": "paid"}) }, ErrAlreadySettled},
		{"cancelled", func(w *invoiceWorld) map[string]any { return invoiceDoc(w, map[string]any{"state": "cancelled"}) }, ErrAlreadySettled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newInvoiceWorld(t)
			if doc := tc.doc(w); doc != nil {
				w.streams[invINV] = doc
			}
			_, err := w.cancel(invINV)
			wantCodeOf(t, err, tc.code)
			if len(w.sent) != 0 {
				t.Fatal("something was signed")
			}
		})
	}
}

func TestCancelWants64HexID(t *testing.T) {
	w := newInvoiceWorld(t)
	_, err := w.cancel("INV123")
	wantCodeOf(t, err, ErrValidation)
}

// -- retry safety (H1, H2) -----------------------------------------------------

func TestARetryAfterALostReplyReturnsTheCommittedInvoice(t *testing.T) {
	for _, mode := range []AmountTakenMode{AmountTakenRefuse, AmountTakenNextFree} {
		t.Run(string(mode), func(t *testing.T) {
			w, fixed := retryWorld(t)
			w.loseReply = 1
			o := nativeOpts("x", "1")
			o.FixedExpireAt, o.OnAmountTaken = fixed, mode
			_, err := w.create(o)
			wantCodeOf(t, err, ErrNodeUnreachable)
			if len(w.sent) != 1 {
				t.Fatalf("sent %d", len(w.sent))
			}
			// The fake wallet now records the commit, as the ledger does.
			if len(w.openOf(invW1)) != 1 {
				t.Fatal("the commit was not recorded")
			}
			inv := w.mustCreate(o)
			if len(w.sent) != 1 {
				t.Fatal("a second create was signed")
			}
			if inv.ID != InvoiceIDOf(w.umid(1)) || inv.RawAmount != "1000000" || inv.AmountAdjusted {
				t.Fatalf("result = %s %s %v", inv.ID, inv.RawAmount, inv.AmountAdjusted)
			}
			if w.api[len(w.api)-1].fields["ledgerInvoiceId"] != inv.ID {
				t.Fatal("the display copy was not registered on the retry")
			}
		})
	}
}

func TestWithoutAFixedExpiryASameAmountCallIsAClashNotAMatch(t *testing.T) {
	w, _ := retryWorld(t)
	w.mustCreate(nativeOpts("x", "1"))
	_, err := w.create(nativeOpts("x", "1"))
	if e := asError(t, err); e.NextFreeAmount != "1000001" || len(w.sent) != 1 {
		t.Fatalf("next free %q sent %d", e.NextFreeAmount, len(w.sent))
	}
}

func TestADifferentInvoiceAtTheAmountIsNeverTakenForTheRetry(t *testing.T) {
	w, fixed := retryWorld(t)
	o := nativeOpts("x", "1")
	o.ExpiresIn = time.Hour
	w.mustCreate(o)
	o2 := nativeOpts("x", "1")
	o2.FixedExpireAt = fixed
	_, err := w.create(o2)
	if e := asError(t, err); e.NextFreeAmount != "1000001" {
		t.Fatalf("error = %v", err)
	}
}

func TestARefusalAfterATransportFailureIsAnUnknownOutcomeNotAResign(t *testing.T) {
	for _, message := range []string{
		"Invoices - INVOICE_AMOUNT_TAKEN 1000001: x",
		"Invoices - INVOICE_WALLET_FULL: x",
		"Invoices - the wallet cannot take an invoice: the wallet is retired",
	} {
		for _, mode := range []AmountTakenMode{AmountTakenRefuse, AmountTakenNextFree} {
			t.Run(message[11:30]+"/"+string(mode), func(t *testing.T) {
				w := newInvoiceWorld(t)
				w.list(invW1, invW2)
				w.putWallet(invW1, nil)
				w.putWallet(invW2, nil)
				w.refusals, w.refusalsAfterTransport = []string{message}, true
				o := nativeOpts("x", "1")
				o.OnAmountTaken = mode
				_, err := w.create(o)
				wantCodeOf(t, err, ErrOutcomeUnknown)
				if len(w.sent) != 1 {
					t.Fatalf("nothing was to be signed again, no other wallet tried: sent %d", len(w.sent))
				}
			})
		}
	}
}

func TestARefusalAfterATransportFailureFindsOurOwnCommit(t *testing.T) {
	// The earlier node committed; the next node refused the duplicate as a clash.
	w, fixed := retryWorld(t)
	w.commitThen, w.commitThenAfter = "Invoices - INVOICE_AMOUNT_TAKEN 1000001: x", true
	o := nativeOpts("x", "1")
	o.FixedExpireAt, o.OnAmountTaken = fixed, AmountTakenNextFree
	inv := w.mustCreate(o)
	if inv.ID != InvoiceIDOf(w.umid(1)) || inv.AmountAdjusted || len(w.sent) != 1 {
		t.Fatalf("id %s adjusted %v sent %d", inv.ID, inv.AmountAdjusted, len(w.sent))
	}
}

func TestACleanClashIsStillFollowedWhenNoNodeFailed(t *testing.T) {
	w := oneWallet(t)
	w.refusals = []string{"Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"}
	o := nativeOpts("x", "1")
	o.OnAmountTaken = AmountTakenNextFree
	inv := w.mustCreate(o)
	if inv.RawAmount != "1000001" || len(w.sent) != 2 {
		t.Fatalf("raw %s sent %d", inv.RawAmount, len(w.sent))
	}
}

func TestACommittedCreateWithNoUmidIsAnUnknownOutcome(t *testing.T) {
	w := oneWallet(t)
	w.noUmid = true
	_, err := w.create(nativeOpts("x", "1"))
	wantCodeOf(t, err, ErrOutcomeUnknown)
	if len(w.api) != 0 {
		t.Fatal("registered without an id")
	}
}

// -- wallets: lazy reads and the contract's own checks -------------------------

func TestWalletStateIsReadOneWalletAtATime(t *testing.T) {
	w := newInvoiceWorld(t)
	w.list(invW1, invW2, invW3)
	for _, id := range []string{invW1, invW2, invW3} {
		w.putWallet(id, nil)
	}
	w.mustCreate(nativeOpts("x", "1"))
	for _, r := range w.reads {
		if r == invW2 || r == invW3 {
			t.Fatalf("read %s: reads were %v", r, w.reads)
		}
	}
}

func TestAPresentFieldCountsEvenWhenNullAsTheContractReadsIt(t *testing.T) {
	w := newInvoiceWorld(t)
	w.list(invW1, invW2)
	w.putWallet(invW1, map[string]any{"retired": nil})
	w.putWallet(invW2, map[string]any{"depositFeeRule": nil}) // null is allowed here, as in the contract
	w.mustCreate(nativeOpts("x", "1"))
	if walletOfTx(w.txAt(-1)) != invW2 {
		t.Fatalf("signed for %s", walletOfTx(w.txAt(-1)))
	}
}

func TestOtherUnusableWalletsAreSkipped(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"gas": {"role": "gas"}, "utxo": {"type": "utxo"}, "book": {"utxoBook": map[string]any{}},
		"signed": {"signed": 1}, "advanced": {"mpcProtocol": "mpc2"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newInvoiceWorld(t)
			w.list(invW1, invW2)
			w.putWallet(invW1, extra)
			w.putWallet(invW2, nil)
			w.mustCreate(nativeOpts("x", "1"))
			if walletOfTx(w.txAt(-1)) != invW2 {
				t.Fatalf("signed for %s", walletOfTx(w.txAt(-1)))
			}
		})
	}
}

func TestALedgerLifecycleRefusalOnTheReusePathTriesTheNextWallet(t *testing.T) {
	w := newInvoiceWorld(t)
	w.list(invW1, invW2)
	w.putWallet(invW1, nil)
	w.putWallet(invW2, nil)
	w.refusals = []string{"Invoices - the wallet cannot take an invoice: the Advanced wallet has no canary signature or signed DiffConsensus proof yet"}
	inv := w.mustCreate(nativeOpts("x", "1"))
	if inv.WalletID != invW2 || len(w.sent) != 2 {
		t.Fatalf("wallet %s sent %d", inv.WalletID, len(w.sent))
	}
}

// -- re-review probes P1 to P5 -------------------------------------------------

var invFOREIGN = strings.Repeat("f0", 32)

// foreignOpen puts another identity's open invoice at an amount.
func (w *invoiceWorld) foreignOpen(wid, amount string, expires int64) {
	if expires == 0 {
		expires = now() + 3_600_000
	}
	w.openOf(wid)[InvoiceIndexKey("TRX-NILE", "#native", amount)] = map[string]any{"invoiceId": invFOREIGN + amount, "expires": expires}
	w.streams[invFOREIGN+amount] = map[string]any{
		"kind": "varnir.invoice", "state": "open", "creator": strings.Repeat("e", 64), "wallet": wid,
		"network": "TRX-NILE", "token": "#native", "amount": amount, "expires": expires,
	}
}

func TestP1ARetryFindsOurInvoiceAtAnAdjustedAmount(t *testing.T) {
	w, fixed := retryWorld(t)
	w.foreignOpen(invW1, "1000000", 0)
	w.loseReply = 1
	o := nativeOpts("x", "1")
	o.FixedExpireAt, o.OnAmountTaken = fixed, AmountTakenNextFree
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	if amountOfTx(w.txAt(-1)) != "1000001" {
		t.Fatalf("signed %s", amountOfTx(w.txAt(-1)))
	}
	inv := w.mustCreate(o)
	if len(w.sent) != 1 {
		t.Fatal("a second invoice was signed")
	}
	if inv.RawAmount != "1000001" || !inv.AmountAdjusted || inv.ID != InvoiceIDOf(w.umid(1)) {
		t.Fatalf("result = %s %v %s", inv.RawAmount, inv.AmountAdjusted, inv.ID)
	}
}

func TestP2TwoUnrelatedCallsWithTheSameExpiryNeverShareAnInvoice(t *testing.T) {
	w, _ := retryWorld(t)
	at := now() + 3_600_000
	a := nativeOpts("alice", "1")
	a.ExpiresAt = at
	alice := w.mustCreate(a)
	b := nativeOpts("bob", "1")
	b.ExpiresAt = at
	_, err := w.create(b)
	if e := asError(t, err); e.NextFreeAmount != "1000001" {
		t.Fatalf("error = %v", err)
	}
	if len(w.api) != 1 || w.api[0].fields["name"] != "alice" || alice.ID != w.api[0].fields["ledgerInvoiceId"] {
		t.Fatalf("api = %+v", w.api)
	}
	// Even in next_free mode bob gets his own invoice at the next amount.
	b.OnAmountTaken = AmountTakenNextFree
	bob := w.mustCreate(b)
	if bob.ID == alice.ID || bob.RawAmount != "1000001" {
		t.Fatalf("bob = %s %s", bob.ID, bob.RawAmount)
	}
}

func TestAMatchingLookingInvoiceWithOtherTermsIsNotOurs(t *testing.T) {
	for name, change := range map[string]map[string]any{
		"creator": {"creator": strings.Repeat("e", 64)}, "paid": {"state": "paid"}, "cancelled": {"state": "cancelled"},
		"wallet": {"wallet": invW2}, "expires": {"expires": 5}, "kind": {"kind": "varnir.wallet"},
		"network": {"network": "SEP"}, "token": {"token": "9b28202c90af764ffa36279857a6d7cd928bb06c"},
	} {
		t.Run(name, func(t *testing.T) {
			w, fixed := retryWorld(t)
			o := nativeOpts("x", "1")
			o.FixedExpireAt = fixed
			w.mustCreate(o)
			doc := w.streams[InvoiceIDOf(w.umid(1))]
			for k, v := range change {
				doc[k] = v
			}
			_, err := w.create(o)
			if e := asError(t, err); e.NextFreeAmount != "1000001" || len(w.sent) != 1 {
				t.Fatalf("error %v sent %d", err, len(w.sent))
			}
		})
	}
}

func TestTheAmountLimitIs30Digits(t *testing.T) {
	w := oneWallet(t)
	w.mustCreate(nativeOpts("x", strings.Repeat("9", 24)))           // 30 digits raw
	_, err := w.create(nativeOpts("x", "1"+strings.Repeat("0", 24))) // 31 digits raw
	wantCodeOf(t, err, ErrValidation)
	if len(w.sent) != 1 {
		t.Fatalf("sent %d", len(w.sent))
	}
}

func TestP4AnyRefusalAfterATransportFailureIsUnknownWithoutOurCommit(t *testing.T) {
	for _, message := range []string{"Transaction Exists", "Stream position stale", "Invoices - something else entirely"} {
		t.Run(message, func(t *testing.T) {
			w, fixed := retryWorld(t)
			w.refusals, w.refusalsAfterTransport = []string{message}, true
			o := nativeOpts("x", "1")
			o.FixedExpireAt = fixed
			_, err := w.create(o)
			wantCodeOf(t, err, ErrOutcomeUnknown)
			if len(w.sent) != 1 {
				t.Fatalf("sent %d", len(w.sent))
			}
		})
	}
}

func TestP4AnyRefusalAfterATransportFailureReturnsOurCommitWhenItIsThere(t *testing.T) {
	w, fixed := retryWorld(t)
	w.commitThen, w.commitThenAfter = "Transaction Exists", true
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	inv := w.mustCreate(o)
	if inv.ID != InvoiceIDOf(w.umid(1)) || len(w.sent) != 1 {
		t.Fatalf("id %s sent %d", inv.ID, len(w.sent))
	}
}

func TestP4WithoutTheRetryTokenThereIsNoLookupOnlyUnknown(t *testing.T) {
	w, _ := retryWorld(t)
	w.commitThen, w.commitThenAfter = "Transaction Exists", true
	_, err := w.create(nativeOpts("x", "1"))
	wantCodeOf(t, err, ErrOutcomeUnknown)
	if len(w.sent) != 1 {
		t.Fatalf("sent %d", len(w.sent))
	}
}

func TestP3ACleanClashOnARetryIsCheckedAgainstAFreshRead(t *testing.T) {
	// The wallet read before signing was stale; the ledger says taken because of our own commit.
	for _, mode := range []AmountTakenMode{AmountTakenRefuse, AmountTakenNextFree} {
		t.Run(string(mode), func(t *testing.T) {
			w, fixed := retryWorld(t)
			w.commitThen = "Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"
			o := nativeOpts("x", "1")
			o.FixedExpireAt, o.OnAmountTaken = fixed, mode
			inv := w.mustCreate(o)
			if len(w.sent) != 1 || inv.ID != InvoiceIDOf(w.umid(1)) || inv.AmountAdjusted {
				t.Fatalf("sent %d id %s adjusted %v", len(w.sent), inv.ID, inv.AmountAdjusted)
			}
		})
	}
}

func TestP3ACleanClashOnARetryWithAnUnreadableWalletIsUnknown(t *testing.T) {
	w, fixed := retryWorld(t)
	w.onSubmit = func(map[string]any) { w.unreadable[invW1] = true }
	w.refusals = []string{"Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"}
	o := nativeOpts("x", "1")
	o.FixedExpireAt, o.OnAmountTaken = fixed, AmountTakenNextFree
	_, err := w.create(o)
	wantCodeOf(t, err, ErrOutcomeUnknown)
}

func TestARetryThatCannotReadTheWalletSignsNothing(t *testing.T) {
	w, fixed := retryWorld(t)
	w.unreadable[invW1] = true
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	_, err := w.create(o)
	wantCodeOf(t, err, ErrOutcomeUnknown)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}

func TestP5ARetryIsRefusedTogetherWithNewWallet(t *testing.T) {
	w := newInvoiceWorld(t)
	o := nativeOpts("x", "1")
	o.NewWallet, o.FixedExpireAt = true, now()+60_000
	_, err := w.create(o)
	wantCodeOf(t, err, ErrValidation)
	if len(w.sent) != 0 || len(w.claimed) != 0 {
		t.Fatalf("sent %d claimed %v", len(w.sent), w.claimed)
	}
}

func TestP5ARetryWhoseFirstWalletIsNowFullStillFindsItsInvoice(t *testing.T) {
	w, fixed := retryWorld(t)
	w.list(invW2)
	w.putWallet(invW2, nil)
	w.loseReply = 1
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	far := now() + 3_600_000
	for n := 0; n < 19; n++ {
		w.openOf(invW1)["niles:#native:"+i64s(int64(n))] = map[string]any{"invoiceId": "i" + i64s(int64(n)), "expires": far}
	}
	w.refusals = []string{"Invoices - INVOICE_WALLET_FULL: x"} // a create at W1 would now be refused clean
	inv := w.mustCreate(o)
	if len(w.sent) != 1 || inv.ID != InvoiceIDOf(w.umid(1)) {
		t.Fatalf("sent %d id %s", len(w.sent), inv.ID)
	}
}

func TestP5ARetryFindsTheInvoiceOnALaterWallet(t *testing.T) {
	w, fixed := retryWorld(t)
	w.list(invW2)
	w.putWallet(invW2, nil)
	w.refusals = []string{"Invoices - INVOICE_WALLET_FULL: x"}
	w.loseReply = 1
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	if got := w.wallets(); !reflect.DeepEqual(got, []string{invW1, invW2}) {
		t.Fatalf("tried %v", got)
	}
	inv := w.mustCreate(o)
	if len(w.sent) != 2 || inv.WalletID != invW2 {
		t.Fatalf("sent %d wallet %s", len(w.sent), inv.WalletID)
	}
}

func TestCancelAfterATransportFailureIsDoneOrUnknown(t *testing.T) {
	w := newInvoiceWorld(t)
	w.streams[invINV] = invoiceDoc(w, nil)
	w.refusals, w.refusalsAfterTransport = []string{"Invoices - this invoice is cancelled, not open"}, true
	_, err := w.cancel(invINV)
	wantCodeOf(t, err, ErrOutcomeUnknown)

	// The first node did commit the cancel: the fresh read says so.
	w.refusals = []string{"Invoices - this invoice is cancelled, not open"}
	w.onSubmit = func(map[string]any) {
		w.streams[invINV] = invoiceDoc(w, map[string]any{"state": "cancelled", "closedUmid": "umid-c"})
	}
	done, err := w.cancel(invINV)
	if err != nil || done.ID != invINV || done.UMID != "umid-c" {
		t.Fatalf("done = %+v, %v", done, err)
	}
}

// -- final-check scenarios (one simple rule: scan all open entries) -------------

func TestR1ANeighbourFreedBeforeTheRetryDoesNotHideOurInvoice(t *testing.T) {
	w, fixed := retryWorld(t)
	w.foreignOpen(invW1, "1000000", 0)
	w.loseReply = 1
	o := nativeOpts("x", "1")
	o.FixedExpireAt, o.OnAmountTaken = fixed, AmountTakenNextFree
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	// The foreign invoice below ours is cancelled/paid/expired: 1000000 is free again.
	delete(w.openOf(invW1), InvoiceIndexKey("TRX-NILE", "#native", "1000000"))
	inv := w.mustCreate(o)
	if len(w.sent) != 1 {
		t.Fatal("a second invoice at 1000000 was signed")
	}
	if inv.ID != InvoiceIDOf(w.umid(1)) || inv.RawAmount != "1000001" || !inv.AmountAdjusted {
		t.Fatalf("result = %s %s %v", inv.ID, inv.RawAmount, inv.AmountAdjusted)
	}
}

func TestR1OurInvoiceIsFoundWhateverAmountItWasSignedAt(t *testing.T) {
	// The asked amount is free, our invoice sits far above it: the scan does not walk from the asked amount.
	w, fixed := retryWorld(t)
	for _, a := range []string{"1000000", "1000001", "1000002"} {
		w.foreignOpen(invW1, a, 0)
	}
	w.loseReply = 1
	o := nativeOpts("x", "1")
	o.FixedExpireAt, o.OnAmountTaken = fixed, AmountTakenNextFree
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	if amountOfTx(w.txAt(-1)) != "1000003" {
		t.Fatalf("signed %s", amountOfTx(w.txAt(-1)))
	}
	for _, gone := range []string{"1000000", "1000001", "1000002"} {
		delete(w.openOf(invW1), InvoiceIndexKey("TRX-NILE", "#native", gone))
	}
	inv := w.mustCreate(o)
	if len(w.sent) != 1 || inv.RawAmount != "1000003" {
		t.Fatalf("sent %d raw %s", len(w.sent), inv.RawAmount)
	}
}

func TestR2ARetryNeverClaimsAWalletAndTheFirstCallNamesTheOneItClaimed(t *testing.T) {
	w := newInvoiceWorld(t)
	w.listLag = true
	w.loseReply = 1
	_, err := w.create(nativeOpts("x", "1")) // no token: may claim
	first := asError(t, err)
	if !reflect.DeepEqual(w.claimed, []string{"niles"}) || first.WalletID != invW3 {
		t.Fatalf("claimed %v wallet_id %q", w.claimed, first.WalletID)
	}

	o := nativeOpts("x", "1")
	o.FixedExpireAt = now() + 120_000
	_, err = w.create(o)
	retry := wantCodeOf(t, err, ErrValidation) // not retryable: an automated retry would loop
	if !strings.Contains(retry.Message, "WalletID") {
		t.Fatalf("message = %q", retry.Message)
	}
	if len(w.claimed) != 1 || len(w.sent) != 1 {
		t.Fatalf("a retry claims nothing: claimed %v sent %d", w.claimed, len(w.sent))
	}
}

func TestR2ARetryWithTheWalletIDReadsThatWalletEvenWhenTheIndexLags(t *testing.T) {
	w := newInvoiceWorld(t)
	w.listLag = true
	w.putWallet(invW3, nil)
	fixed := now() + 120_000
	w.loseReply = 1
	o := CreateInvoiceOptions{WalletID: invW3, Name: "x", Amount: "1", FixedExpireAt: fixed}
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	inv := w.mustCreate(o)
	if len(w.sent) != 1 || inv.ID != InvoiceIDOf(w.umid(1)) {
		t.Fatalf("sent %d id %s", len(w.sent), inv.ID)
	}
}

func TestR2WithTheTokenAndEveryWalletFullNothingIsClaimed(t *testing.T) {
	w, fixed := retryWorld(t)
	far := now() + 3_600_000
	idx := map[string]any{}
	for n := 0; n < 20; n++ {
		id := "i" + i64s(int64(n))
		idx["niles:#native:"+i64s(int64(n))] = map[string]any{"invoiceId": id, "expires": far}
		w.streams[id] = map[string]any{"kind": "varnir.invoice", "state": "open", "creator": strings.Repeat("e", 64)}
	}
	w.putWallet(invW1, map[string]any{"openInvoices": idx})
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	_, err := w.create(o)
	wantCodeOf(t, err, ErrValidation)
	if len(w.claimed) != 0 {
		t.Fatalf("claimed %v", w.claimed)
	}
}

func TestR3AnExplicitExpiryAndTheRetryTokenAreRefusedTogether(t *testing.T) {
	w, _ := retryWorld(t)
	o := nativeOpts("x", "1")
	o.ExpiresAt, o.FixedExpireAt = now()+3_600_000, now()+60_000
	_, err := w.create(o)
	wantCodeOf(t, err, ErrValidation)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}

func TestR3ARetryTokenTooFarAheadIsRefused(t *testing.T) {
	w, _ := retryWorld(t)
	o := nativeOpts("x", "1")
	o.FixedExpireAt = now() + 31*60_000
	_, err := w.create(o)
	wantCodeOf(t, err, ErrValidation)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}

func TestM3AMissJustAfterTheTokenIsUnknownAndNamesTheTimeToWait(t *testing.T) {
	w, fixed := retryWorld(t)
	invoiceNowMs = func() int64 { return fixed + 5_000 }
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	_, err := w.create(o)
	e := wantCodeOf(t, err, ErrOutcomeUnknown)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
	if want := int64(fixed + 25*60_000 + 60_000); !strings.Contains(e.Message, i64s(want)) {
		t.Fatalf("message %q does not name %d", e.Message, want)
	}
}

func i64s(n int64) string { return strconv.FormatInt(n, 10) }

func TestM3AMissIsDefiniteOnly25MinutesAndASkewMarginAfterTheToken(t *testing.T) {
	for _, tc := range []struct {
		afterMs int64
		code    ErrorCode
	}{
		{25*60_000 + 59_999, ErrOutcomeUnknown},
		{25*60_000 + 60_000, ErrNotFound},
	} {
		t.Run(i64s(tc.afterMs), func(t *testing.T) {
			w, fixed := retryWorld(t)
			invoiceNowMs = func() int64 { return fixed + tc.afterMs }
			o := nativeOpts("x", "1")
			o.FixedExpireAt = fixed
			_, err := w.create(o)
			e := wantCodeOf(t, err, tc.code)
			assertNoFalseNothingCommitted(t, e)
			if len(w.sent) != 0 {
				t.Fatal("something was signed")
			}
		})
	}
}

// assertNoFalseNothingCommitted: a miss on the open-invoice index never says
// nothing was committed or that a new token is safe without a check.
func assertNoFalseNothingCommitted(t *testing.T, e *Error) {
	t.Helper()
	low := strings.ToLower(e.Message)
	if strings.Contains(low, "nothing was committed") || strings.Contains(low, "is safe") {
		t.Fatalf("false claim in %q", e.Message)
	}
	if e.Code == ErrNotFound && !strings.Contains(e.Message, "ListInvoices") {
		t.Fatalf("does not tell to check ListInvoices: %q", e.Message)
	}
}

func TestAPastTokenMissAfterThePaidOrExpiredInvoiceLeftTheIndexDoesNotClaimNothingWasCommitted(t *testing.T) {
	w, fixed := retryWorld(t)
	w.loseReply = 1
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	// It was committed, then paid inside the window: it leaves the open index.
	for k := range w.openOf(invW1) {
		delete(w.openOf(invW1), k)
	}
	for _, after := range []int64{10 * 60_000, 40 * 60_000} {
		invoiceNowMs = func() int64 { return fixed + after }
		_, err := w.create(o)
		e := asError(t, err)
		if e.Code != ErrOutcomeUnknown && e.Code != ErrNotFound {
			t.Fatalf("code %s", e.Code)
		}
		assertNoFalseNothingCommitted(t, e)
	}
	if len(w.sent) != 1 {
		t.Fatalf("signed again: %d", len(w.sent))
	}
}

func TestARegistryWithDecimalsOutOfRangeIsRefused(t *testing.T) {
	for _, d := range []string{"37", "-1"} {
		w := oneWallet(t)
		// 37 decimals scale this amount to raw 1, which passes every other check.
		w.tokenDoc = `{"tokens":{"TRX-NILE":{"` + invUSDT + `":{"symbol":"USDT","decimals":` + d + `}}}}`
		_, err := w.create(CreateInvoiceOptions{Chain: "niles", Name: "x", Amount: "0.0000000000000000000000000000000000001", Currency: "USDT"})
		wantCodeOf(t, err, ErrValidation)
		if len(w.sent) != 0 {
			t.Fatal("something was signed")
		}
	}
}

func TestAnAbsentRegistryOnAgreedNodesIsValidationNotRetryable(t *testing.T) {
	w := oneWallet(t)
	w.tokenDoc = ""
	_, err := w.create(CreateInvoiceOptions{Chain: "niles", Name: "x", Amount: "1", Currency: "USDT"})
	e := wantCodeOf(t, err, ErrValidation)
	if e.Retryable || len(w.sent) != 0 {
		t.Fatalf("retryable %v sent %d", e.Retryable, len(w.sent))
	}
}

func TestTheRegistryIsNeverReadFromTheGatewayEvenWithFallbackOn(t *testing.T) {
	w := oneWallet(t)
	w.tokenDoc = usdtRegistry
	w.client.NodeReadGatewayFallback = true
	w.unreadable[vecRegistryStream] = true // the node fails; the gateway would serve it
	_, err := w.create(CreateInvoiceOptions{Chain: "niles", Name: "x", Amount: "1", Currency: "USDT"})
	wantCodeOf(t, err, ErrNodeUnreachable)
	if w.gatewayReads != 0 || len(w.sent) != 0 {
		t.Fatalf("gateway reads %d sent %d", w.gatewayReads, len(w.sent))
	}
}

func TestM3ATokenInThePastReturnsTheInvoiceALateCommitMade(t *testing.T) {
	w, fixed := retryWorld(t)
	w.loseReply = 1
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	// The timed-out node committed late; the token (the transaction's $expire) has passed.
	invoiceNowMs = func() int64 { return fixed + 5_000 }
	inv := w.mustCreate(o)
	if inv.ID != InvoiceIDOf(w.umid(1)) || len(w.sent) != 1 {
		t.Fatalf("id %s sent %d", inv.ID, len(w.sent))
	}
}

func TestH1TwoDifferentRequestsSharingATokenAreNotTakenForEachOther(t *testing.T) {
	w, fixed := retryWorld(t)
	a := nativeOpts("alice", "1")
	a.Reference, a.FixedExpireAt = "a", fixed
	alice := w.mustCreate(a)
	for _, mode := range []AmountTakenMode{AmountTakenRefuse, AmountTakenNextFree} {
		b := nativeOpts("bob", "2")
		b.Reference, b.FixedExpireAt, b.OnAmountTaken = "b", fixed, mode
		_, err := w.create(b)
		e := wantCodeOf(t, err, ErrValidation)
		if !strings.Contains(e.Message, "unique per logical request") {
			t.Fatalf("message = %q", e.Message)
		}
	}
	if len(w.sent) != 1 {
		t.Fatalf("sent %d", len(w.sent))
	}
	if len(w.api) != 1 || w.api[0].fields["name"] != "alice" || alice.ID != w.api[0].fields["ledgerInvoiceId"] {
		t.Fatalf("alice's display copy was overwritten: %+v", w.api)
	}
}

func TestH1ALowerAskedAmountIsAnotherRequestInRefuseModeToo(t *testing.T) {
	w, fixed := retryWorld(t)
	a := nativeOpts("alice", "2")
	a.FixedExpireAt = fixed
	w.mustCreate(a)
	b := nativeOpts("bob", "1")
	b.FixedExpireAt, b.OnAmountTaken = fixed, AmountTakenRefuse
	_, err := w.create(b)
	wantCodeOf(t, err, ErrValidation)
	if len(w.sent) != 1 {
		t.Fatalf("sent %d", len(w.sent))
	}
}

func TestM1ATimeoutWithoutATokenDoesNotAdviseARetryThatCannotMatch(t *testing.T) {
	w := oneWallet(t)
	w.refusals, w.refusalsAfterTransport = []string{"Invoices - something"}, true
	_, err := w.create(nativeOpts("x", "1"))
	e := wantCodeOf(t, err, ErrOutcomeUnknown)
	if !strings.Contains(e.Message, "ListInvoices") || strings.Contains(e.Message, "same FixedExpireAt") {
		t.Fatalf("message = %q", e.Message)
	}
}

func TestM1ATimeoutWithATokenAdvisesTheSameToken(t *testing.T) {
	w, fixed := retryWorld(t)
	w.refusals, w.refusalsAfterTransport = []string{"Invoices - something"}, true
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	_, err := w.create(o)
	if e := asError(t, err); !strings.Contains(e.Message, "same FixedExpireAt") {
		t.Fatalf("message = %q", e.Message)
	}
}

func TestR3TwoOrdersWithEqualAmountsAndExpiryAreTwoCallsWithoutASharedToken(t *testing.T) {
	// alice and bob at the same absolute time: bob is a clash, never alice's invoice.
	w, _ := retryWorld(t)
	at := now() + 3_600_000
	a := nativeOpts("alice", "1")
	a.ExpiresAt, a.Reference = at, "a"
	w.mustCreate(a)
	b := nativeOpts("bob", "1")
	b.ExpiresAt, b.Reference = at, "b"
	if _, err := w.create(b); err == nil {
		t.Fatal("bob must clash")
	}
	if len(w.api) != 1 || w.api[0].fields["name"] != "alice" {
		t.Fatalf("api = %+v", w.api)
	}
}

func TestR4AnUnreadableInvoiceStreamIsAnUnknownOutcomeNotNotOurs(t *testing.T) {
	w, fixed := retryWorld(t)
	w.loseReply = 1
	o := nativeOpts("x", "1")
	o.FixedExpireAt, o.OnAmountTaken = fixed, AmountTakenNextFree
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	w.unreadable[InvoiceIDOf(w.umid(1))] = true
	_, err := w.create(o)
	wantCodeOf(t, err, ErrOutcomeUnknown)
	if len(w.sent) != 1 {
		t.Fatalf("sent %d", len(w.sent))
	}
}

func TestR5InRefuseModeATakenAmountThatIsOursIsReturnedNotRefused(t *testing.T) {
	w, fixed := retryWorld(t)
	w.loseReply = 1
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	o.OnAmountTaken = AmountTakenRefuse
	inv := w.mustCreate(o)
	if inv.ID != InvoiceIDOf(w.umid(1)) || len(w.sent) != 1 {
		t.Fatalf("id %s sent %d", inv.ID, len(w.sent))
	}
}

func TestACancelRefusedAfterATransportFailureOnAPaidInvoiceIsAlreadySettled(t *testing.T) {
	w := newInvoiceWorld(t)
	w.streams[invINV] = invoiceDoc(w, nil)
	w.onSubmit = func(map[string]any) { w.streams[invINV] = invoiceDoc(w, map[string]any{"state": "paid"}) }
	w.refusals, w.refusalsAfterTransport = []string{"Invoices - this invoice is paid, not open"}, true
	_, err := w.cancel(invINV)
	wantCodeOf(t, err, ErrAlreadySettled)
}

func TestARetryAfterOurInvoiceWasPaidIsAlreadySettledWithItsID(t *testing.T) {
	// The rebuilt create is identical (same token, wallet and amount), so the
	// ledger refuses it as Transaction Exists: never a second invoice.
	w, fixed := retryWorld(t)
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	w.mustCreate(o)
	first := InvoiceIDOf(w.umid(1))
	w.streams[first]["state"] = "paid"
	delete(w.openOf(invW1), InvoiceIndexKey("TRX-NILE", "#native", "1000000"))
	_, err := w.create(o)
	e := wantCodeOf(t, err, ErrAlreadySettled)
	if e.InvoiceID != first || !strings.Contains(e.Message, "new FixedExpireAt") {
		t.Fatalf("invoice id %q message %q", e.InvoiceID, e.Message)
	}
	if len(w.sent) != 2 || len(w.committed) != 1 {
		t.Fatalf("sent %d committed %d: the rebuilt create is sent and refused, never a second invoice", len(w.sent), len(w.committed))
	}
}

// -- security review: the token-reuse check must not hide our invoice or claim "nothing signed" --

// otherRequestEntry is an open invoice of THIS identity with the same expiry but another request's amount.
func (w *invoiceWorld) otherRequestEntry(wid, amount string, expires int64) string {
	iid := strings.Repeat("ab", 31) + "01"
	w.openOf(wid)[InvoiceIndexKey("TRX-NILE", "#native", amount)] = map[string]any{"invoiceId": iid, "expires": expires}
	w.streams[iid] = map[string]any{
		"kind": "varnir.invoice", "state": "open", "creator": vecIdentity, "wallet": wid, "network": "TRX-NILE",
		"token": "#native", "amount": amount, "expires": expires,
	}
	return iid
}

func derivedExpiry(fixed int64) int64 { return fixed - 180_000 + 30*86_400_000 - 3_600_000 }

func TestAMismatchingEntryEarlierInTheScanDoesNotHideOurOwnInvoice(t *testing.T) {
	w, fixed := retryWorld(t)
	w.loseReply = 1
	o := nativeOpts("x", "2")
	o.FixedExpireAt, o.OnAmountTaken = fixed, AmountTakenNextFree
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	ours := w.streams[InvoiceIDOf(w.umid(1))]
	// Another request that reused the token, at a LOWER amount: sorts BEFORE ours in the scan.
	w.otherRequestEntry(invW1, "1000000", int64(ours["expires"].(int64)))
	if !("niles:#native:1000000" < "niles:#native:2000000") {
		t.Fatal("the other entry must sort first")
	}
	inv := w.mustCreate(o)
	if inv.ID != InvoiceIDOf(w.umid(1)) || len(w.sent) != 1 {
		t.Fatalf("id %s sent %d", inv.ID, len(w.sent))
	}
}

func TestAMismatchOnTheFirstWalletDoesNotHideOurInvoiceOnTheNext(t *testing.T) {
	w, fixed := retryWorld(t)
	w.list(invW2)
	w.putWallet(invW2, nil)
	w.refusals = []string{"Invoices - INVOICE_WALLET_FULL: x"}
	w.loseReply = 1
	o := nativeOpts("x", "2")
	o.FixedExpireAt = fixed
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	ours := w.streams[InvoiceIDOf(w.umid(1))]
	w.otherRequestEntry(invW1, "1000000", ours["expires"].(int64))
	inv := w.mustCreate(o)
	if inv.WalletID != invW2 || len(w.sent) != 2 {
		t.Fatalf("wallet %s sent %d", inv.WalletID, len(w.sent))
	}
}

func TestTokenReuseIsReportedOnlyWhenNothingAcceptableWasFoundBeforeSigning(t *testing.T) {
	w, fixed := retryWorld(t)
	w.otherRequestEntry(invW1, "1000000", derivedExpiry(fixed))
	o := nativeOpts("x", "2")
	o.FixedExpireAt, o.OnAmountTaken = fixed, AmountTakenRefuse
	_, err := w.create(o)
	e := wantCodeOf(t, err, ErrValidation)
	if len(w.sent) != 0 || !strings.Contains(e.Message, "Nothing was signed") {
		t.Fatalf("sent %d message %q", len(w.sent), e.Message)
	}
}

func TestAfterASubmitAMismatchingEntryIsNotOursAndTheOutcomeIsUnknownNeverNothingSigned(t *testing.T) {
	w, fixed := retryWorld(t)
	w.refusals, w.refusalsAfterTransport = []string{"Invoices - something else entirely"}, true
	// The conflicting entry appears only after the first (pre-sign) read.
	w.onSubmit = func(map[string]any) { w.otherRequestEntry(invW1, "3000000", derivedExpiry(fixed)) }
	o := nativeOpts("x", "2")
	o.FixedExpireAt = fixed
	_, err := w.create(o)
	e := wantCodeOf(t, err, ErrOutcomeUnknown)
	if strings.Contains(e.Message, "already used by another") || len(w.sent) != 1 {
		t.Fatalf("sent %d message %q", len(w.sent), e.Message)
	}
}

func TestAnUnreadableInvoiceAfterASubmitDoesNotSayNothingWasSigned(t *testing.T) {
	w, fixed := retryWorld(t)
	w.refusals, w.refusalsAfterTransport = []string{"Invoices - something else entirely"}, true
	w.onSubmit = func(map[string]any) {
		iid := w.otherRequestEntry(invW1, "3000000", derivedExpiry(fixed))
		w.unreadable[iid] = true
	}
	o := nativeOpts("x", "2")
	o.FixedExpireAt = fixed
	_, err := w.create(o)
	e := wantCodeOf(t, err, ErrOutcomeUnknown)
	if strings.Contains(e.Message, "Nothing was signed.") || !strings.Contains(e.Message, "Do not create it again") {
		t.Fatalf("message = %q", e.Message)
	}
}

func TestTheNextFreeHitBoundaryIsAskedAndAbove(t *testing.T) {
	// In next_free mode a hit at asked-1 is another request; asked and anything above may be ours.
	for _, tc := range []struct {
		delta    int64
		accepted bool
	}{{-1, false}, {0, true}, {1, true}, {5, true}} {
		t.Run(i64s(tc.delta+10), func(t *testing.T) {
			w, fixed := retryWorld(t)
			asked := int64(2_000_000)
			iid := w.otherRequestEntry(invW1, i64s(asked+tc.delta), derivedExpiry(fixed))
			o := nativeOpts("x", "2")
			o.FixedExpireAt, o.OnAmountTaken = fixed, AmountTakenNextFree
			if tc.accepted {
				inv := w.mustCreate(o)
				if inv.ID != iid || len(w.sent) != 0 {
					t.Fatalf("id %s sent %d", inv.ID, len(w.sent))
				}
				return
			}
			_, err := w.create(o)
			wantCodeOf(t, err, ErrValidation)
			if len(w.sent) != 0 {
				t.Fatal("something was signed")
			}
		})
	}
}

func TestAnOpenEntryOfAnotherAssetIsNeverReadByTheScan(t *testing.T) {
	// The scan is for THIS network and token: another asset's entry with the same
	// expiry, even an unreadable one, neither blocks the retry nor is read.
	w, fixed := retryWorld(t)
	other := strings.Repeat("ee", 32)
	w.openOf(invW1)[InvoiceIndexKey("TRX-NILE", invUSDT, "5")] = map[string]any{"invoiceId": other, "expires": derivedExpiry(fixed)}
	w.unreadable[other] = true
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	inv := w.mustCreate(o)
	if inv.ID != InvoiceIDOf(w.umid(1)) || len(w.sent) != 1 {
		t.Fatalf("id %s sent %d", inv.ID, len(w.sent))
	}
	for _, r := range w.reads {
		if r == other {
			t.Fatal("the other asset's invoice was read")
		}
	}
}

func TestANodeNamingAnInflatedOrLowerAmountIsNotFollowed(t *testing.T) {
	for name, named := range map[string]string{"inflated": "1000099999", "lower": "5"} {
		t.Run(name, func(t *testing.T) {
			w := oneWallet(t)
			w.refusals = []string{"Invoices - INVOICE_AMOUNT_TAKEN " + named + ": x"}
			o := nativeOpts("x", "1")
			o.OnAmountTaken = AmountTakenNextFree
			inv := w.mustCreate(o)
			if got := amountOfTx(w.txAt(-1)); got != "1000001" || inv.RawAmount != "1000001" {
				t.Fatalf("signed %s, want the locally computed 1000001", got)
			}
			// Refuse mode: the error carries the local amount too.
			w2 := oneWallet(t)
			w2.refusals = []string{"Invoices - INVOICE_AMOUNT_TAKEN " + named + ": x"}
			_, err := w2.create(nativeOpts("x", "1"))
			if e := asError(t, err); e.NextFreeAmount != "1000001" {
				t.Fatalf("NextFreeAmount = %q", e.NextFreeAmount)
			}
		})
	}
}

func TestAnAdjustmentMoreThan50UnitsAboveTheAskedAmountIsNotFollowed(t *testing.T) {
	w := oneWallet(t)
	amounts := []string{}
	for n := 0; n < 60; n++ {
		amounts = append(amounts, i64s(int64(1000000+n)))
	}
	// The local pre-sign read sees a stale, empty wallet; the ledger's own read does not.
	w.refusals = []string{"Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"}
	w.onSubmit = func(map[string]any) { w.openEntries(invW1, 0, amounts...) }
	o := nativeOpts("x", "1")
	o.OnAmountTaken = AmountTakenNextFree
	_, err := w.create(o)
	if e := asError(t, err); e.NextFreeAmount != "" || len(w.sent) != 1 {
		t.Fatalf("NextFreeAmount %q sent %d", e.NextFreeAmount, len(w.sent))
	}
}

func TestThePayToAddressComesFromTheLedgerNotTheListing(t *testing.T) {
	cases := map[string]map[string]any{
		"listing address differs": {"address": "ledger-addr"},
		"wrong owner":             {"owner": strings.Repeat("f", 64)},
		"wrong network":           {"network": "sep"},
		"no address":              {"address": ""},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			w := newInvoiceWorld(t)
			w.list(invW1)
			w.putWallet(invW1, extra)
			inv := w.mustCreate(nativeOpts("x", "1"))
			// The bad wallet is skipped: a fresh one is claimed and used.
			if inv.WalletID != invW3 || inv.Address != "addr-c3" || inv.Wallets[0].Address != "addr-c3" {
				t.Fatalf("wallet %s address %s", inv.WalletID, inv.Address)
			}
			for _, id := range w.wallets() {
				if id == invW1 {
					t.Fatal("signed for the mismatched wallet")
				}
			}
		})
	}
}

func TestAClaimedWalletWhoseLedgerAddressDiffersIsNotUsed(t *testing.T) {
	w := newInvoiceWorld(t)
	w.putWallet(invW3, map[string]any{"address": "elsewhere"})
	_, err := w.create(nativeOpts("x", "1"))
	wantCodeOf(t, err, ErrContractRejected)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}

func TestARetryReturnsTheLedgersAddress(t *testing.T) {
	w, fixed := retryWorld(t)
	w.putWallet(invW1, map[string]any{"address": "addr-a1"})
	w.loseReply = 1
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	w.create(o)
	inv := w.mustCreate(o)
	if inv.Address != "addr-a1" || inv.Wallets[0].Address != "addr-a1" || len(w.sent) != 1 {
		t.Fatalf("address %s sent %d", inv.Address, len(w.sent))
	}
}

func TestNoErrorCarriesANodeSuppliedNextFreeAmount(t *testing.T) {
	if e := newRejection("...The ledger said: Invoices - INVOICE_AMOUNT_TAKEN 777: x"); e.NextFreeAmount != "" {
		t.Fatalf("newRejection parsed %q", e.NextFreeAmount)
	}
	// Cancel: the raw refusal is returned, with no number.
	w := newInvoiceWorld(t)
	w.streams[invINV] = invoiceDoc(w, nil)
	w.refusals = []string{"Invoices - INVOICE_AMOUNT_TAKEN 777: x"}
	_, err := w.cancel(invINV)
	if e := asError(t, err); e.NextFreeAmount != "" {
		t.Fatalf("cancel error carries %q", e.NextFreeAmount)
	}
	// The OUTCOME_UNKNOWN wrapper, and its cause.
	w = oneWallet(t)
	w.refusals, w.refusalsAfterTransport = []string{"Invoices - INVOICE_AMOUNT_TAKEN 777: x"}, true
	_, err = w.create(nativeOpts("x", "1"))
	e := wantCodeOf(t, err, ErrOutcomeUnknown)
	if c := asError(t, e.Cause); e.NextFreeAmount != "" || c.NextFreeAmount != "" {
		t.Fatalf("unknown outcome carries %q / %q", e.NextFreeAmount, c.NextFreeAmount)
	}
	// An API error.
	w = newInvoiceWorld(t)
	w.apiRefusals = []string{"INVOICE_AMOUNT_TAKEN 777"}
	_, err = w.client.RegisterInvoice(context.Background(), strings.Repeat("a", 64), RegisterInvoiceOptions{Name: "x"})
	if e := asError(t, err); e.NextFreeAmount != "" {
		t.Fatalf("api error carries %q", e.NextFreeAmount)
	}
}

func TestTheRefuseModeErrorIsRebuiltFromTheLocalAmount(t *testing.T) {
	w := oneWallet(t)
	w.refusals = []string{"Invoices - INVOICE_AMOUNT_TAKEN 999999999: node text"}
	_, err := w.create(nativeOpts("x", "1"))
	e := asError(t, err)
	if e.NextFreeAmount != "1000001" || strings.Contains(e.Message, "999999999") || strings.Contains(e.Message, "node text") {
		t.Fatalf("NextFreeAmount %q message %q", e.NextFreeAmount, e.Message)
	}
}

func TestThePreSignNextFreeIsBoundedToo(t *testing.T) {
	w := oneWallet(t)
	amounts := []string{}
	for n := 0; n < 60; n++ {
		amounts = append(amounts, i64s(int64(1000000+n)))
	}
	w.openEntries(invW1, 0, amounts...)
	o := nativeOpts("x", "1")
	o.OnAmountTaken = AmountTakenNextFree
	_, err := w.create(o)
	if e := asError(t, err); e.NextFreeAmount != "" || len(w.sent) != 0 {
		t.Fatalf("NextFreeAmount %q sent %d", e.NextFreeAmount, len(w.sent))
	}
}

func TestAdjustmentPastThirtyDigitsIsRefusedLocally(t *testing.T) {
	w := oneWallet(t)
	top := strings.Repeat("9", 30)
	w.putWallet(invW1, map[string]any{"openInvoices": map[string]any{
		InvoiceIndexKey("TRX-NILE", "#native", top): map[string]any{"invoiceId": "i", "expires": now() + 3_600_000}}})
	o := nativeOpts("x", strings.Repeat("9", 24)+".999999") // 30 nines raw
	o.OnAmountTaken = AmountTakenNextFree
	_, err := w.create(o)
	asError(t, err)
	if len(w.sent) != 0 {
		t.Fatal("a 31-digit amount was signed")
	}
}

func TestATokenWithNoDecimalsInTheRegistryIsRefused(t *testing.T) {
	w := oneWallet(t)
	w.tokenDoc = `{"tokens":{"TRX-NILE":{"` + invUSDT + `":{"symbol":"USDT"}}}}`
	for _, cur := range []string{invUSDT, "USDT"} {
		_, err := w.create(CreateInvoiceOptions{Chain: "niles", Name: "x", Amount: "25", Currency: cur})
		wantCodeOf(t, err, ErrValidation)
	}
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}

func TestANamedWalletWithNoLedgerAddressIsRefused(t *testing.T) {
	w := newInvoiceWorld(t)
	w.putWallet(invW2, map[string]any{"address": ""})
	_, err := w.create(CreateInvoiceOptions{WalletID: invW2, Name: "x", Amount: "1"})
	wantCodeOf(t, err, ErrValidation)
}

func TestAnUnreadableListedWalletNeverTriggersAClaim(t *testing.T) {
	w := oneWallet(t)
	w.unreadable[invW1] = true
	_, err := w.create(nativeOpts("x", "1"))
	e := wantCodeOf(t, err, ErrNodeUnreachable)
	if !e.Retryable || len(w.claimed) != 0 || len(w.sent) != 0 {
		t.Fatalf("retryable %v claimed %v sent %d", e.Retryable, w.claimed, len(w.sent))
	}
}

func TestAWalletTheNodesAgreeDoesNotExistIsUnusableSoOneIsClaimed(t *testing.T) {
	w := newInvoiceWorld(t)
	w.list(invW1) // listed, but no ledger stream
	inv := w.mustCreate(nativeOpts("x", "1"))
	if inv.WalletID != invW3 || len(w.claimed) != 1 {
		t.Fatalf("wallet %s claimed %v", inv.WalletID, w.claimed)
	}
}

func TestOneUnreadableWalletAmongUnusableOnesStillClaimsNothing(t *testing.T) {
	w := newInvoiceWorld(t)
	w.list(invW1, invW2)
	w.putWallet(invW1, map[string]any{"retired": true})
	w.putWallet(invW2, nil)
	w.unreadable[invW2] = true
	_, err := w.create(nativeOpts("x", "1"))
	wantCodeOf(t, err, ErrNodeUnreachable)
	if len(w.claimed) != 0 {
		t.Fatalf("claimed %v", w.claimed)
	}
}

func TestAFailedWalletReadIsNeverNotFound(t *testing.T) {
	w := newInvoiceWorld(t)
	w.putWallet(invW2, nil)
	w.unreadable[invW2] = true
	_, err := w.create(CreateInvoiceOptions{WalletID: invW2, Name: "x", Amount: "1"})
	if e := wantCodeOf(t, err, ErrNodeUnreachable); !e.Retryable {
		t.Fatal("not retryable")
	}
	// With the token, and even a token in the past: OUTCOME_UNKNOWN, never NOT_FOUND.
	fixed := now() + 120_000
	_, err = w.create(CreateInvoiceOptions{WalletID: invW2, Name: "x", Amount: "1", FixedExpireAt: fixed})
	wantCodeOf(t, err, ErrOutcomeUnknown)
	invoiceNowMs = func() int64 { return fixed + 3_600_000 }
	_, err = w.create(CreateInvoiceOptions{WalletID: invW2, Name: "x", Amount: "1", FixedExpireAt: fixed})
	wantCodeOf(t, err, ErrOutcomeUnknown)
	// An absence the nodes agree on is NOT_FOUND.
	_, err = w.create(CreateInvoiceOptions{WalletID: invW3, Name: "x", Amount: "1"})
	wantCodeOf(t, err, ErrNotFound)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}

func TestCancelAFailedInvoiceReadIsNeverNotFound(t *testing.T) {
	w := newInvoiceWorld(t)
	w.streams[invINV] = invoiceDoc(w, nil)
	w.unreadable[invINV] = true
	_, err := w.cancel(invINV)
	if e := wantCodeOf(t, err, ErrNodeUnreachable); !e.Retryable {
		t.Fatal("not retryable")
	}
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}

func TestTheGatewayFallbackIsNeverUsedForInvoiceReads(t *testing.T) {
	w := oneWallet(t)
	w.client.NodeReadGatewayFallback = true
	w.unreadable[invW1] = true // the ledger node fails; the gateway would serve the wallet
	_, err := w.create(nativeOpts("x", "1"))
	wantCodeOf(t, err, ErrNodeUnreachable)
	if w.gatewayReads != 0 || len(w.sent) != 0 || len(w.claimed) != 0 {
		t.Fatalf("gateway reads %d sent %d claimed %v", w.gatewayReads, len(w.sent), w.claimed)
	}
}

func TestAClaimedWalletIsReadAgainUntilTheLedgerShowsIt(t *testing.T) {
	w := newInvoiceWorld(t)
	w.hideReads[invW3] = 3
	inv := w.mustCreate(nativeOpts("x", "1"))
	if inv.WalletID != invW3 || len(w.claimed) != 1 {
		t.Fatalf("wallet %s claimed %v", inv.WalletID, w.claimed)
	}
}

func TestAClaimedWalletThatNeverShowsIsARetryableErrorCarryingItsID(t *testing.T) {
	w := newInvoiceWorld(t)
	w.hideReads[invW3] = 100
	_, err := w.create(nativeOpts("x", "1"))
	e := wantCodeOf(t, err, ErrOutcomeUnknown)
	if e.WalletID != invW3 || !e.Retryable || len(w.sent) != 0 {
		t.Fatalf("wallet %q retryable %v sent %d", e.WalletID, e.Retryable, len(w.sent))
	}
}

func TestAClaimedWalletOfAnotherOwnerIsRefusedAtOnce(t *testing.T) {
	w := newInvoiceWorld(t)
	w.putWallet(invW3, map[string]any{"owner": strings.Repeat("f", 64)})
	_, err := w.create(nativeOpts("x", "1"))
	asError(t, err)
	n := 0
	for _, r := range w.reads {
		if r == invW3 {
			n++
		}
	}
	if n != 1 || len(w.sent) != 0 {
		t.Fatalf("reads of the claimed wallet %d (want 1, no retry), sent %d", n, len(w.sent))
	}
}

func TestWithoutLedgerNodesBothCallsRefuseUpFront(t *testing.T) {
	w := newInvoiceWorld(t)
	w.client.LedgerNodes = nil
	w.client.InvoicesContract = ""
	_, err := w.create(nativeOpts("x", "1"))
	if e := wantCodeOf(t, err, ErrValidation); !strings.Contains(e.Message, "LedgerNodes") {
		t.Fatalf("message %q", e.Message)
	}
	_, err = w.cancel(invINV)
	if e := wantCodeOf(t, err, ErrValidation); !strings.Contains(e.Message, "LedgerNodes") {
		t.Fatalf("message %q", e.Message)
	}
}

// -- the explicit signal for single-node invoice reads (review M1) --------------

func TestOnlyTheTestnetContractOrAnExplicitOptInAllowsOneNode(t *testing.T) {
	prod := strings.Repeat("ab", 32)
	for name, c := range map[string]*Client{
		"testnet":  {InvoicesContract: testnetInvoicesContract, NodeReadQuorum: 1},
		"opt-in":   {InvoicesContract: prod, AllowSingleNodeInvoiceReads: true, NodeReadQuorum: 1},
		"prod":     {InvoicesContract: prod, NodeReadQuorum: 1},
		"prod q3":  {InvoicesContract: prod, NodeReadQuorum: 3},
		"no contr": {NodeReadQuorum: 1},
	} {
		want := map[string]int{"testnet": 1, "opt-in": 1, "prod": 2, "prod q3": 3, "no contr": 2}[name]
		if got := c.invoiceQuorum(); got != want {
			t.Errorf("%s: quorum %d, want %d", name, got, want)
		}
	}
}

func TestHostNamesNeverMakeAClientATestnet(t *testing.T) {
	// The reviewer's table: none of these is a testnet signal any more.
	for _, host := range []string{
		"https://activeledger.prod.svc.cluster.local", "http://localhost:5260", "http://127.0.0.1:5260",
		"https://al-testnet-proxy.corp.example", "https://nottestnet.example.com", "https://ledger.test",
	} {
		t.Run(host, func(t *testing.T) {
			w := oneWallet(t)
			w.production(host)
			_, err := w.create(nativeOpts("x", "1"))
			e := wantCodeOf(t, err, ErrValidation)
			if !strings.Contains(e.Message, "at least 2") || len(w.reads) != 0 || len(w.sent) != 0 {
				t.Fatalf("message %q reads %v sent %d", e.Message, w.reads, len(w.sent))
			}
			_, err = w.cancel(invINV)
			wantCodeOf(t, err, ErrValidation)
		})
	}
	w := oneWallet(t)
	w.production("https://node1-testnet.varnir.site", "https://nottestnet.example.com") // a mixed list
	w.client.LedgerNodes = w.client.LedgerNodes[:1]
	_, err := w.create(nativeOpts("x", "1"))
	wantCodeOf(t, err, ErrValidation)
}

func TestTheExplicitOptInAllowsASingleNode(t *testing.T) {
	w := oneWallet(t)
	w.production(invLedger)
	w.client.AllowSingleNodeInvoiceReads = true
	if inv := w.mustCreate(nativeOpts("x", "1")); inv.WalletID != invW1 {
		t.Fatalf("wallet %s", inv.WalletID)
	}
}

func TestTwoAgreeingNodesWorkOutsideTheTestnet(t *testing.T) {
	w := oneWallet(t)
	w.production("https://n1.prod.example", "https://n2.prod.example")
	w.mustCreate(nativeOpts("x", "1"))
	if len(w.sent) != 1 {
		t.Fatalf("sent %d", len(w.sent))
	}
}

func TestNodesThatDisagreeOnTheWalletSignNothingOutsideTheTestnet(t *testing.T) {
	w := oneWallet(t)
	w.production("https://n1.prod.example", "https://n2.prod.example")
	// The second node names another address for the same wallet id.
	liar := w.walletDoc(invW1, map[string]any{"address": "attacker"})
	w.override["https://n2.prod.example"] = map[string]map[string]any{invW1: liar}
	_, err := w.create(nativeOpts("x", "1"))
	wantCodeOf(t, err, ErrNodeUnreachable)
	if len(w.sent) != 0 || len(w.claimed) != 0 {
		t.Fatalf("sent %d claimed %v", len(w.sent), w.claimed)
	}
}

func TestTheUnreadableWalletMessageNamesTheReadsOwnReason(t *testing.T) {
	w := oneWallet(t)
	w.unreadable[invW1] = true
	_, err := w.create(nativeOpts("x", "1"))
	if e := asError(t, err); !strings.Contains(e.Message, invW1) || !strings.Contains(e.Message, "none of the") {
		t.Fatalf("message %q", e.Message)
	}
}

// -- every security read refuses the gateway fallback (review M2) ----------------

func TestEverySecurityReadSiteRefusesTheGatewayFallback(t *testing.T) {
	fallback := func(w *invoiceWorld) { w.client.NodeReadGatewayFallback = true }
	t.Run("claimed re-read", func(t *testing.T) {
		w := newInvoiceWorld(t)
		fallback(w)
		w.hideReads[invW3], w.thenUnreadable[invW3] = 1, true
		_, err := w.create(nativeOpts("x", "1"))
		wantCodeOf(t, err, ErrOutcomeUnknown)
		if w.gatewayReads != 0 || len(w.sent) != 0 {
			t.Fatalf("gateway reads %d sent %d", w.gatewayReads, len(w.sent))
		}
	})
	t.Run("localNextFree", func(t *testing.T) {
		w := oneWallet(t)
		fallback(w)
		w.onSubmit = func(map[string]any) { w.unreadable[invW1] = true }
		w.refusals = []string{"Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"}
		o := nativeOpts("x", "1")
		o.OnAmountTaken = AmountTakenNextFree
		_, err := w.create(o)
		if e := asError(t, err); e.NextFreeAmount != "" || w.gatewayReads != 0 || len(w.sent) != 1 {
			t.Fatalf("NextFreeAmount %q gateway reads %d sent %d", e.NextFreeAmount, w.gatewayReads, len(w.sent))
		}
	})
	t.Run("priorInvoice", func(t *testing.T) {
		w, fixed := retryWorld(t)
		fallback(w)
		w.loseReply = 1
		o := nativeOpts("x", "1")
		o.FixedExpireAt = fixed
		w.create(o)
		w.unreadable[InvoiceIDOf(w.umid(1))] = true
		_, err := w.create(o)
		wantCodeOf(t, err, ErrOutcomeUnknown)
		if w.gatewayReads != 0 || len(w.sent) != 1 {
			t.Fatalf("gateway reads %d sent %d", w.gatewayReads, len(w.sent))
		}
	})
	t.Run("lookupFresh", func(t *testing.T) {
		w, fixed := retryWorld(t)
		fallback(w)
		w.onSubmit = func(map[string]any) { w.unreadable[invW1] = true }
		w.refusals, w.refusalsAfterTransport = []string{"Invoices - something"}, true
		o := nativeOpts("x", "1")
		o.FixedExpireAt = fixed
		_, err := w.create(o)
		wantCodeOf(t, err, ErrOutcomeUnknown)
		if w.gatewayReads != 0 {
			t.Fatalf("gateway reads %d", w.gatewayReads)
		}
	})
	t.Run("view", func(t *testing.T) {
		w := oneWallet(t)
		fallback(w)
		w.unreadable[invW1] = true
		_, err := w.create(nativeOpts("x", "1"))
		wantCodeOf(t, err, ErrNodeUnreachable)
		if w.gatewayReads != 0 {
			t.Fatalf("gateway reads %d", w.gatewayReads)
		}
	})
	t.Run("named wallet", func(t *testing.T) {
		w := newInvoiceWorld(t)
		fallback(w)
		w.putWallet(invW2, nil)
		w.unreadable[invW2] = true
		_, err := w.create(CreateInvoiceOptions{WalletID: invW2, Name: "x", Amount: "1"})
		wantCodeOf(t, err, ErrNodeUnreachable)
		if w.gatewayReads != 0 {
			t.Fatalf("gateway reads %d", w.gatewayReads)
		}
	})
	t.Run("cancel read", func(t *testing.T) {
		w := newInvoiceWorld(t)
		fallback(w)
		w.streams[invINV] = invoiceDoc(w, nil)
		w.unreadable[invINV] = true
		_, err := w.cancel(invINV)
		wantCodeOf(t, err, ErrNodeUnreachable)
		if w.gatewayReads != 0 || len(w.sent) != 0 {
			t.Fatalf("gateway reads %d sent %d", w.gatewayReads, len(w.sent))
		}
	})
	t.Run("cancel re-read", func(t *testing.T) {
		w := newInvoiceWorld(t)
		fallback(w)
		w.streams[invINV] = invoiceDoc(w, nil)
		w.onSubmit = func(map[string]any) {
			w.streams[invINV] = invoiceDoc(w, map[string]any{"state": "cancelled", "closedUmid": "umid-c"})
			w.unreadable[invINV] = true
		}
		w.refusals, w.refusalsAfterTransport = []string{"Invoices - this invoice is cancelled, not open"}, true
		_, err := w.cancel(invINV)
		wantCodeOf(t, err, ErrOutcomeUnknown)
		if w.gatewayReads != 0 {
			t.Fatalf("gateway reads %d", w.gatewayReads)
		}
	})
}

// -- hardening: registry, no-token outcome, past token, absent listed wallet ---

const usdtRegistry = `{"tokens":{"TRX-NILE":{"` + invUSDT + `":{"symbol":"USDT","decimals":6}}}}`

// liveRegistry is the testnet registry stream as the nodes served it on
// 2026-11-27, trimmed to three networks.
const (
	liveTBNBUSDT = "4ea636f3ba863577dcced852b749f618951f2cca"
	liveAmoyUSDC = "41e94eb019c0762f9bfcf9fb1e58725bfb0e7582"
)

const liveRegistry = `{"_id":"` + vecRegistryStream + `","tokens":{` +
	`"POLYGON-AMOY":{"` + liveAmoyUSDC + `":{"addedAt":"2026-09-29T06:18:27.161Z","addedBy":"0e39a69a","chargeable":true,"decimals":6,"enabled":true,"symbol":"USDC"}},` +
	`"TBNB":{"` + liveTBNBUSDT + `":{"addedAt":"2026-09-26T22:58:59.611Z","addedBy":"9f215ed7","chargeable":true,"decimals":18,"enabled":true,"symbol":"USDT"}},` +
	`"TRX-NILE":{"` + invUSDT + `":{"addedAt":"2026-09-05T10:48:46.998Z","addedBy":"7dc2c534","chargeable":true,"decimals":6,"enabled":true,"symbol":"USDT"}}}}`

// liveWorld is a world serving liveRegistry with one wallet of this account on chain.
func liveWorld(t *testing.T, chain string) *invoiceWorld {
	w := newInvoiceWorld(t)
	w.tokenDoc = liveRegistry
	w.putWallet(invW2, map[string]any{"network": chain})
	return w
}

func TestTheLiveRegistryShapeResolvesATronTokenBySymbolHexAndBase58(t *testing.T) {
	for i, cur := range []string{"USDT", invUSDT, "0x" + strings.ToUpper(invUSDT), "41" + invUSDT, "TQ7bomqSmsETUNA38cy6knZUAbLfHQUWsL"} {
		w := liveWorld(t, "niles")
		amount := strconv.Itoa(i + 1)
		inv := w.mustCreate(CreateInvoiceOptions{Chain: "niles", WalletID: invW2, Name: "x", Amount: amount, Currency: cur})
		if inv.Token != invUSDT || inv.RawAmount != amount+"000000" {
			t.Fatalf("%s: token %s raw %s", cur, inv.Token, inv.RawAmount)
		}
	}
	inv := liveWorld(t, "tbnb").mustCreate(CreateInvoiceOptions{Chain: "tbnb", WalletID: invW2, Name: "x", Amount: "1", Currency: "USDT"})
	if inv.Token != liveTBNBUSDT || inv.RawAmount != "1000000000000000000" {
		t.Fatalf("tbnb: token %s raw %s", inv.Token, inv.RawAmount)
	}
}

func TestAnEVMAddressStarting41IsNotStripped(t *testing.T) {
	for _, cur := range []string{"0x" + liveAmoyUSDC, liveAmoyUSDC} {
		inv := liveWorld(t, "polygon-amoy").mustCreate(CreateInvoiceOptions{Chain: "polygon-amoy", WalletID: invW2, Name: "x", Amount: "1", Currency: cur})
		if inv.Token != liveAmoyUSDC || inv.RawAmount != "1000000" {
			t.Fatalf("%s: token %s raw %s", cur, inv.Token, inv.RawAmount)
		}
	}
}

func TestABadOrMisplacedTronAddressIsRefusedBeforeTheRegistryIsRead(t *testing.T) {
	cases := []struct{ chain, cur, why string }{
		{"niles", "TQ7bomqSmsETUNA38cy6knZUAbLfHQUWsM", "not a valid Tron address"},             // bad checksum
		{"niles", "ToTCnt8jV3hLHoJ8A3JREuqFo6bbvvn4sF", "not a valid Tron address"},             // version 0x42
		{"tbnb", "TH94ppRvVP2PobHDUrxB3xiLMMptKCbCd8", "a Tron address is not a token on tbnb"}, // 0x41 + TBNB USDT
	}
	for _, tc := range cases {
		w := liveWorld(t, tc.chain)
		w.unreadable[vecRegistryStream] = true
		_, err := w.create(CreateInvoiceOptions{Chain: tc.chain, WalletID: invW2, Name: "x", Amount: "1", Currency: tc.cur})
		if e := wantCodeOf(t, err, ErrValidation); !strings.Contains(e.Message, tc.why) || len(w.sent) != 0 {
			t.Fatalf("%s on %s: %v, sent %d", tc.cur, tc.chain, e.Message, len(w.sent))
		}
	}
}

func TestTheRegistryComesFromTheNodesNotTheGateway(t *testing.T) {
	w := oneWallet(t)
	w.tokenDoc = usdtRegistry
	// The gateway lies: wrong decimals for the right address.
	w.gatewayTokenDoc = `{"tokens":{"TRX-NILE":{"` + invUSDT + `":{"symbol":"USDT","decimals":18}}}}`
	for i, cur := range []string{"USDT", invUSDT} {
		amount := []string{"25", "26"}[i]
		inv := w.mustCreate(CreateInvoiceOptions{Chain: "niles", Name: "x", Amount: amount, Currency: cur})
		if inv.RawAmount != amount+"000000" {
			t.Fatalf("%s: raw %s, want the nodes' decimals", cur, inv.RawAmount)
		}
	}
}

func TestAGatewayNamingAnotherTokenForASymbolIsIgnored(t *testing.T) {
	w := oneWallet(t)
	w.tokenDoc = usdtRegistry
	w.gatewayTokenDoc = `{"tokens":{"TRX-NILE":{"` + strings.Repeat("ee", 20) + `":{"symbol":"USDT","decimals":6}}}}`
	w.mustCreate(CreateInvoiceOptions{Chain: "niles", Name: "x", Amount: "1", Currency: "USDT"})
	if got := invoiceOf(w.txAt(-1))["token"]; got != invUSDT {
		t.Fatalf("signed token %v, want the nodes' %s", got, invUSDT)
	}
}

func TestAnUnreadableRegistryIsRetryableAndSignsNothing(t *testing.T) {
	w := oneWallet(t)
	w.tokenDoc = usdtRegistry
	w.unreadable[vecRegistryStream] = true
	_, err := w.create(CreateInvoiceOptions{Chain: "niles", Name: "x", Amount: "1", Currency: "USDT"})
	e := wantCodeOf(t, err, ErrNodeUnreachable)
	if !e.Retryable || len(w.sent) != 0 || w.gatewayReads != 0 {
		t.Fatalf("retryable %v sent %d gateway reads %d", e.Retryable, len(w.sent), w.gatewayReads)
	}
}

func TestADisabledTokenAndAnAmbiguousSymbolAreRefused(t *testing.T) {
	other := strings.Repeat("dd", 20)
	cases := map[string]struct{ doc, cur string }{
		"disabled":  {`{"tokens":{"TRX-NILE":{"` + invUSDT + `":{"symbol":"USDT","decimals":6,"enabled":false}}}}`, invUSDT},
		"ambiguous": {`{"tokens":{"TRX-NILE":{"` + invUSDT + `":{"symbol":"USDT","decimals":6},"` + other + `":{"symbol":"USDT","decimals":18}}}}`, "USDT"},
		// The second entry has no decimals: it is not silently dropped from the matches.
		"ambiguous with a decimals-less twin": {`{"tokens":{"TRX-NILE":{"` + invUSDT + `":{"symbol":"USDT","decimals":6},"` + other + `":{"symbol":"USDT"}}}}`, "USDT"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := oneWallet(t)
			w.tokenDoc = tc.doc
			_, err := w.create(CreateInvoiceOptions{Chain: "niles", Name: "x", Amount: "1", Currency: tc.cur})
			wantCodeOf(t, err, ErrValidation)
			if len(w.sent) != 0 {
				t.Fatal("something was signed")
			}
		})
	}
}

func TestNoTokenAllNodesFailingIsOutcomeUnknownNotRetryable(t *testing.T) {
	w := oneWallet(t)
	w.loseReply = 1 // both gateways fail; the first had committed
	o := nativeOpts("x", "1")
	o.OnAmountTaken = AmountTakenNextFree
	_, err := w.create(o)
	e := wantCodeOf(t, err, ErrOutcomeUnknown)
	if e.Retryable {
		t.Fatal("must not be retryable")
	}
	for _, want := range []string{"do not retry blindly", "FixedExpireAt from the start"} {
		if !strings.Contains(e.Message, want) {
			t.Fatalf("message lacks %q: %s", want, e.Message)
		}
	}
	// With a token the same failure stays retryable (the retry is a lookup).
	w2, fixed := retryWorld(t)
	w2.loseReply = 1
	o2 := nativeOpts("x", "1")
	o2.FixedExpireAt = fixed
	_, err = w2.create(o2)
	if e2 := asError(t, err); e2.Code != ErrNodeUnreachable && e2.Code != ErrOutcomeUnknown {
		t.Fatalf("code %s", e2.Code)
	}
}

func TestAPastTokenWithAShortExpiresInRunsTheLookup(t *testing.T) {
	w, fixed := retryWorld(t)
	o := nativeOpts("x", "1")
	o.FixedExpireAt, o.ExpiresIn = fixed, 5*time.Minute
	w.loseReply = 1
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	if len(w.sent) != 1 {
		t.Fatalf("first call sent %d", len(w.sent))
	}
	// Far past the token, and past the invoice's own (5 minute) expiry: the
	// derived expiry is before now, which must not fail VALIDATION.
	invoiceNowMs = func() int64 { return fixed + 10*60_000 }
	_, err := w.create(o)
	e := asError(t, err)
	if e.Code == ErrValidation || strings.Contains(e.Message, "expiry must be after now") {
		t.Fatalf("the lookup path was not taken: %s %s", e.Code, e.Message)
	}
	if len(w.sent) != 1 {
		t.Fatalf("signed again: %d", len(w.sent))
	}
}

func TestARetryScanOnAListedWalletTheNodesAgreeIsAbsentIsOutcomeUnknown(t *testing.T) {
	w := newInvoiceWorld(t)
	w.list(invW1) // listed, but no such stream on the ledger
	o := nativeOpts("x", "1")
	o.FixedExpireAt = now() + 120_000
	_, err := w.create(o)
	wantCodeOf(t, err, ErrOutcomeUnknown)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}
