package varnir

// The ledger-invoice follow-ups (the SDK ledger-invoices design
// section 6b): a clean "Transaction Exists" on a create, "nothing was signed"
// only where true, member-signed tenancy invoices, and the deposit minimum.
// Ports of the TypeScript reference's cases
// (the TypeScript SDK's test/ledger-invoices.test.ts) against the fake world,
// plus the shared vectors testdata/invoices-followups.json (generated from the
// reference by generate-invoices-followups.ts).

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	al "github.com/activeledger/SDK-Golang/v2"
)

// -- the shared vectors ---------------------------------------------------------

// orderedObject decodes a JSON object into an al.Object keeping its key order,
// so a vector entry is serialised as the reference wrote it.
func orderedObject(t *testing.T, raw []byte) *al.Object {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value func() al.Value
	value = func() al.Value {
		tok, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		switch v := tok.(type) {
		case json.Delim:
			if v == '{' {
				o := al.NewObject()
				for dec.More() {
					key, _ := dec.Token()
					o.Set(key.(string), value())
				}
				dec.Token()
				return o
			}
			t.Fatalf("arrays are not used in these vectors")
		case json.Number:
			n, err := v.Int64()
			if err != nil {
				t.Fatalf("not an integer: %s", v)
			}
			return n
		}
		return tok
	}
	o, ok := value().(*al.Object)
	if !ok {
		t.Fatalf("not an object: %s", raw)
	}
	return o
}

type invoiceFollowupVectors struct {
	EntryUmids []struct {
		Name     string          `json:"name"`
		Entry    json.RawMessage `json:"entry"`
		JSON     string          `json:"json"`
		Expected []string        `json:"expected"`
	} `json:"entryUmids"`
	InvoiceTerms []struct {
		Name     string          `json:"name"`
		Master   any             `json:"master"`
		Version  int64           `json:"version"`
		Network  string          `json:"network"`
		Token    string          `json:"token"`
		Expected json.RawMessage `json:"expected"`
		Error    string          `json:"error"`
	} `json:"invoiceTerms"`
	TenancyCreates []struct {
		Name  string `json:"name"`
		Input struct {
			Contract  string `json:"contract"`
			Creator   string `json:"creator"`
			Wallet    string `json:"wallet"`
			Network   string `json:"network"`
			Token     string `json:"token"`
			Amount    string `json:"amount"`
			Expires   int64  `json:"expires"`
			Namespace string `json:"namespace"`
			Tenant    struct {
				ID           string      `json:"id"`
				Version      int64       `json:"version"`
				ShardID      string      `json:"shardId"`
				Fees         InvoiceFees `json:"fees"`
				MemberSigned bool        `json:"memberSigned"`
			} `json:"tenant"`
		} `json:"input"`
		ExpireAt int64  `json:"expireAt"`
		JSON     string `json:"json"`
	} `json:"tenancyCreates"`
	DepositMinimums []struct {
		Name       string  `json:"name"`
		Token      string  `json:"token"`
		Symbol     string  `json:"symbol"`
		Decimals   int     `json:"decimals"`
		AmountRaw  string  `json:"amountRaw"`
		LedgerCode string  `json:"ledgerCode"`
		Label      string  `json:"label"`
		Expected   *string `json:"expected"`
	} `json:"depositMinimums"`
}

func loadInvoiceFollowupVectors(t *testing.T) invoiceFollowupVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/invoices-followups.json")
	if err != nil {
		t.Fatalf("invoice follow-up vectors missing - run ./copy-vectors.sh: %v", err)
	}
	var v invoiceFollowupVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("invoice follow-up vectors unreadable: %v", err)
	}
	return v
}

func TestInvoiceFollowupVectorsHaveExactlyTheReferenceCases(t *testing.T) {
	v := loadInvoiceFollowupVectors(t)
	got := map[string]int{"entryUmids": len(v.EntryUmids), "invoiceTerms": len(v.InvoiceTerms), "tenancyCreates": len(v.TenancyCreates), "depositMinimums": len(v.DepositMinimums)}
	want := map[string]int{"entryUmids": 2, "invoiceTerms": 9, "tenancyCreates": 2, "depositMinimums": 22}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("case counts %v, want %v: regenerate or update the guard", got, want)
	}
}

func TestEntryUmidsMatchTheReference(t *testing.T) {
	for _, c := range loadInvoiceFollowupVectors(t).EntryUmids {
		entry := orderedObject(t, c.Entry)
		if text, _ := al.CanonicalJSON(entry); text != c.JSON {
			t.Fatalf("%s: serialised\n%s\nwant\n%s", c.Name, text, c.JSON)
		}
		got, err := InvoiceEntryUmids(entry)
		if err != nil || !reflect.DeepEqual(got, c.Expected) {
			t.Errorf("%s: umids %v (%v), want %v", c.Name, got, err, c.Expected)
		}
	}
}

func TestInvoiceTermsForMatchesTheReference(t *testing.T) {
	for _, c := range loadInvoiceFollowupVectors(t).InvoiceTerms {
		fees, err := InvoiceTermsFor(c.Master, c.Version, c.Network, c.Token)
		if c.Error != "" {
			if err == nil || err.Error() != c.Error {
				t.Errorf("%s: error %v, want %q", c.Name, err, c.Error)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		gotRaw, _ := json.Marshal(fees)
		var got, want any
		json.Unmarshal(gotRaw, &got)
		json.Unmarshal(c.Expected, &want)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %s, want %s", c.Name, gotRaw, c.Expected)
		}
	}
}

func TestMemberSignedCreatesMatchTheReferenceBytes(t *testing.T) {
	for _, c := range loadInvoiceFollowupVectors(t).TenancyCreates {
		in := c.Input
		tx := InvoiceCreateTx(InvoiceCreateArgs{
			Contract: in.Contract, Creator: in.Creator, Wallet: in.Wallet, Network: in.Network, Token: in.Token,
			Amount: in.Amount, Expires: in.Expires, Namespace: in.Namespace, Expire: c.ExpireAt,
			Tenant: &InvoiceTenantTag{ID: in.Tenant.ID, Version: in.Tenant.Version, ShardID: in.Tenant.ShardID, Fees: in.Tenant.Fees, MemberSigned: in.Tenant.MemberSigned},
		})
		tx.Set("$r", al.NewObject().Set("tenant", in.Tenant.ID))
		if text, _ := al.CanonicalJSON(tx); text != c.JSON {
			t.Errorf("%s:\n%s\nwant\n%s", c.Name, text, c.JSON)
		}
	}
}

func TestDepositMinimumsMatchTheReference(t *testing.T) {
	for _, c := range loadInvoiceFollowupVectors(t).DepositMinimums {
		want := ""
		if c.Expected != nil {
			want = *c.Expected
		}
		if got := ledgerInvoiceMinimumProblem(c.LedgerCode, c.Label, c.Token, c.Symbol, c.Decimals, c.AmountRaw); got != want {
			t.Errorf("%s: %q, want %q", c.Name, got, want)
		}
		// The flow names the chain by the registry's own label.
		if got := registryLabel(c.LedgerCode); got != c.Label {
			t.Errorf("%s: label %q, want %q", c.Name, got, c.Label)
		}
	}
}

// -- a clean "Transaction Exists" on a create ----------------------------------

// firstThenStale creates with the token, then empties the wallet's index (a
// stale read), so only the entry's umid can find the first invoice.
func firstThenStale(t *testing.T) (*invoiceWorld, CreateInvoiceOptions) {
	w, fixed := retryWorld(t)
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	w.mustCreate(o)
	w.streams[invW1]["openInvoices"] = map[string]any{}
	w.api = nil
	return w, o
}

func TestACleanTransactionExistsWithTheTokenReturnsTheOpenInvoiceItNames(t *testing.T) {
	w, o := firstThenStale(t)
	inv := w.mustCreate(o)
	if inv.ID != InvoiceIDOf(w.umid(1)) || inv.UMID != w.umid(1) || len(w.committed) != 1 || len(w.sent) != 2 {
		t.Fatalf("id %s umid %s committed %d sent %d", inv.ID, inv.UMID, len(w.committed), len(w.sent))
	}
	if len(w.api) != 1 || w.api[0].fields["ledgerInvoiceId"] != inv.ID || !inv.Registered {
		t.Fatalf("registration %+v", w.api)
	}
}

func TestACleanTransactionExistsWithoutTheTokenIsUnknownNeverRejected(t *testing.T) {
	w := oneWallet(t)
	w.refusals = []string{"Transaction Exists : abc"}
	_, err := w.create(nativeOpts("x", "1"))
	e := wantCodeOf(t, err, ErrOutcomeUnknown)
	if !strings.Contains(e.Message, "ListInvoices") {
		t.Fatalf("message %q", e.Message)
	}
}

func TestACleanTransactionExistsWhoseInvoiceIsNotReadableAsOursIsUnknown(t *testing.T) {
	w, fixed := retryWorld(t)
	w.refusals = []string{"Transaction Exists : abc"}
	o := nativeOpts("x", "1")
	o.FixedExpireAt = fixed
	_, err := w.create(o)
	wantCodeOf(t, err, ErrOutcomeUnknown)
}

func TestATransactionExistsInvoiceThatIsNotOursIsUnknownNeverReturned(t *testing.T) {
	for name, change := range map[string]map[string]any{
		"another creator":  {"creator": strings.Repeat("e", 64)},
		"another wallet":   {"wallet": invW2},
		"another kind":     {"kind": "varnir.wallet"},
		"malformed amount": {"amount": "1e6"},
		"unknown state":    {"state": "pending"},
	} {
		t.Run(name, func(t *testing.T) {
			w, o := firstThenStale(t)
			doc := w.streams[InvoiceIDOf(w.umid(1))]
			for k, v := range change {
				doc[k] = v
			}
			_, err := w.create(o)
			wantCodeOf(t, err, ErrOutcomeUnknown)
			if len(w.api) != 0 {
				t.Fatal("an invoice not ours was registered")
			}
		})
	}
}

func TestATransactionExistsInvoiceSettledSinceIsAlreadySettledWithItsID(t *testing.T) {
	for _, state := range []string{"paid", "cancelled", "expired"} {
		t.Run(state, func(t *testing.T) {
			w, o := firstThenStale(t)
			id := InvoiceIDOf(w.umid(1))
			w.streams[id]["state"] = state
			_, err := w.create(o)
			e := wantCodeOf(t, err, ErrAlreadySettled)
			if e.InvoiceID != id || !strings.Contains(e.Message, state) || !strings.Contains(e.Message, "Transaction Exists") {
				t.Fatalf("invoice id %q message %q", e.InvoiceID, e.Message)
			}
		})
	}
}

func TestATransactionExistsAfterATransportFailureAlsoFindsTheInvoiceByItsUmid(t *testing.T) {
	w, o := firstThenStale(t)
	w.refusals, w.refusalsAfterTransport = []string{"Transaction Exists : " + w.umid(1)}, true
	inv := w.mustCreate(o)
	if inv.ID != InvoiceIDOf(w.umid(1)) || len(w.committed) != 1 {
		t.Fatalf("id %s committed %d", inv.ID, len(w.committed))
	}
}

func TestATransactionExistsUnderTheOldBuildRuleIsFoundByTheWholeEntry(t *testing.T) {
	// Below build 51103 the umid is sha256 of the whole entry as sent: the
	// second candidate. The invoice is moved to the id that rule names.
	w, o := firstThenStale(t)
	first := InvoiceIDOf(w.umid(1))
	old := sha256Hex(w.sent[0].body)
	w.streams[InvoiceIDOf(old)] = w.streams[first]
	delete(w.streams, first)
	inv := w.mustCreate(o)
	if inv.ID != InvoiceIDOf(old) || inv.UMID != old {
		t.Fatalf("id %s umid %s", inv.ID, inv.UMID)
	}
}

// -- "nothing was signed" only where true -----------------------------------------

func TestAfterSignedCreatesWereRefusedTheErrorNeverSaysNothingWasSigned(t *testing.T) {
	t.Run("an unreadable next wallet", func(t *testing.T) {
		w := newInvoiceWorld(t)
		w.list(invW1, invW2)
		w.putWallet(invW1, nil)
		w.putWallet(invW2, nil)
		w.refusals = []string{"Invoices - INVOICE_WALLET_FULL: x"}
		w.onSubmit = func(map[string]any) { w.unreadable[invW2] = true }
		_, err := w.create(nativeOpts("x", "1"))
		e := wantCodeOf(t, err, ErrNodeUnreachable)
		if !strings.Contains(e.Message, "Every create this call signed was refused, so nothing was committed.") || strings.Contains(e.Message, "Nothing was signed") {
			t.Fatalf("message %q", e.Message)
		}
	})
	t.Run("no usable wallet on a retry", func(t *testing.T) {
		w, fixed := retryWorld(t)
		w.refusals = []string{"Invoices - INVOICE_WALLET_FULL: x"}
		o := nativeOpts("x", "1")
		o.FixedExpireAt = fixed
		_, err := w.create(o)
		e := wantCodeOf(t, err, ErrValidation)
		if !strings.Contains(e.Message, "Every create this call signed was refused") || strings.Contains(e.Message, "Nothing was signed") {
			t.Fatalf("message %q", e.Message)
		}
	})
	t.Run("a next amount past 30 digits on the next wallet", func(t *testing.T) {
		w := newInvoiceWorld(t)
		w.list(invW1, invW2)
		w.putWallet(invW1, nil)
		w.putWallet(invW2, nil)
		amount := strings.Repeat("9", 24) + ".999999" // 30 nines raw: the next amount has 31 digits
		w.openOf(invW2)[InvoiceIndexKey("TRX-NILE", "#native", strings.Repeat("9", 30))] = map[string]any{"invoiceId": "x", "expires": now() + 3_600_000}
		w.refusals = []string{"Invoices - INVOICE_WALLET_FULL: x"}
		_, err := w.create(nativeOpts("x", amount))
		e := wantCodeOf(t, err, ErrValidation)
		if !strings.Contains(e.Message, "more than 30 digits") || !strings.Contains(e.Message, "Every create this call signed was refused") {
			t.Fatalf("message %q", e.Message)
		}
	})
	t.Run("before anything is signed it still says so", func(t *testing.T) {
		w := newInvoiceWorld(t)
		w.list(invW1)
		w.unreadable[invW1] = true
		_, err := w.create(nativeOpts("x", "1"))
		e := wantCodeOf(t, err, ErrNodeUnreachable)
		if !strings.Contains(e.Message, "Nothing was signed.") || len(w.sent) != 0 {
			t.Fatalf("message %q", e.Message)
		}
	})
}

// -- member-signed tenancy invoices -------------------------------------------

var invTenant = strings.Repeat("7e", 32)

// jsonCopy is v as a node read decodes it (numbers as float64).
func jsonCopy(v map[string]any) map[string]any {
	raw, _ := json.Marshal(v)
	var out map[string]any
	json.Unmarshal(raw, &out)
	return out
}

func tenantMaster(o map[string]any, rule map[string]any) map[string]any {
	asset := "TRX-NILE:" + invUSDT
	invoiceFee := map[string]any{
		"service": map[string]any{"bps": 100, "assets": map[string]any{asset: map[string]any{"min": "250000", "flat": "0"}}},
		"deposit": map[string]any{"bps": 50, "assets": map[string]any{asset: map[string]any{"min": "100000", "flat": "0"}}},
	}
	for k, v := range rule {
		invoiceFee[k] = v
	}
	m := map[string]any{
		"kind": "varnir.tenant", "tenantId": invTenant,
		"signing":   map[string]any{"mode": "membership", "leaseMs": 30 * 86_400_000},
		"suspended": false,
		"feeConfig": map[string]any{"version": 3, "shards": 4, "rates": map[string]any{}, "invoiceFee": invoiceFee},
		"invoiceFeeCeiling": map[string]any{
			"service": map[string]any{"bps": 120, "assets": map[string]any{asset: map[string]any{"min": "500000", "flat": "100000"}}},
			"deposit": map[string]any{"bps": 100, "assets": map[string]any{asset: map[string]any{"min": "500000", "flat": "0"}}},
			"version": 1,
		},
	}
	for k, v := range o {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return jsonCopy(m)
}

var memberSignedRule = map[string]any{"memberSigned": true}

// member makes this identity a member of master, with USDT in the registry and W1 listed.
func member(t *testing.T, master map[string]any, tm map[string]any) *invoiceWorld {
	w := oneWallet(t)
	w.streams[invTenant] = master
	record := map[string]any{"h": tenantMemberHash(master, vecIdentity), "issued": 10, "expires": now() + 10*86_400_000, "m": invTenant}
	for k, v := range tm {
		if v == nil {
			delete(record, k)
		} else {
			record[k] = v
		}
	}
	w.streams[vecIdentity] = jsonCopy(map[string]any{"tm": record})
	w.tokenDoc = `{"tokens":{"TRX-NILE":{"` + invUSDT + `":{"symbol":"USDT","decimals":6,"enabled":true}}}}`
	return w
}

func usdtOpts(amount string) CreateInvoiceOptions {
	o := nativeOpts("x", amount)
	o.Currency = "USDT"
	return o
}

func TestAMemberOfATenancyAllowingMemberSignedInvoicesSignsATenancyInvoiceItself(t *testing.T) {
	master := tenantMaster(nil, memberSignedRule)
	w := member(t, master, nil)
	before := now()
	inv := w.mustCreate(usdtOpts("100"))
	if len(w.sent) != 1 {
		t.Fatalf("sent %d", len(w.sent))
	}
	sent := w.sent[0]
	if keys := jsonKeys(t, sent.txRaw); !reflect.DeepEqual(keys, []string{"$namespace", "$contract", "$entry", "$i", "$o", "$expire", "$r"}) {
		t.Fatalf("keys %v", keys)
	}
	fees, err := InvoiceTermsFor(master, 3, "TRX-NILE", invUSDT)
	if err != nil {
		t.Fatal(err)
	}
	index, _ := shardIndexFor(vecIdentity, master["feeConfig"])
	shard := shardStreamID(invTenant, index)
	feesJSON := jsonCopy(map[string]any{"f": fees})["f"]
	wantI := map[string]any{"owner": map[string]any{"$stream": vecIdentity, "invoice": invoiceOf(sent.tx),
		"tenant": map[string]any{"id": invTenant, "version": float64(3), "maxFee": "0", "invoiceFee": feesJSON}}}
	if !reflect.DeepEqual(sent.tx["$i"], wantI) {
		t.Fatalf("$i = %v, want %v (no $i.tenant: nothing for the tenancy to sign)", sent.tx["$i"], wantI)
	}
	wantO := map[string]any{"wallet": map[string]any{"$stream": invW1}, "tenant": map[string]any{"$stream": shard}}
	if !reflect.DeepEqual(sent.tx["$o"], wantO) || !reflect.DeepEqual(sent.tx["$r"], map[string]any{"tenant": invTenant}) {
		t.Fatalf("$o %v $r %v", sent.tx["$o"], sent.tx["$r"])
	}
	if exp, _ := intOf(sent.tx["$expire"]); exp > before+3_600_000 || exp < before {
		t.Fatalf("$expire %d: a member-signed create carries $expire within the hour", exp)
	}
	if len(sent.sigs) != 1 || sent.sigs[vecIdentity] == nil {
		t.Fatalf("sigs %v: the member alone signs", sent.sigs)
	}
	if sent.host != invLedger {
		t.Fatalf("sent to %s: a tenancy write enters at the tenancy family's ledger node", sent.host)
	}
	if inv.Tenant == nil || !reflect.DeepEqual(*inv.Tenant, InvoiceTenant{ID: invTenant, ShardID: shard, Fees: fees}) || inv.RawAmount != "100000000" {
		t.Fatalf("tenant %+v raw %s", inv.Tenant, inv.RawAmount)
	}
}

func TestAMemberSignedRetryWithTheTokenIsLookedUpLikeAHubOne(t *testing.T) {
	w := member(t, tenantMaster(nil, memberSignedRule), nil)
	fixed := now() + 120_000
	w.loseReply = 1
	o := usdtOpts("100")
	o.FixedExpireAt = fixed
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	inv := w.mustCreate(o)
	if len(w.sent) != 1 || inv.ID != InvoiceIDOf(w.umid(1)) {
		t.Fatalf("sent %d id %s", len(w.sent), inv.ID)
	}
	if exp, _ := intOf(w.txAt(0)["$expire"]); exp != fixed {
		t.Fatalf("$expire %d, want the token %d", exp, fixed)
	}
}

func TestAMemberWhoseTenancyDoesNotAllowMemberSignedInvoicesIsRefusedBeforeSigning(t *testing.T) {
	for name, master := range map[string]map[string]any{
		"the rule has no memberSigned": tenantMaster(nil, nil),
		"live signing":                 tenantMaster(map[string]any{"signing": map[string]any{"mode": "live"}}, memberSignedRule),
		"no signing (live)":            tenantMaster(map[string]any{"signing": nil}, memberSignedRule),
	} {
		t.Run(name, func(t *testing.T) {
			w := member(t, master, nil)
			_, err := w.create(usdtOpts("100"))
			if e := wantCodeOf(t, err, ErrValidation); !strings.Contains(e.Message, "does not allow member-signed invoices") || strings.Contains(e.Message, "gateway") {
				t.Fatalf("message %q", e.Message)
			}
			if len(w.sent) != 0 {
				t.Fatal("something was signed")
			}
		})
	}
}

func TestATenancyNotInMembershipSigningGetsItsOwnWording(t *testing.T) {
	w := member(t, tenantMaster(map[string]any{"signing": map[string]any{"mode": "live"}}, memberSignedRule), nil)
	_, err := w.create(usdtOpts("100"))
	if e := wantCodeOf(t, err, ErrValidation); !strings.Contains(e.Message, "signs every transaction itself") {
		t.Fatalf("message %q", e.Message)
	}
}

func TestAMemberWhoseMembershipCannotSignIsRefusedBeforeSigning(t *testing.T) {
	for name, tc := range map[string]struct {
		master map[string]any
		tm     map[string]any
		code   ErrorCode
	}{
		"revoked":                     {tenantMaster(map[string]any{"revokedBefore": 50}, memberSignedRule), nil, ErrTenantNotMember},
		"sub-tenancy":                 {tenantMaster(map[string]any{"parentId": strings.Repeat("9f", 32)}, memberSignedRule), nil, ErrValidation},
		"older record naming no m":    {tenantMaster(nil, memberSignedRule), map[string]any{"m": nil}, ErrValidation},
		"suspended":                   {tenantMaster(map[string]any{"suspended": true}, memberSignedRule), nil, ErrContractRejected},
		"not a tenancy stream":        {tenantMaster(map[string]any{"kind": "varnir.wallet"}, memberSignedRule), nil, ErrTenantReadFailed},
		"tenancy absent on the nodes": {nil, nil, ErrTenantReadFailed},
	} {
		t.Run(name, func(t *testing.T) {
			master := tc.master
			if master == nil {
				master = tenantMaster(nil, memberSignedRule)
			}
			w := member(t, master, tc.tm)
			if tc.master == nil {
				delete(w.streams, invTenant)
			}
			_, err := w.create(usdtOpts("100"))
			wantCodeOf(t, err, tc.code)
			if len(w.sent) != 0 {
				t.Fatal("something was signed")
			}
		})
	}
}

// No membership lease (2026-11-30): a record past expires, or ending before
// $expire, is still a member and signs a tenancy invoice.
func TestNoLeaseARecordPastExpiresIsStillAMember(t *testing.T) {
	for _, expires := range []int64{now() - 1, now() + 60_000} {
		w := member(t, tenantMaster(nil, memberSignedRule), map[string]any{"expires": expires})
		inv := w.mustCreate(usdtOpts("100"))
		if _, tagged := w.txAt(-1)["$i"].(map[string]any)["owner"].(map[string]any)["tenant"]; !tagged || inv.Tenant == nil || inv.Tenant.ID != invTenant {
			t.Fatalf("expires %d: tagged %v tenant %+v", expires, tagged, inv.Tenant)
		}
	}
}

func TestAnAssetTheTenancyDoesNotInvoiceIsRefusedBeforeSigning(t *testing.T) {
	w := member(t, tenantMaster(nil, memberSignedRule), nil)
	_, err := w.create(nativeOpts("x", "1"))
	if e := wantCodeOf(t, err, ErrValidation); !strings.Contains(e.Message, "does not invoice TRX-NILE:#native") || len(w.sent) != 0 {
		t.Fatalf("message %q sent %d", e.Message, len(w.sent))
	}
}

func TestAnUnreadableIdentityOrTenancySignsNothingRetryable(t *testing.T) {
	for _, id := range []string{vecIdentity, invTenant} {
		w := member(t, tenantMaster(nil, memberSignedRule), nil)
		w.unreadable[id] = true
		_, err := w.create(usdtOpts("100"))
		if e := wantCodeOf(t, err, ErrNodeUnreachable); !e.Retryable || len(w.sent) != 0 {
			t.Fatalf("%s: retryable %v sent %d", id, e.Retryable, len(w.sent))
		}
	}
}

func TestAMembersWalletWithItsOwnTenancysDepositFeeTakesTheInvoiceAnotherTenancysDoesNot(t *testing.T) {
	w := member(t, tenantMaster(nil, memberSignedRule), nil)
	w.list(invW2)
	w.putWallet(invW1, map[string]any{"depositFeeRule": map[string]any{"tenantId": "other"}})
	w.putWallet(invW2, map[string]any{"depositFeeRule": map[string]any{"tenantId": invTenant}})
	inv := w.mustCreate(usdtOpts("100"))
	if inv.WalletID != invW2 || !reflect.DeepEqual(w.wallets(), []string{invW2}) {
		t.Fatalf("wallet %s signed for %v", inv.WalletID, w.wallets())
	}
}

func TestTheLedgerRefusingAMemberSignedCreateIsContractRejected(t *testing.T) {
	w := member(t, tenantMaster(nil, memberSignedRule), nil)
	w.refusals = []string{"Invoices - this tenancy approves each invoice: name your shard in $i.tenant, signed by the tenancy's key (its gateway), or ask the tenancy to allow member-signed invoices"}
	_, err := w.create(usdtOpts("100"))
	if e := wantCodeOf(t, err, ErrContractRejected); !strings.HasPrefix(e.Message, "This identity belongs to a tenancy that does not allow member-signed invoices") {
		t.Fatalf("message %q", e.Message)
	}
}

func TestAMemberSignedRetryFindsItsFirstInvoiceEvenAfterTheTenancyTurnedMemberSignedOff(t *testing.T) {
	w := member(t, tenantMaster(nil, memberSignedRule), nil)
	fixed := now() + 120_000
	w.loseReply = 1
	o := usdtOpts("100")
	o.FixedExpireAt = fixed
	if _, err := w.create(o); err == nil {
		t.Fatal("the lost reply must fail the first call")
	}
	w.streams[invTenant] = tenantMaster(nil, nil)
	inv := w.mustCreate(o)
	if inv.ID != InvoiceIDOf(w.umid(1)) || len(w.sent) != 1 {
		t.Fatalf("id %s sent %d", inv.ID, len(w.sent))
	}
}

func TestWithoutATokenAMemberRefusalComesBeforeAnyWalletIsClaimed(t *testing.T) {
	w := member(t, tenantMaster(nil, nil), nil)
	w.listed = nil
	o := usdtOpts("100")
	o.NewWallet = true
	_, err := w.create(o)
	wantCodeOf(t, err, ErrValidation)
	if len(w.claimed) != 0 {
		t.Fatalf("claimed %v", w.claimed)
	}
}

// -- the deposit minimum ------------------------------------------------------

func TestAnAmountBelowTheNativeDepositMinimumIsRefusedBeforeAnyReadOrSignature(t *testing.T) {
	w := oneWallet(t)
	// Tron Nile's testnet native minimum is 0.1 TRX.
	_, err := w.create(nativeOpts("x", "0.099999"))
	e := wantCodeOf(t, err, ErrValidation)
	if e.Message != "The minimum payment on Tron Nile is 0.1 TRX. Smaller deposits are not registered, so this invoice could never be paid. Nothing was signed." {
		t.Fatalf("message %q", e.Message)
	}
	if len(w.sent) != 0 || len(w.claimed) != 0 || len(w.reads) != 0 {
		t.Fatalf("sent %d claimed %v reads %v", len(w.sent), w.claimed, w.reads)
	}
}

func TestAnAmountExactlyAtTheDepositMinimumIsInvoiced(t *testing.T) {
	w := oneWallet(t)
	w.mustCreate(nativeOpts("x", "0.1"))
	if amountOfTx(w.txAt(-1)) != "100000" {
		t.Fatalf("amount %s", amountOfTx(w.txAt(-1)))
	}
}

func TestAStablecoinBelowOneUnitIsRefusedATokenWithNoKnownValueIsNotGated(t *testing.T) {
	w := oneWallet(t)
	other := strings.Repeat("77", 20)
	w.tokenDoc = `{"tokens":{"TRX-NILE":{"` + invUSDT + `":{"symbol":"USDT","decimals":6,"enabled":true},"` + other + `":{"symbol":"ZZZ","decimals":6,"enabled":true}}}}`
	_, err := w.create(usdtOpts("0.5"))
	if e := wantCodeOf(t, err, ErrValidation); !strings.HasPrefix(e.Message, "The minimum payment on Tron Nile is 1 USDT.") || len(w.sent) != 0 {
		t.Fatalf("message %q sent %d", e.Message, len(w.sent))
	}
	o := nativeOpts("x", "0.000001")
	o.Currency = "ZZZ"
	w.mustCreate(o)
	if amountOfTx(w.txAt(-1)) != "1" {
		t.Fatalf("amount %s", amountOfTx(w.txAt(-1)))
	}
}
