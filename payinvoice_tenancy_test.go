package varnir

// PayInvoice for tenancy invoices and tenancy members against the invoice
// world's mock ledger: what is signed, and every refusal that must happen
// BEFORE anything is signed (decisions 2026-11-29 Q1, Q2, Q4, Q5).

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

var (
	tenInvoiceTenant = strings.Repeat("b7", 32)
	tenOtherTenant   = strings.Repeat("c8", 32)
)

func tenFeeConfig() map[string]any {
	return map[string]any{"version": float64(3), "shards": float64(1), "rates": map[string]any{"transfer": map[string]any{"bps": float64(10), "flat": "1000"}}}
}

func tenMaster(id string, extra map[string]any) map[string]any {
	m := map[string]any{"kind": "varnir.tenant", "tenantId": id, "feeConfig": tenFeeConfig(),
		"signing": map[string]any{"mode": "membership"}, "suspended": false}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// tenShard is shard 0 of id with a usable, priced copy.
func tenShard(id string) map[string]any {
	return map[string]any{"kind": "varnir.tenant.shard", "tenantId": id, "index": float64(0), "copy": map[string]any{
		"epoch": float64(1), "validUntil": float64(time.Now().Add(time.Hour).UnixMilli()), "tenantId": id, "seq": float64(1),
		"feeConfig": tenFeeConfig(), "suspended": false, "creditPrices": map[string]any{"invoice.service": float64(5)}}}
}

// tenancyWorld is payWorld with a tenancy invoice (tenant b7..., a 1% fee) and
// the tenancy's master and shard. The payer is not a member and has an owner key.
func tenancyWorld(t *testing.T) *invoiceWorld {
	t.Helper()
	w := payWorld(t)
	w.streams[invINV]["tenantId"] = tenInvoiceTenant
	w.streams[invINV]["fees"] = map[string]any{"service": map[string]any{"bps": float64(100), "min": "250000", "flat": "0"}, "deposit": nil}
	w.streams[tenInvoiceTenant] = tenMaster(tenInvoiceTenant, nil)
	w.streams[shardStreamID(tenInvoiceTenant, 0)] = tenShard(tenInvoiceTenant)
	w.setKey(100, nil)
	return w
}

// setKey serves this client's key as an authority of the stake, through the
// gateway listing the SDK reads keys from.
func (w *invoiceWorld) setKey(stake int, policy map[string]any) {
	_, onWire, err := OnWirePublicKey(w.client.PublicKey)
	if err != nil {
		w.t.Fatal(err)
	}
	w.streams[vecIdentity+"%3Astream"] = map[string]any{"authorities": []any{map[string]any{"public": onWire, "type": "secp256k1", "stake": float64(stake)}}}
	if policy != nil {
		state := w.streams[vecIdentity]
		state["restrictions"] = map[string]any{keyHash("", onWire): map[string]any{"policy": policy}}
	}
}

// makeMember gives the payer a live membership record of tenancy id (a
// membership-signing tenancy unless the master says otherwise).
func (w *invoiceWorld) makeMember(id string, extra map[string]any) {
	master := w.streams[id]
	if master == nil {
		master = tenMaster(id, extra)
		w.streams[id] = master
	}
	w.streams[vecIdentity]["tm"] = map[string]any{"h": tenantMemberHash(master, vecIdentity), "issued": float64(1000),
		"expires": float64(time.Now().Add(24 * time.Hour).UnixMilli()), "m": id}
}

func (w *invoiceWorld) payAs(opts PayInvoiceOptions) (*PaidInvoice, error) {
	return w.client.PayInvoice(context.Background(), invINV, opts)
}

func TestPayInvoiceTenancyInvoiceNamesTheCreatorsShard(t *testing.T) {
	w := tenancyWorld(t)
	got, err := w.pay()
	if err != nil {
		t.Fatal(err)
	}
	shard := shardStreamID(tenInvoiceTenant, 0)
	s := w.sent[0]
	wantO := map[string]any{"invoice": map[string]any{"$stream": invINV}, "wallet": map[string]any{"$stream": invW1},
		"to": map[string]any{"$stream": payCreator}, "invoiceTenant": map[string]any{"$stream": shard}}
	if !reflect.DeepEqual(s.tx["$o"], wantO) || s.tx["$entry"] != "payinvoice" {
		t.Fatalf("tx = %v", s.tx)
	}
	if _, tagged := s.tx["$i"].(map[string]any)["owner"].(map[string]any)["tenant"]; tagged {
		t.Fatal("a non-member paid tagged")
	}
	// 1% of 2,500,000 is 25,000, below the 250,000 minimum.
	if got.ServiceFee != "250000" || got.PayerFee != "0" || got.Shards.Invoice != shard || got.Shards.Payer != "" {
		t.Fatalf("result %+v", got)
	}
}

func TestPayInvoiceMalformedTenancyInvoiceNamesNoShard(t *testing.T) {
	w := payWorld(t)
	w.streams[invINV]["tenantId"] = "t1"
	got, err := w.pay()
	if err != nil {
		t.Fatal(err)
	}
	if o := w.sent[0].tx["$o"].(map[string]any); o["invoiceTenant"] != nil || got.ServiceFee != "0" || got.Shards.Invoice != "" {
		t.Fatalf("$o = %v result %+v", o, got)
	}
}

func TestPayInvoiceMemberOfTheInvoicesTenancyPaysTaggedAutomatically(t *testing.T) {
	w := tenancyWorld(t)
	w.makeMember(tenInvoiceTenant, nil)
	got, err := w.pay()
	if err != nil {
		t.Fatal(err)
	}
	s := w.sent[0]
	owner := s.tx["$i"].(map[string]any)["owner"].(map[string]any)
	tag, _ := owner["tenant"].(map[string]any)
	// transfer fee: 10 bps of 2,500,000 = 2,500 + 1,000 flat.
	if tag == nil || tag["id"] != tenInvoiceTenant || tag["maxFee"] != "3500" || owner["invoiceId"] != invINV || owner["ref"] != invINV {
		t.Fatalf("owner = %v", owner)
	}
	o := s.tx["$o"].(map[string]any)
	if s.tx["$entry"] != "payinvoice" || o["tenant"] == nil || o["invoice"] == nil || o["wallet"] == nil || o["invoiceTenant"] == nil {
		t.Fatalf("tx = %v", s.tx)
	}
	if got.PayerFee != "3500" || got.Shards.Payer != shardStreamID(tenInvoiceTenant, 0) || got.Shards.Invoice != got.Shards.Payer {
		t.Fatalf("result %+v", got)
	}
}

func TestPayInvoiceMemberPaysAHubInvoiceTaggedToo(t *testing.T) {
	w := payWorld(t)
	w.setKey(100, nil)
	w.makeMember(tenOtherTenant, nil)
	// Another tenancy's member must name it (decision Q2).
	_, err := w.pay()
	wantCodeOf(t, err, ErrValidation)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
	if _, err := w.payAs(PayInvoiceOptions{Tenant: tenOtherTenant}); err != nil {
		t.Fatal(err)
	}
	owner := w.sent[0].tx["$i"].(map[string]any)["owner"].(map[string]any)
	if tag, _ := owner["tenant"].(map[string]any); tag == nil || tag["id"] != tenOtherTenant {
		t.Fatalf("owner = %v", owner)
	}
	if o := w.sent[0].tx["$o"].(map[string]any); o["invoiceTenant"] != nil {
		t.Fatalf("a hub invoice names no shard: %v", o)
	}
}

func TestPayInvoiceRevokedMemberPaysUntagged(t *testing.T) {
	w := payWorld(t)
	w.makeMember(tenOtherTenant, map[string]any{"revokedBefore": float64(5000)})
	if _, err := w.pay(); err != nil {
		t.Fatal(err)
	}
	if _, tagged := w.sent[0].tx["$i"].(map[string]any)["owner"].(map[string]any)["tenant"]; tagged {
		t.Fatal("a revoked member paid tagged")
	}
}

func TestPayInvoiceTenancyRefusesBeforeSigning(t *testing.T) {
	cases := []struct {
		name  string
		setup func(w *invoiceWorld)
		opts  PayInvoiceOptions
		code  ErrorCode
		text  string
	}{
		{"other tenancy not named", func(w *invoiceWorld) { w.makeMember(tenOtherTenant, nil) }, PayInvoiceOptions{}, ErrValidation, "pass tenant"},
		{"asMember refuse", func(w *invoiceWorld) { w.makeMember(tenInvoiceTenant, nil) }, PayInvoiceOptions{AsMember: "refuse"}, ErrValidation, "Nothing was signed"},
		{"live signing", func(w *invoiceWorld) {
			w.makeMember(tenInvoiceTenant, nil)
			w.streams[tenInvoiceTenant]["signing"] = map[string]any{"mode": "live"}
		}, PayInvoiceOptions{}, ErrTenantNeedsGateway, "signing live"},
		{"suspended payer tenancy", func(w *invoiceWorld) { w.makeMember(tenOtherTenant, map[string]any{"suspended": true}) }, PayInvoiceOptions{}, ErrContractRejected, "suspended"},
		{"named tenancy not a member", func(w *invoiceWorld) { w.streams[tenOtherTenant] = tenMaster(tenOtherTenant, nil) }, PayInvoiceOptions{Tenant: tenOtherTenant}, ErrTenantNotMember, ""},
		{"named tenancy missing", func(w *invoiceWorld) {}, PayInvoiceOptions{Tenant: tenOtherTenant}, ErrTenantReadFailed, ""},
		{"unpriceable: no credit price", func(w *invoiceWorld) {
			w.streams[shardStreamID(tenInvoiceTenant, 0)]["copy"].(map[string]any)["creditPrices"] = map[string]any{}
		}, PayInvoiceOptions{}, ErrNodeUnreachable, "cannot price"},
		{"unpriceable: lapsed copy", func(w *invoiceWorld) {
			w.streams[shardStreamID(tenInvoiceTenant, 0)]["copy"].(map[string]any)["validUntil"] = float64(1000)
		}, PayInvoiceOptions{}, ErrNodeUnreachable, "lapsed"},
		{"creator's shard unreadable", func(w *invoiceWorld) { w.unreadable[shardStreamID(tenInvoiceTenant, 0)] = true }, PayInvoiceOptions{}, ErrNodeUnreachable, "shard"},
		{"co-sign over: tenancy invoice", func(w *invoiceWorld) { w.setKey(0, map[string]any{"coSignOver": "100"}) }, PayInvoiceOptions{}, ErrValidation, "approval"},
		{"treasury over: tenancy invoice", func(w *invoiceWorld) {
			w.streams[vecIdentity]["hasTreasury"], w.streams[vecIdentity]["requiresTreasury"] = true, "0"
			w.setKey(0, nil)
		}, PayInvoiceOptions{}, ErrValidation, "approval"},
		{"governed key paying tagged", func(w *invoiceWorld) {
			w.makeMember(tenInvoiceTenant, nil)
			w.setKey(0, map[string]any{"coSignOver": "-1"})
		}, PayInvoiceOptions{}, ErrValidation, "spending policy"},
		{"key not among the identity's keys", func(w *invoiceWorld) {
			w.streams[vecIdentity+"%3Astream"] = map[string]any{"authorities": []any{}}
		}, PayInvoiceOptions{}, ErrNodeUnreachable, "key was not found"},
		{"balance covers the amount but not the member's fee", func(w *invoiceWorld) {
			w.makeMember(tenInvoiceTenant, nil)
			w.streams[vecIdentity]["layer2"] = map[string]any{"niles": map[string]any{"#native": map[string]any{"balance": "2503499"}}}
		}, PayInvoiceOptions{}, ErrInsufficientBalance, "tenancy fee of 3500"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := tenancyWorld(t)
			tc.setup(w)
			_, err := w.payAs(tc.opts)
			e := wantCodeOf(t, err, tc.code)
			if !strings.Contains(e.Message, tc.text) {
				t.Fatalf("message = %q, want it to contain %q", e.Message, tc.text)
			}
			if len(w.sent) != 0 {
				t.Fatal("something was signed")
			}
		})
	}
}

func TestPayInvoiceUntaggedHubPaymentIsNotApprovalChecked(t *testing.T) {
	// A hub invoice from a non-member keeps today's behaviour: no key read, no refusal (a proposal may follow on the ledger).
	w := payWorld(t)
	w.streams[vecIdentity]["hasTreasury"], w.streams[vecIdentity]["requiresTreasury"] = true, "0"
	if _, err := w.pay(); err != nil {
		t.Fatal(err)
	}
}

func TestPayInvoiceRejectsABadTenantOrAsMember(t *testing.T) {
	w := tenancyWorld(t)
	_, err := w.payAs(PayInvoiceOptions{Tenant: "nope"})
	wantCodeOf(t, err, ErrValidation)
	_, err = w.payAs(PayInvoiceOptions{AsMember: "maybe"})
	wantCodeOf(t, err, ErrValidation)
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}
