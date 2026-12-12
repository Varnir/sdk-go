package varnir

// The shared pay-invoice-tenancy.json vectors: paying a tenancy invoice, or
// paying as a tenancy member (plan stage B). Exact group counts, so a vectors
// file that changes shape fails here instead of being skipped.

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type payTenancyVectors struct {
	Builds []struct {
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
		// ExpireAt, Now: the member builds carry now.
		ExpireAt   int64  `json:"expireAt"`
		Now        int64  `json:"now"`
		JSON       string `json:"json"`
		PayerFee   string `json:"payerFee"`
		PayerShard string `json:"payerShard"`
		EntryLabel string `json:"entryLabel"`
	} `json:"builds"`
	DocChecks []struct {
		Name           string         `json:"name"`
		InvoiceID      string         `json:"invoiceId"`
		Payer          string         `json:"payer"`
		Now            int64          `json:"now"`
		Invoice        map[string]any `json:"invoice"`
		Expected       *payRefusalVec `json:"expected"`
		ExpectedFields map[string]any `json:"expectedFields"`
	} `json:"docChecks"`
	Funds []struct {
		Name      string         `json:"name"`
		InvoiceID string         `json:"invoiceId"`
		PayerDoc  map[string]any `json:"payerDoc"`
		PayerFee  string         `json:"payerFee"`
		Fields    struct {
			Network, Token, Amount string
			Key                    any `json:"key"`
		} `json:"fields"`
		Wallet   map[string]any `json:"wallet"`
		Expected *payRefusalVec `json:"expected"`
	} `json:"funds"`
	PayerTenancy []struct {
		Name         string          `json:"name"`
		Invoice      map[string]any  `json:"invoice"`
		PayerDoc     map[string]any  `json:"payerDoc"`
		Named        *string         `json:"named"`
		Payer        string          `json:"payer"`
		At           int64           `json:"at"`
		RecordMaster json.RawMessage `json:"recordMaster"`
		Expected     struct {
			TenantID *string        `json:"tenantId"`
			Named    bool           `json:"named"`
			Lookup   string         `json:"lookup"`
			Error    *payRefusalVec `json:"error"`
		} `json:"expected"`
	} `json:"payerTenancy"`
	MemberHere []struct {
		Name     string         `json:"name"`
		PayerDoc map[string]any `json:"payerDoc"`
		At       int64          `json:"at"`
		Expected *payRefusalVec `json:"expected"`
	} `json:"memberHere"`
	Approvals []struct {
		Name     string         `json:"name"`
		PayerDoc map[string]any `json:"payerDoc"`
		Key      *struct {
			Stake  int            `json:"stake"`
			Hash   string         `json:"hash"`
			Policy map[string]any `json:"policy"`
		} `json:"key"`
		Tagged         bool           `json:"tagged"`
		TenancyInvoice bool           `json:"tenancyInvoice"`
		Give           AssetAmount    `json:"give"`
		Expected       *payRefusalVec `json:"expected"`
	} `json:"approvals"`
	CreatorShard []struct {
		Name     string                    `json:"name"`
		TenantID string                    `json:"tenantId"`
		Creator  string                    `json:"creator"`
		Streams  map[string]map[string]any `json:"streams"`
		Expected struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		} `json:"expected"`
	} `json:"creatorShard"`
	Unpriceable []struct {
		Name     string         `json:"name"`
		TenantID string         `json:"tenantId"`
		Now      int64          `json:"now"`
		State    map[string]any `json:"state"`
		Expected *string        `json:"expected"`
	} `json:"unpriceable"`
}

type payRefusalVec struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func loadPayTenancyVectors(t *testing.T) payTenancyVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/pay-invoice-tenancy.json")
	if err != nil {
		t.Fatalf("reading testdata/pay-invoice-tenancy.json: %v (run copy-vectors.sh)", err)
	}
	var v payTenancyVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parsing testdata/pay-invoice-tenancy.json: %v", err)
	}
	return v
}

func sameRefusal(t *testing.T, name string, got *PayInvoiceRefusal, want *payRefusalVec) {
	t.Helper()
	switch {
	case want == nil && got != nil:
		t.Errorf("%s: refused %s %q, want none", name, got.Code, got.Message)
	case want != nil && got == nil:
		t.Errorf("%s: not refused, want %s %q", name, want.Code, want.Message)
	case want != nil && (string(got.Code) != want.Code || got.Message != want.Message):
		t.Errorf("%s: got %s %q, want %s %q", name, got.Code, got.Message, want.Code, want.Message)
	}
}

func TestPayInvoiceTenancyVectorCounts(t *testing.T) {
	v := loadPayTenancyVectors(t)
	got := []int{len(v.Builds), len(v.DocChecks), len(v.Funds), len(v.PayerTenancy), len(v.MemberHere), len(v.Approvals), len(v.CreatorShard), len(v.Unpriceable)}
	want := []int{5, 9, 4, 20, 5, 18, 8, 12}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("vector counts changed: builds, docChecks, funds, payerTenancy, memberHere, approvals, creatorShard, unpriceable = %v, want %v", got, want)
	}
}

func TestPayInvoiceTenancyVectorBuilds(t *testing.T) {
	for _, c := range loadPayTenancyVectors(t).Builds {
		var in struct {
			Contract, Namespace, Payer, Invoice, Wallet, Creator, Network, Token, Amount string
			InvoiceTenant                                                                string         `json:"invoiceTenant"`
			TenantID                                                                     string         `json:"tenantId"`
			Master                                                                       map[string]any `json:"master"`
			Parent                                                                       map[string]any `json:"parent"`
			PayerState                                                                   map[string]any `json:"payerState"`
		}
		if err := json.Unmarshal(c.Input, &in); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if in.TenantID == "" {
			tx := PayInvoiceTx(PayInvoiceArgs{
				Contract: in.Contract, Payer: in.Payer, Invoice: in.Invoice, Wallet: in.Wallet, Creator: in.Creator,
				Network: in.Network, Token: in.Token, Amount: in.Amount, Namespace: in.Namespace, Expire: c.ExpireAt,
				InvoiceTenant: in.InvoiceTenant,
			})
			if got, err := Canonical(tx); err != nil || got != c.JSON {
				t.Errorf("%s:\n got %s (%v)\nwant %s", c.Name, got, err, c.JSON)
			}
			continue
		}
		built, err := BuildMemberPayInvoice(MemberPayInvoiceArgs{
			Contract: in.Contract, Namespace: in.Namespace, Payer: in.Payer, Invoice: in.Invoice, Wallet: in.Wallet, Creator: in.Creator,
			Network: in.Network, Token: in.Token, Amount: in.Amount, InvoiceTenant: in.InvoiceTenant, TenantID: in.TenantID,
			Master: in.Master, Parent: in.Parent, PayerState: in.PayerState, Expire: c.ExpireAt, Now: c.Now,
		})
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if got, err := Canonical(built.Tx); err != nil || got != c.JSON {
			t.Errorf("%s:\n got %s (%v)\nwant %s", c.Name, got, err, c.JSON)
		}
		if built.Quote.Fee != c.PayerFee || built.ShardID != c.PayerShard || built.EntryLabel != c.EntryLabel {
			t.Errorf("%s: fee %s shard %s label %s, want %s %s %s", c.Name, built.Quote.Fee, built.ShardID, built.EntryLabel, c.PayerFee, c.PayerShard, c.EntryLabel)
		}
	}
}

func TestPayInvoiceTenancyVectorDocChecks(t *testing.T) {
	for _, c := range loadPayTenancyVectors(t).DocChecks {
		refusal, fields := PayInvoiceDocProblemTenancy(c.InvoiceID, c.Payer, c.Invoice, c.Now)
		sameRefusal(t, c.Name, refusal, c.Expected)
		var got map[string]any
		if fields != nil {
			got = map[string]any{"wallet": fields.Wallet, "creator": fields.Creator, "network": fields.Network, "token": fields.Token,
				"amount": fields.Amount, "kind": fields.Kind, "tenantId": nil, "fees": nil}
			if fields.Kind == PayInvoiceTenancy {
				got["tenantId"], got["fees"] = fields.TenantID, fields.Fees
			}
		}
		if !reflect.DeepEqual(got, c.ExpectedFields) {
			t.Errorf("%s: fields %v, want %v", c.Name, got, c.ExpectedFields)
		}
	}
}

func TestPayInvoiceTenancyVectorFunds(t *testing.T) {
	for _, c := range loadPayTenancyVectors(t).Funds {
		fields := PayInvoiceFields{Network: c.Fields.Network, Token: c.Fields.Token, Amount: c.Fields.Amount, Key: c.Fields.Key}
		sameRefusal(t, c.Name, PayInvoiceFundsProblemWithFee(c.InvoiceID, fields, c.Wallet, c.PayerDoc, c.PayerFee), c.Expected)
	}
}

func TestPayInvoiceTenancyVectorPayerTenancy(t *testing.T) {
	for _, c := range loadPayTenancyVectors(t).PayerTenancy {
		named := ""
		if c.Named != nil {
			named = *c.Named
		}
		var record *RecordMaster
		if len(c.RecordMaster) > 0 {
			var master map[string]any
			if err := json.Unmarshal(c.RecordMaster, &master); err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			record = &RecordMaster{Master: master}
		}
		got := PayInvoicePayerTenancy(c.Invoice, c.Payer, c.PayerDoc, c.At, named, record)
		want := c.Expected
		switch {
		case want.Error != nil:
			sameRefusal(t, c.Name, got.Err, want.Error)
		case want.Lookup != "":
			if got.Err != nil || got.Lookup != want.Lookup {
				t.Errorf("%s: got %+v, want lookup %s", c.Name, got, want.Lookup)
			}
		default:
			wantTenant := ""
			if want.TenantID != nil {
				wantTenant = *want.TenantID
			}
			if got.Err != nil || got.Lookup != "" || got.TenantID != wantTenant || got.Named != want.Named {
				t.Errorf("%s: got %+v, want tenant %q named %v", c.Name, got, wantTenant, want.Named)
			}
		}
	}
}

func TestPayInvoiceTenancyVectorMemberHere(t *testing.T) {
	for _, c := range loadPayTenancyVectors(t).MemberHere {
		sameRefusal(t, c.Name, PayInvoiceMemberHereProblem(c.PayerDoc, c.At), c.Expected)
	}
}

func TestPayInvoiceTenancyVectorApprovals(t *testing.T) {
	for _, c := range loadPayTenancyVectors(t).Approvals {
		var key *PayInvoiceKey
		if c.Key != nil {
			key = &PayInvoiceKey{Stake: c.Key.Stake, Hash: c.Key.Hash, Policy: c.Key.Policy}
		}
		sameRefusal(t, c.Name, PayInvoiceApprovalProblem(c.PayerDoc, key, c.Give, c.Tagged, c.TenancyInvoice), c.Expected)
	}
}

func TestPayInvoiceTenancyVectorCreatorShard(t *testing.T) {
	for _, c := range loadPayTenancyVectors(t).CreatorShard {
		id, _, err := InvoiceCreatorShard(c.TenantID, c.Creator, func(id string) map[string]any { return c.Streams[id] })
		switch {
		case c.Expected.Error != "":
			if err == nil || err.Error() != c.Expected.Error {
				t.Errorf("%s: got %q (%v), want error %q", c.Name, id, err, c.Expected.Error)
			}
		case err != nil || id != c.Expected.ID:
			t.Errorf("%s: got %q (%v), want %q", c.Name, id, err, c.Expected.ID)
		}
	}
}

func TestPayInvoiceTenancyVectorUnpriceable(t *testing.T) {
	for _, c := range loadPayTenancyVectors(t).Unpriceable {
		want := ""
		if c.Expected != nil {
			want = *c.Expected
		}
		if got := InvoiceUnpriceable(c.State, c.TenantID, c.Now); got != want {
			t.Errorf("%s: got %q, want %q", c.Name, got, want)
		}
	}
}
