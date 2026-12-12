package varnir

// Cross-language conformance for invoices on the ledger: testdata/invoices.json
// is generated FROM @varnir/chain-client (the TypeScript SDK's src/invoices.ts)
// by generate-invoices.ts and copied in by
// copy-vectors.sh. The key order of the builders IS the signed bytes: the
// `json` strings are the reference's own serialisation, and the builders here
// must reproduce them exactly.

import (
	"encoding/json"
	"os"
	"testing"
)

type invoiceVectors struct {
	IDs []struct {
		UMID     string `json:"umid"`
		Expected string `json:"expected"`
	} `json:"ids"`
	IndexKeys []struct {
		Name     string `json:"name"`
		Network  string `json:"network"`
		Token    string `json:"token"`
		Amount   string `json:"amount"`
		Expected string `json:"expected"`
	} `json:"indexKeys"`
	NextFree []struct {
		Name     string  `json:"name"`
		Wallet   any     `json:"wallet"`
		Network  string  `json:"network"`
		Token    string  `json:"token"`
		Amount   string  `json:"amount"`
		Now      int64   `json:"now"`
		Expected *string `json:"expected"`
	} `json:"nextFree"`
	Creates []struct {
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
		} `json:"input"`
		ExpireAt int64  `json:"expireAt"`
		JSON     string `json:"json"`
	} `json:"creates"`
	Cancels []struct {
		Name  string `json:"name"`
		Input struct {
			Contract  string `json:"contract"`
			Creator   string `json:"creator"`
			Invoice   string `json:"invoice"`
			Wallet    string `json:"wallet"`
			Namespace string `json:"namespace"`
		} `json:"input"`
		ExpireAt int64  `json:"expireAt"`
		JSON     string `json:"json"`
	} `json:"cancels"`
	Refusals []struct {
		Message  string  `json:"message"`
		Expected *string `json:"expected"`
	} `json:"refusals"`
}

func loadInvoiceVectors(t *testing.T) invoiceVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/invoices.json")
	if err != nil {
		t.Fatalf("reading testdata/invoices.json: %v (run copy-vectors.sh)", err)
	}
	var v invoiceVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parsing testdata/invoices.json: %v", err)
	}
	return v
}

func TestInvoiceVectorsEveryCaseIsDriven(t *testing.T) {
	// Exact guards: a regenerated file with fewer or more cases fails here.
	v := loadInvoiceVectors(t)
	got := []int{len(v.IDs), len(v.IndexKeys), len(v.NextFree), len(v.Creates), len(v.Cancels), len(v.Refusals)}
	want := []int{3, 11, 16, 3, 1, 8}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("vector counts changed: got %v, want %v", got, want)
		}
	}
}

func TestInvoiceVectorsIDs(t *testing.T) {
	for _, c := range loadInvoiceVectors(t).IDs {
		if got := InvoiceIDOf(c.UMID); got != c.Expected {
			t.Errorf("InvoiceIDOf(%q) = %s, want %s", c.UMID, got, c.Expected)
		}
	}
}

func TestInvoiceVectorsIndexKeys(t *testing.T) {
	for _, c := range loadInvoiceVectors(t).IndexKeys {
		if got := InvoiceIndexKey(c.Network, c.Token, c.Amount); got != c.Expected {
			t.Errorf("%s: InvoiceIndexKey = %s, want %s", c.Name, got, c.Expected)
		}
	}
}

func TestInvoiceVectorsNextFree(t *testing.T) {
	for _, c := range loadInvoiceVectors(t).NextFree {
		got, taken := NextFreeInvoiceAmount(c.Wallet, c.Network, c.Token, c.Amount, c.Now)
		switch {
		case c.Expected == nil && taken:
			t.Errorf("%s: got %s, want free", c.Name, got)
		case c.Expected != nil && (!taken || got != *c.Expected):
			t.Errorf("%s: got %q (taken %v), want %s", c.Name, got, taken, *c.Expected)
		}
	}
}

func TestInvoiceVectorsCreateBytes(t *testing.T) {
	for _, c := range loadInvoiceVectors(t).Creates {
		i := c.Input
		tx := InvoiceCreateTx(InvoiceCreateArgs{
			Contract: i.Contract, Creator: i.Creator, Wallet: i.Wallet, Network: i.Network, Token: i.Token,
			Amount: i.Amount, Expires: i.Expires, Namespace: i.Namespace, Expire: c.ExpireAt,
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

func TestInvoiceVectorsCancelBytes(t *testing.T) {
	for _, c := range loadInvoiceVectors(t).Cancels {
		i := c.Input
		tx := InvoiceCancelTx(InvoiceCancelArgs{
			Contract: i.Contract, Creator: i.Creator, Invoice: i.Invoice, Wallet: i.Wallet,
			Namespace: i.Namespace, Expire: c.ExpireAt,
		})
		got, err := Canonical(tx)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got != c.JSON {
			t.Errorf("%s:\n got %s\nwant %s", c.Name, got, c.JSON)
		}
	}
}

func TestInvoiceVectorsAmountTakenRefusals(t *testing.T) {
	for _, c := range loadInvoiceVectors(t).Refusals {
		got, ok := ParseInvoiceAmountTaken(c.Message)
		switch {
		case c.Expected == nil && ok:
			t.Errorf("%.40q: got %s, want none", c.Message, got)
		case c.Expected != nil && (!ok || got != *c.Expected):
			t.Errorf("%.40q: got %q, want %s", c.Message, got, *c.Expected)
		}
	}
}

func TestInvoiceTokenUsesTheWholeString(t *testing.T) {
	if got := InvoiceToken("0xAB\n"); got != "0xAB\n" {
		t.Fatalf("got %q", got)
	}
}

func TestOpenInvoicesOfKeepsAReservedEntryPastItsExpiry(t *testing.T) {
	hold := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	k := func(a string) string { return InvoiceIndexKey("TRX-NILE", "#native", a) }
	wallet := map[string]any{"openInvoices": map[string]any{
		k("100"): map[string]any{"invoiceId": "a", "expires": float64(2000), "reserved": hold},
		k("101"): map[string]any{"invoiceId": "b", "expires": float64(2000)},
		k("102"): map[string]any{"invoiceId": "c", "expires": float64(5000)},
	}}
	got := OpenInvoicesOf(wallet, 3000)
	if len(got) != 2 || got[0].InvoiceID != "a" || got[0].Reserved != hold || got[1].InvoiceID != "c" || got[1].Reserved != "" {
		t.Fatalf("after expiry: %+v", got)
	}
	if before := OpenInvoicesOf(wallet, 1000); len(before) != 3 || before[0].Reserved != hold || before[1].Reserved != "" {
		t.Fatalf("before expiry: %+v", before)
	}
}
