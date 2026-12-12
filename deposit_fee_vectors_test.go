package varnir

// Cross-language conformance for the tenant deposit fee: testdata/deposit-fee.json
// is generated FROM @varnir/chain-client by
// generate-deposit-fee.ts and copied in by
// copy-vectors.sh.

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type depositFeeVectors struct {
	Quotes []struct {
		Name     string `json:"name"`
		Rule     any    `json:"rule"`
		AssetKey string `json:"assetKey"`
		Amount   string `json:"amount"`
		First    bool   `json:"first"`
		Expected any    `json:"expected"`
	} `json:"quotes"`
	Charged []struct {
		Name     string `json:"name"`
		Wallet   any    `json:"wallet"`
		Current  any    `json:"current"`
		Ceiling  any    `json:"ceiling"`
		AssetKey string `json:"assetKey"`
		Amount   string `json:"amount"`
		Expected string `json:"expected"`
	} `json:"charged"`
	Parses []struct {
		Name     string `json:"name"`
		State    any    `json:"state"`
		Expected any    `json:"expected"`
	} `json:"parses"`
}

func TestDepositFeeVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/deposit-fee.json")
	if err != nil {
		t.Fatalf("reading testdata/deposit-fee.json: %v (run copy-vectors.sh)", err)
	}
	var v depositFeeVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parsing testdata/deposit-fee.json: %v", err)
	}
	// Exact guards: a regenerated file with fewer or more cases fails here.
	if len(v.Quotes) != 33 || len(v.Charged) != 43 || len(v.Parses) != 32 {
		t.Fatalf("vector counts changed: %d quotes, %d charged, %d parses", len(v.Quotes), len(v.Charged), len(v.Parses))
	}
	for _, c := range v.Quotes {
		got, err := QuoteDepositFee(c.Rule, c.AssetKey, c.Amount, c.First)
		if want, ok := c.Expected.(string); ok {
			if err != nil || got != want {
				t.Errorf("quote %s: got %q, %v; want %q", c.Name, got, err, want)
			}
		} else if err == nil {
			t.Errorf("quote %s: got %q, want a refusal", c.Name, got)
		}
	}
	for _, c := range v.Charged {
		got, err := DepositFeeCharged(c.Wallet, c.Current, c.Ceiling, c.AssetKey, c.Amount)
		if err != nil || got != c.Expected {
			t.Errorf("charged %s: got %q, %v; want %q", c.Name, got, err, c.Expected)
		}
	}
	for _, c := range v.Parses {
		got := ParseDepositFeeRule(c.State)
		if c.Expected == nil {
			if got != nil {
				t.Errorf("parse %s: got %v, want nil", c.Name, got)
			}
			continue
		}
		if !reflect.DeepEqual(any(got), c.Expected) {
			t.Errorf("parse %s: got %v, want %v", c.Name, got, c.Expected)
		}
	}
}
