package varnir

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// testdata/bitcoin.json is generated FROM @varnir/btc-core and the network
// registry (generate-bitcoin.ts). A failure
// here means this port accepts or refuses an address btc-core does not.
type bitcoinVectors struct {
	Addresses []struct {
		Network    string `json:"network"`
		Input      string `json:"input"`
		Ok         bool   `json:"ok"`
		Normalised string `json:"normalised"`
		Type       string `json:"type"`
		Hash       string `json:"hash"`
	} `json:"addresses"`
	Families []struct {
		Canonical string `json:"canonical"`
		Ledger    string `json:"ledger"`
		Family    string `json:"family"`
	} `json:"families"`
}

func loadBitcoinVectors(t *testing.T) bitcoinVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/bitcoin.json")
	if err != nil {
		t.Fatalf("run copy-vectors.sh: %v", err)
	}
	var v bitcoinVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestBitcoinAddressVectors(t *testing.T) {
	v := loadBitcoinVectors(t)
	if len(v.Addresses) < 20 {
		t.Fatalf("only %d address vectors", len(v.Addresses))
	}
	for _, c := range v.Addresses {
		d, err := DecodeBtcAddress(c.Network, c.Input)
		if !c.Ok {
			var ve *Error
			if err == nil || !errors.As(err, &ve) || ve.Code != ErrValidation {
				t.Errorf("%s %q: want a validation error, got %v", c.Network, c.Input, err)
			}
			if IsValidBtcAddress(c.Network, c.Input) {
				t.Errorf("%s %q: IsValidBtcAddress accepted it", c.Network, c.Input)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s %q: %v", c.Network, c.Input, err)
			continue
		}
		if d.Address != c.Normalised || d.Type != c.Type || hex.EncodeToString(d.Hash) != c.Hash {
			t.Errorf("%s %q: got %s %s %x", c.Network, c.Input, d.Address, d.Type, d.Hash)
		}
		if n, _ := NormaliseBtcAddress(c.Network, c.Input); n != c.Normalised {
			t.Errorf("%s %q: normalised %q", c.Network, c.Input, n)
		}
	}
}

func TestNetworkFamilyVectors(t *testing.T) {
	v := loadBitcoinVectors(t)
	sawBitcoin := false
	for _, f := range v.Families {
		for _, name := range []string{f.Canonical, f.Ledger} {
			if got, ok := NetworkFamily(name); !ok || got != f.Family {
				t.Errorf("NetworkFamily(%q) = %q,%v want %q", name, got, ok, f.Family)
			}
		}
		sawBitcoin = sawBitcoin || f.Family == "bitcoin"
	}
	if !sawBitcoin {
		t.Error("no bitcoin family in the vectors")
	}
	if _, ok := NetworkFamily("nope"); ok {
		t.Error("an unknown network answered")
	}
}
