package varnir

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// testdata/addresses.json is generated FROM the TypeScript reference
// (generate-addresses.ts). An invalid
// destination must be refused with ErrValidation before any lookup, signature
// or request.
type addressVectors struct {
	Keccak []struct {
		Input string `json:"input"`
		Hex   string `json:"hex"`
	} `json:"keccak"`
	Cases []struct {
		Network string `json:"network"`
		Address string `json:"address"`
		Ok      bool   `json:"ok"`
		Why     string `json:"why"`
	} `json:"cases"`
}

func loadAddressVectors(t *testing.T) addressVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/addresses.json")
	if err != nil {
		t.Fatalf("run copy-vectors.sh: %v", err)
	}
	var v addressVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestKeccak256MatchesTheReference(t *testing.T) {
	v := loadAddressVectors(t)
	if len(v.Keccak) < 5 {
		t.Fatal("keccak vectors missing")
	}
	for _, k := range v.Keccak {
		if got := hex.EncodeToString(keccak256([]byte(k.Input))); got != k.Hex {
			t.Errorf("keccak256(%d bytes) = %s, want %s", len(k.Input), got, k.Hex)
		}
	}
}

func TestL1AddressVectors(t *testing.T) {
	v := loadAddressVectors(t)
	if len(v.Cases) < 30 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		if got := IsValidL1Address(c.Network, c.Address); got != c.Ok {
			t.Errorf("%s %q (%s): valid=%v, want %v", c.Network, c.Address, c.Why, got, c.Ok)
		}
	}
}

func TestSendRefusesAnInvalidAddressBeforeAnyRequest(t *testing.T) {
	v := loadAddressVectors(t)
	sendChains := map[string]bool{"sep": true, "tbnb": true, "base-sepolia": true, "polygon-amoy": true, "niles": true, "btc-testnet4": true, "btc-signet": true, "sol": true, "soldev": true}
	for _, c := range v.Cases {
		if c.Ok || !sendChains[c.Network] {
			continue
		}
		for _, mode := range []Settlement{SettlementAuto, SettlementL1, SettlementLedger} {
			// An identity id is a ledger target under auto/ledger; only L1 treats it as an address.
			if isLowerHex64(c.Address) && mode != SettlementL1 {
				continue
			}
			stub := newRouteStub(t)
			srv := stub.start()
			ctx := context.Background()
			client := testClient(t, srv.URL)
			_, err := client.Send(ctx, c.Network, c.Address, "1", "", mode)
			var ve *Error
			if err == nil || !errors.As(err, &ve) || ve.Code != ErrValidation {
				t.Errorf("%s %q mode %v: want a validation error, got %v", c.Network, c.Address, mode, err)
			}
			if stub.lookupCallCount() != 0 || stub.sentCount() != 0 {
				t.Errorf("%s %q mode %v: a request was made (lookups=%d sent=%d)", c.Network, c.Address, mode, stub.lookupCallCount(), stub.sentCount())
			}
			srv.Close()
		}
	}
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func TestRegressionsStayRefused(t *testing.T) {
	raw, err := os.ReadFile("testdata/addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Regressions []struct {
			ID         string `json:"id"`
			Network    string `json:"network"`
			Address    string `json:"address"`
			Settlement string `json:"settlement"`
		} `json:"regressions"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Regressions) < 13 {
		t.Fatal("regressions missing")
	}
	modes := map[string]Settlement{"auto": SettlementAuto, "l1": SettlementL1, "ledger": SettlementLedger}
	for _, r := range v.Regressions {
		t.Run(r.ID, func(t *testing.T) {
			stub := newRouteStub(t)
			srv := stub.start()
			defer srv.Close()
			_, err := testClient(t, srv.URL).Send(context.Background(), r.Network, r.Address, "1", "", modes[r.Settlement])
			var ve *Error
			if err == nil || !errors.As(err, &ve) || ve.Code != ErrValidation {
				t.Fatalf("want a validation error, got %v", err)
			}
			if stub.lookupCallCount() != 0 || stub.sentCount() != 0 {
				t.Fatal("a request was made")
			}
		})
	}
}
