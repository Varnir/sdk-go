package varnir

import (
	"encoding/json"
	"os"
	"testing"

	al "github.com/activeledger/SDK-Golang/v2"
)

// The shared golden vectors, generated FROM the TypeScript client and copied
// in at build time from testdata/core.json.
//
// A port that agrees with itself proves nothing. These bytes are the only
// thing that makes this a port rather than a second implementation with the
// same intentions - and they are what caught five silent divergences during
// the Python port, and a bug two agreeing ports shared during the .NET one.
type coreVectors struct {
	ToRawAmount []struct {
		Amount   string `json:"amount"`
		Decimals int    `json:"decimals"`
		Expected string `json:"expected"`
	} `json:"toRawAmount"`
	FromRawAmount []struct {
		Raw      string `json:"raw"`
		Decimals int    `json:"decimals"`
		Expected string `json:"expected"`
	} `json:"fromRawAmount"`
	Chains []struct {
		Alias                string `json:"alias"`
		LedgerCode           string `json:"ledgerCode"`
		NativeDecimals       int    `json:"nativeDecimals"`
		NativeSymbol         string `json:"nativeSymbol"`
		NativeSendGasReserve string `json:"nativeSendGasReserve"`
	} `json:"chains"`
	ToLedgerCode []struct {
		Input    string `json:"input"`
		Expected string `json:"expected"`
	} `json:"toLedgerCode"`
	KeyTypeAndIdentity []struct {
		PublicKey string `json:"publicKey"`
		OnWire    string `json:"onWire"`
		Identity  string `json:"identity"`
	} `json:"keyTypeAndIdentity"`
	TxShapes []struct {
		Name      string `json:"name"`
		Canonical string `json:"canonical"`
	} `json:"txShapes"`
	RepeatRefusals []struct {
		Message string `json:"message"`
		Prior   *struct {
			PriorUmid string `json:"priorUmid"`
			PriorAt   string `json:"priorAt"`
		} `json:"prior"`
	} `json:"repeatRefusals"`
}

func load(t *testing.T) coreVectors {
	t.Helper()
	// Copied in by the build, never duplicated here: two copies would drift,
	// and the whole point is that every implementation is pinned to the same
	// bytes. Missing is a hard failure - a conformance suite that silently
	// checks zero cases is worse than none.
	raw, err := os.ReadFile("testdata/core.json")
	if err != nil {
		t.Fatalf("golden vectors missing - run ./copy-vectors.sh: %v", err)
	}
	var v coreVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("golden vectors unreadable: %v", err)
	}
	if len(v.ToRawAmount) == 0 || len(v.TxShapes) == 0 {
		t.Fatal("golden vectors loaded but empty - a suite checking zero cases is worse than none")
	}
	return v
}

func TestAmountsMatchTheReference(t *testing.T) {
	v := load(t)
	for _, c := range v.ToRawAmount {
		got, err := ToRaw(c.Amount, c.Decimals)
		if c.Expected == "" {
			if err == nil {
				t.Errorf("ToRaw(%q, %d) = %q, want an error", c.Amount, c.Decimals, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ToRaw(%q, %d) errored: %v", c.Amount, c.Decimals, err)
			continue
		}
		if got != c.Expected {
			t.Errorf("ToRaw(%q, %d) = %q, want %q", c.Amount, c.Decimals, got, c.Expected)
		}
	}
	for _, c := range v.FromRawAmount {
		got, err := FromRaw(c.Raw, c.Decimals)
		if err != nil {
			t.Errorf("FromRaw(%q, %d) errored: %v", c.Raw, c.Decimals, err)
			continue
		}
		if got != c.Expected {
			t.Errorf("FromRaw(%q, %d) = %q, want %q", c.Raw, c.Decimals, got, c.Expected)
		}
	}
}

func TestChainsMatchTheReference(t *testing.T) {
	v := load(t)
	for _, c := range v.Chains {
		got, ok := ChainConfig(c.Alias)
		if !ok {
			t.Errorf("ChainConfig(%q) not found", c.Alias)
			continue
		}
		if got.LedgerCode != c.LedgerCode {
			t.Errorf("%s ledgerCode = %q, want %q", c.Alias, got.LedgerCode, c.LedgerCode)
		}
		if got.NativeDecimals != c.NativeDecimals {
			t.Errorf("%s nativeDecimals = %d, want %d", c.Alias, got.NativeDecimals, c.NativeDecimals)
		}
		if got.NativeSymbol != c.NativeSymbol {
			t.Errorf("%s nativeSymbol = %q, want %q", c.Alias, got.NativeSymbol, c.NativeSymbol)
		}
		if got.NativeSendGasReserve != c.NativeSendGasReserve {
			t.Errorf("%s gasReserve = %q, want %q", c.Alias, got.NativeSendGasReserve, c.NativeSendGasReserve)
		}
	}
	for _, c := range v.ToLedgerCode {
		if got := ToLedgerCode(c.Input); got != c.Expected {
			t.Errorf("ToLedgerCode(%q) = %q, want %q", c.Input, got, c.Expected)
		}
	}
}

func TestIdentityMatchesTheReference(t *testing.T) {
	v := load(t)
	for _, c := range v.KeyTypeAndIdentity {
		_, onWire, err := OnWirePublicKey(c.PublicKey)
		if err != nil {
			t.Errorf("OnWirePublicKey(%q) errored: %v", c.PublicKey, err)
			continue
		}
		if onWire != c.OnWire {
			t.Errorf("onWire for %q = %q, want %q", c.PublicKey, onWire, c.OnWire)
		}
		id, err := ComputeIdentity(c.PublicKey)
		if err != nil {
			t.Errorf("ComputeIdentity(%q) errored: %v", c.PublicKey, err)
			continue
		}
		if id != c.Identity {
			t.Errorf("identity for %q = %q, want %q", c.PublicKey, id, c.Identity)
		}
	}
}

// TestUpstreamCanonicalMatchesTheReference is why this SDK carries no
// canonical serialiser of its own.
//
// Field ORDER is the signed message, so a canonical serialiser is exactly the
// kind of thing two implementations get subtly different - and the symptom is
// a payment the ledger rejects with "1220 Signature Incorrect", which says
// nothing about serialisation. Upstream's CanonicalJSON reproduces the
// reference bytes, so Varnir delegates rather than writing a fourth one.
//
// Checked against the real vector rather than assumed, and re-checked on every
// upstream bump, because a change there would be silent here.
func TestUpstreamCanonicalMatchesTheReference(t *testing.T) {
	v := load(t)
	var onboard string
	for _, s := range v.TxShapes {
		if s.Name == "onboard" {
			onboard = s.Canonical
		}
	}
	if onboard == "" {
		t.Skip("no onboard shape in the vectors")
	}

	otk := al.NewObject().Set("publicKey", "0xabc").Set("type", "secp256k1")
	tx := al.NewObject().
		Set("$contract", "onboardcontract").
		Set("$namespace", "varnir").
		Set("$i", al.NewObject().Set("otk", otk)).
		Set("$expire", int64(1800000000000))

	got, err := al.CanonicalJSON(tx)
	if err != nil {
		t.Fatalf("upstream CanonicalJSON errored: %v", err)
	}
	if got != onboard {
		t.Errorf("upstream canonical JSON no longer matches the reference:\n got  %s\n want %s", got, onboard)
	}
}

// TestRepeatRefusalsParseLikeTypeScript pins ParseRepeatRefusal and
// ClassifyRejection's REPEAT_PAYMENT bucket against core.json's
// repeatRefusals vectors - generated from the TypeScript reference's own
// parseRepeatRefusal/REPEAT_PAYMENT_PATTERN.
func TestRepeatRefusalsParseLikeTypeScript(t *testing.T) {
	v := load(t)
	if len(v.RepeatRefusals) == 0 {
		t.Fatal("no repeatRefusals in the golden vectors")
	}
	for _, c := range v.RepeatRefusals {
		umid, at, ok := ParseRepeatRefusal(c.Message)
		if c.Prior == nil {
			if ok {
				t.Errorf("ParseRepeatRefusal(%q) = (%q, %q, true), want ok=false", c.Message, umid, at)
			}
			continue
		}
		if !ok || umid != c.Prior.PriorUmid || at != c.Prior.PriorAt {
			t.Errorf("ParseRepeatRefusal(%q) = (%q, %q, %v), want (%q, %q, true)",
				c.Message, umid, at, ok, c.Prior.PriorUmid, c.Prior.PriorAt)
			continue
		}
		e := newRejection(c.Message)
		if e.Code != ErrRepeatPayment {
			t.Errorf("ClassifyRejection(%q) = %q, want %q", c.Message, e.Code, ErrRepeatPayment)
		}
		if e.PriorUmid != c.Prior.PriorUmid || e.PriorAt != c.Prior.PriorAt {
			t.Errorf("newRejection(%q) PriorUmid/PriorAt = (%q, %q), want (%q, %q)",
				c.Message, e.PriorUmid, e.PriorAt, c.Prior.PriorUmid, c.Prior.PriorAt)
		}
	}
}

// The chain table is the embedded network registry: networks.json is the file
// generate.ts wrote from @varnir/network-codes, byte for byte, and the table
// holds exactly what it says - the reference's three chains today.
func TestChainTableIsNetworksJSON(t *testing.T) {
	generated, err := os.ReadFile("testdata/networks.json")
	if err != nil {
		t.Fatalf("testdata/networks.json missing - run ./copy-vectors.sh: %v", err)
	}
	if string(generated) != string(networksJSON) {
		t.Fatal("embedded networks.json differs from the generated one - run ./copy-vectors.sh")
	}
	want, err := chainsFromRegistry(generated)
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != len(want) {
		t.Fatalf("chain table has %d chains, networks.json %d", len(chains), len(want))
	}
	for alias, c := range want {
		if chains[alias] != c {
			t.Errorf("%s = %+v, networks.json says %+v", alias, chains[alias], c)
		}
	}
	// The hand table this replaced, verbatim.
	old := map[string]Chain{
		"sep":   {Alias: "sep", LedgerCode: "SEP", NativeDecimals: 18, NativeSymbol: "ETH", PoolSymbol: "eth", NativeSendGasReserve: "100000000000000"},
		"niles": {Alias: "niles", LedgerCode: "TRX-NILE", NativeDecimals: 6, NativeSymbol: "TRX", PoolSymbol: "trx", NativeSendGasReserve: "1100000"},
		"tbnb":  {Alias: "tbnb", LedgerCode: "tBNB", NativeDecimals: 18, NativeSymbol: "BNB", PoolSymbol: "eth", NativeSendGasReserve: "500000000000000"},
		// Gate G5 (2026-09-29): the first Phase C pool; its ledger code is its own code.
		"base-sepolia": {Alias: "base-sepolia", LedgerCode: "base-sepolia", NativeDecimals: 18, NativeSymbol: "ETH", PoolSymbol: "eth", NativeSendGasReserve: "720000000000000"},
		"arb-sepolia":  {Alias: "arb-sepolia", LedgerCode: "arb-sepolia", NativeDecimals: 18, NativeSymbol: "ETH", PoolSymbol: "eth", NativeSendGasReserve: "1800000000000000"},
		"polygon-amoy": {Alias: "polygon-amoy", LedgerCode: "polygon-amoy", NativeDecimals: 18, NativeSymbol: "POL", PoolSymbol: "eth", NativeSendGasReserve: "24000000000000000"},
		// Bitcoin Signet; its ledger code is its own code. Testnet4 is on hold
		// (disabled) since 2026-10-02, so it is not a chain.
		"btc-signet": {Alias: "btc-signet", LedgerCode: "btc-signet", NativeDecimals: 8, NativeSymbol: "BTC", PoolSymbol: "btc", NativeSendGasReserve: "0"},
	}
	if len(chains) != len(old) {
		t.Fatalf("chain table has %d chains, the old table %d", len(chains), len(old))
	}
	for alias, c := range old {
		if chains[alias] != c {
			t.Errorf("%s = %+v, the old table said %+v", alias, chains[alias], c)
		}
	}
}

// generate.ts lists enabled TESTNET entries with a pool; the port must too.
func TestEnabledProductionEntryIsNotAChain(t *testing.T) {
	var doc map[string][]map[string]any
	if err := json.Unmarshal(networksJSON, &doc); err != nil {
		t.Fatal(err)
	}
	for _, n := range doc["networks"] {
		if n["canonical"] == "eth" {
			n["enabled"] = true
		}
	}
	raw, _ := json.Marshal(doc)
	got, err := chainsFromRegistry(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["eth"]; ok {
		t.Fatal("an enabled production entry became an SDK chain")
	}
}
