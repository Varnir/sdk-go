package varnir

import (
	_ "embed"
	"encoding/json"
	"strings"
)

// Chain is one network Varnir settles on, as the ledger names it.
type Chain struct {
	// Alias is the short name a caller passes ("niles", "sep", "tbnb").
	Alias string
	// LedgerCode is what the ledger and the contracts use. Case is significant
	// and NOT uniform - "TRX-NILE" is upper, "tBNB" is mixed - so it is stored
	// rather than derived from the alias.
	LedgerCode string
	// NativeDecimals scales the chain's own currency.
	NativeDecimals int
	// NativeSymbol is display only.
	NativeSymbol string
	// PoolSymbol names the pregenerated-wallet pool this chain claims from.
	// It is the KEY FAMILY, not the chain: Sepolia and BNB testnet are both
	// "eth", because one secp256k1 keypair serves every EVM chain.
	PoolSymbol string
	// NativeSendGasReserve is the amount held back from a native-asset send so
	// the resulting L1 transaction can pay for itself, in smallest units.
	NativeSendGasReserve string
}

// networksJSON is the network registry, copied in from @varnir/network-codes
// by copy-vectors.sh (the same bytes as the Python SDK's tests/vectors/
// networks.json; a test checks they have not drifted).
//
//go:embed networks.json
var networksJSON []byte

// registryNetwork is the slice of a networks.json entry the chain table reads.
type registryNetwork struct {
	Canonical        string   `json:"canonical"`
	Ledger           string   `json:"ledger"`
	Aliases          []string `json:"aliases"`
	Family           string   `json:"family"`
	Enabled          bool     `json:"enabled"`
	Environment      string   `json:"environment"`
	NativeSymbol     string   `json:"nativeSymbol"`
	NativeDecimals   int      `json:"nativeDecimals"`
	NativeGasReserve string   `json:"nativeGasReserve"`
	Label            string   `json:"label"`
	Pool             *struct {
		Symbol string `json:"symbol"`
	} `json:"pool"`
}

// chainsFromRegistry builds the chain table from networks.json: every enabled
// testnet entry with a pregen pool (generate.ts's rule), keyed by alias - the same rule as the TypeScript
// reference.
func chainsFromRegistry(raw []byte) (map[string]Chain, error) {
	var doc struct {
		Networks []registryNetwork `json:"networks"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := map[string]Chain{}
	for _, n := range doc.Networks {
		if !n.Enabled || n.Pool == nil || n.Environment != "testnet" {
			continue
		}
		out[n.Canonical] = Chain{
			Alias:                n.Canonical,
			LedgerCode:           n.Ledger,
			NativeDecimals:       n.NativeDecimals,
			NativeSymbol:         n.NativeSymbol,
			PoolSymbol:           n.Pool.Symbol,
			NativeSendGasReserve: n.NativeGasReserve,
		}
	}
	return out, nil
}

// chains is keyed by alias, read from the embedded network registry rather
// than written out by hand, and gated by the shared golden vectors - which is
// what stops this drifting into a fourth spelling of the same table.
var chains = mustChainsFromRegistry()

func mustChainsFromRegistry() map[string]Chain {
	c, err := chainsFromRegistry(networksJSON)
	if err != nil {
		panic("varnir: embedded networks.json is unreadable: " + err.Error())
	}
	return c
}

// registryEntry finds ANY registry network, enabled or not, by canonical
// code, ledger code or alias (case-insensitive).
func registryEntry(nameOrCode string) (registryNetwork, bool) {
	var doc struct {
		Networks []registryNetwork `json:"networks"`
	}
	if err := json.Unmarshal(networksJSON, &doc); err != nil {
		return registryNetwork{}, false
	}
	want := strings.ToLower(strings.TrimSpace(nameOrCode))
	for _, n := range doc.Networks {
		names := append([]string{n.Canonical, n.Ledger}, n.Aliases...)
		for _, name := range names {
			if strings.ToLower(name) == want {
				return n, true
			}
		}
	}
	return registryNetwork{}, false
}

// NetworkFamily returns the family of ANY registry network, enabled or not:
// "evm", "tron", "solana" or "bitcoin". The second result is false for a code
// the registry does not carry. Unlike ChainConfig it reads the whole registry,
// so a disabled network such as "btc-testnet4" still answers.
func NetworkFamily(nameOrCode string) (string, bool) {
	n, ok := registryEntry(nameOrCode)
	return n.Family, ok
}

// ChainConfig returns the chain for an alias or a ledger code, either case.
func ChainConfig(nameOrCode string) (Chain, bool) {
	key := strings.ToLower(strings.TrimSpace(nameOrCode))
	if c, ok := chains[key]; ok {
		return c, true
	}
	for _, c := range chains {
		if strings.EqualFold(c.LedgerCode, key) {
			return c, true
		}
	}
	return Chain{}, false
}

// NormaliseTokenAddress renders an L1 contract address the way the registry
// and the L2 partition key store it: lowercase, with no 0x (EVM) or 41 (Tron
// hex) prefix.
//
// Mirrors minigate's own normalisation. If the two ever disagreed, every
// deposit of that token would miss its registry entry in silence - so this is
// a shared spelling rather than a cosmetic tidy-up.
func NormaliseTokenAddress(address string) string {
	n := strings.ToLower(strings.TrimSpace(address))
	switch {
	case strings.HasPrefix(n, "0x"):
		return n[2:]
	case strings.HasPrefix(n, "41") && len(n) == 42:
		return n[2:]
	}
	return n
}

// ToLedgerCode maps an alias or a ledger code to the ledger's own spelling.
//
// An unknown value is UPPER-CASED and returned rather than rejected. That
// matches every other Varnir SDK: a network the table has not learned yet
// should reach the ledger and be refused there, by the component that actually
// knows what exists, rather than be blocked here by a stale table.
func ToLedgerCode(nameOrCode string) string {
	if c, ok := ChainConfig(nameOrCode); ok {
		return c.LedgerCode
	}
	return strings.ToUpper(strings.TrimSpace(nameOrCode))
}
