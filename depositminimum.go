package varnir

// The deposit minimum for EVM and Tron (owner ruling 2026-11-10), as
// createInvoice checks it: a port of the DEFAULT table of
// the network-codes package's deposit-minimum.ts. Invoices are paid by ONE
// deposit of the exact amount, and l1-relay and minigate drop a deposit below
// its asset's minimum, so an invoice under it could never be paid. A gateway
// override (DEPOSIT_MINIMUMS) is server config this client cannot see: only
// the published defaults are here. The shared vectors
// (testdata/invoices-followups.json, depositMinimums) pin the answers.

import (
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

// nativeDepositMinimums is a rough US$1 of each native coin, in whole units,
// keyed by the registry's nativeSymbol (assumed prices, 2026-11-10).
var nativeDepositMinimums = map[string]string{"ETH": "0.0003", "BNB": "0.0015", "TRX": "3", "POL": "4"}

// testnetNativeDepositMinimums is the testnet native minimums, in whole units,
// keyed by canonical code (owner ruling 2026-11-23); used only for a network
// the registry marks environment "testnet".
var testnetNativeDepositMinimums = map[string]string{
	"sep": "0.00001", "base-sepolia": "0.00001", "arb-sepolia": "0.00001",
	"tbnb":  "0.0001",
	"niles": "0.1", "shasta": "0.1",
	"polygon-amoy": "0.01",
}

// depositMinimumStablecoins are the dollar stablecoins, by upper-case registry
// symbol: one whole unit at the token's own decimals.
var depositMinimumStablecoins = []string{"USDT", "TETHER", "USDC", "VUSDC"}

var reDepositWhole = regexp.MustCompile(`^\d+(\.\d+)?$`)

// depositWholeToRaw is a whole-unit decimal string as raw smallest units,
// exactly; false when malformed or finer than decimals.
func depositWholeToRaw(whole string, decimals int) (*big.Int, bool) {
	if !reDepositWhole.MatchString(whole) || decimals < 0 {
		return nil, false
	}
	intPart, frac, _ := strings.Cut(whole, ".")
	if len(frac) > decimals {
		return nil, false
	}
	n, ok := new(big.Int).SetString(intPart+frac+strings.Repeat("0", decimals-len(frac)), 10)
	return n, ok
}

// depositMinimumOf is the default minimum for one asset on one network: raw
// units and as written in whole units, or gated false (Bitcoin, Solana, an
// unknown network, a token with no known value).
func depositMinimumOf(network string, native bool, symbol string, decimals int) (raw *big.Int, whole string, gated bool) {
	facts, ok := registryEntry(network)
	if !ok || (facts.Family != "evm" && facts.Family != "tron") {
		return nil, "", false
	}
	found := false
	if native {
		decimals = facts.NativeDecimals
		if facts.Environment == "testnet" {
			whole, found = testnetNativeDepositMinimums[facts.Canonical]
		}
		if !found {
			whole, found = nativeDepositMinimums[strings.ToUpper(facts.NativeSymbol)]
		}
	} else {
		sym := strings.ToUpper(strings.TrimSpace(symbol))
		for _, s := range depositMinimumStablecoins {
			if s == sym {
				whole, found = "1", true
			}
		}
	}
	if !found {
		return nil, "", false
	}
	if raw, ok = depositWholeToRaw(whole, decimals); !ok {
		return nil, "", false
	}
	return raw, whole, true
}

// ledgerInvoiceMinimumProblem is why an invoice of amountRaw on network
// (labelled label) cannot be paid, or "": the TypeScript reference's
// ledgerInvoiceMinimumProblem. symbol is the registry's for a token, the
// chain's native symbol for native.
func ledgerInvoiceMinimumProblem(network, label, tokenKey, symbol string, decimals int, amountRaw string) string {
	minimum, whole, gated := depositMinimumOf(network, tokenKey == "#native", symbol, decimals)
	amount, ok := new(big.Int).SetString(amountRaw, 10)
	if !gated || !ok || amount.Cmp(minimum) >= 0 {
		return ""
	}
	return fmt.Sprintf("The minimum payment on %s is %s %s. Smaller deposits are not registered, so this invoice could never be paid. Nothing was signed.", label, whole, symbol)
}

// registryLabel is a network's display label from the registry ("Tron
// Nile"), or the code itself when the registry does not carry it.
func registryLabel(network string) string {
	if facts, ok := registryEntry(network); ok && facts.Label != "" {
		return facts.Label
	}
	return network
}
