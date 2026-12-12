// Package varnir is the Varnir SDK for Go.
//
// It implements no cryptography. Signing, key generation, key handling,
// canonical JSON and transaction submission all come from Activeledger's own
// Go SDK, exactly as @varnir/chain-client depends on @activeledger/sdk-node.
// What lives here is the Varnir-specific half: amounts, networks, the error
// taxonomy, the identity hash, the transaction shapes, and the client over
// them.
//
// # Falcon-512, and what it does and does not stop
//
// Activeledger's Go SDK implements ML-DSA-65 and secp256k1, not Falcon-512.
// The limit that follows is one thing only: THIS SDK CANNOT ACT FOR AN
// IDENTITY WHOSE OWNER KEY IS FALCON-512. Passing such a key is refused when
// the client is constructed, with that explanation, rather than failing later
// as a rejected signature.
//
// It does NOT stop this SDK generating a key, onboarding, or recovering from
// a phrase. Falcon-512 is the default Varnir's OTHER clients choose, not a
// requirement of the chain: the onboard transaction names its key type in
// $i.otk.type, so an identity minted here as ml-dsa-65 is one Go owns
// outright. GenerateKey defaults to ml-dsa-65 for exactly that reason.
//
// So a Go service has two honest paths. Mint the identity here with Onboard
// and hold its owner key, or act for an existing Falcon identity through a
// scoped ml-dsa-65 or secp256k1 key added to it.
package varnir

import (
	"fmt"
	"math/big"
	"strings"
)

// ToRaw converts a human decimal amount to the chain's smallest unit.
//
// The amount is a STRING on purpose, and there is no float64 overload. A
// float64 cannot hold 18 decimal places; at wei scale the rounding error is
// whole tokens, and an API that accepts one invites a caller to lose precision
// before this code is reached. Every Varnir SDK makes the same choice.
//
// Excess precision is an error rather than truncation: truncating moves a
// different amount than the caller wrote.
func ToRaw(amount string, decimals int) (string, error) {
	trimmed := strings.TrimSpace(amount)
	if trimmed == "" {
		return "", fmt.Errorf("amount must not be empty")
	}
	if decimals < 0 {
		return "", fmt.Errorf("decimals must not be negative, got %d", decimals)
	}
	// Reject anything that is not a plain non-negative decimal. Exponential
	// notation is the specific hazard: a caller who formats through a float
	// arrives here with "1e-7", which would otherwise parse as something else
	// entirely.
	if !plainDecimal(trimmed) {
		return "", fmt.Errorf("%q is not a plain non-negative decimal amount", amount)
	}

	whole, frac, _ := strings.Cut(trimmed, ".")
	if len(frac) > decimals {
		return "", fmt.Errorf(
			"%q has more precision than this asset's %d decimals - refusing rather than truncating, "+
				"because truncating would move a different amount than you wrote", amount, decimals)
	}

	digits := whole + frac + strings.Repeat("0", decimals-len(frac))
	value, ok := new(big.Int).SetString(digits, 10)
	if !ok {
		return "", fmt.Errorf("%q is not a plain non-negative decimal amount", amount)
	}
	return value.String(), nil
}

// FromRaw converts a smallest-unit integer back to a human decimal string,
// with no trailing zeros and no trailing dot.
func FromRaw(raw string, decimals int) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("raw amount must not be empty")
	}
	if decimals < 0 {
		return "", fmt.Errorf("decimals must not be negative, got %d", decimals)
	}
	value, ok := new(big.Int).SetString(trimmed, 10)
	if !ok || value.Sign() < 0 {
		return "", fmt.Errorf("%q is not a non-negative integer in smallest units", raw)
	}
	if decimals == 0 {
		return value.String(), nil
	}

	digits := value.String()
	if len(digits) <= decimals {
		digits = strings.Repeat("0", decimals-len(digits)+1) + digits
	}
	split := len(digits) - decimals
	whole, frac := digits[:split], strings.TrimRight(digits[split:], "0")
	if frac == "" {
		return whole, nil
	}
	return whole + "." + frac, nil
}

// plainDecimal reports whether s is digits with at most one dot - no sign, no
// exponent, no whitespace inside.
func plainDecimal(s string) bool {
	if s == "" || s == "." {
		return false
	}
	seenDot := false
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r == '.' && !seenDot:
			seenDot = true
		default:
			return false
		}
	}
	return true
}
