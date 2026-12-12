package varnir

import (
	"regexp"
	"strings"
)

// Address poisoning: is a destination a LOOKALIKE of one the user already
// pays? (the address-poisoning design). Ported from the reference's
// address-lookalike.ts, the one rule every client uses.
//
// TRUSTED means addresses the user has PAID or SAVED, plus their own wallets.
// Never pass addresses that have only sent TO the user: that is exactly where
// an attacker's dust address lives.
//
// A nil result means "no lookalike" ONLY if the address parsed. Validate the
// exact string you will send first (L1AddressProblem) and pass that same
// string here.

// Lookalike thresholds, shared with every client.
const (
	LookalikeStrongStart = 3
	LookalikeStrongEnd   = 4
	LookalikeWeakStart   = 2
	LookalikeWeakEnd     = 2
	// LookalikeOneEnd matching characters at one end alone make a weak
	// lookalike.
	LookalikeOneEnd = 6
)

// Lookalike is the trusted address a candidate resembles.
type Lookalike struct {
	// Of is the trusted address, as given.
	Of string `json:"of"`
	// Level is "strong" or "weak".
	Level string `json:"level"`
	// Start and End are how many leading and trailing characters of the
	// compared part match.
	Start int `json:"start"`
	End   int `json:"end"`
}

var (
	lookalikeTron   = regexp.MustCompile(`^T[1-9A-HJ-NP-Za-km-z]{33}$`)
	lookalikeBech32 = regexp.MustCompile(`(?i)^(?:bc|tb|bcrt)1[a-z0-9]{10,}$`)
	lookalikeBase58 = regexp.MustCompile(`^[123mn][1-9A-HJ-NP-Za-km-z]{25,34}$`)
)

type comparedAddress struct{ kind, part, full string }

// comparablePart is the part of an address that is compared, normalised and
// tagged with its kind, or ok false for anything that is not an address of a
// kind compared here.
func comparablePart(network, address string) (comparedAddress, bool) {
	entry, ok := registryEntry(network)
	if !ok {
		return comparedAddress{}, false
	}
	a := strings.TrimFunc(address, isJSWhitespace)
	switch entry.Family {
	case "evm":
		if evmAddressPattern.MatchString(a) {
			return comparedAddress{"evm", strings.ToLower(a[2:]), strings.ToLower(a)}, true
		}
	case "tron":
		if lookalikeTron.MatchString(a) {
			return comparedAddress{"tron", a[1:], a}, true
		}
	case "bitcoin":
		// bech32 / bech32m: one case only; drop hrp + "1" + the witness
		// version letter.
		if lookalikeBech32.MatchString(a) && (a == strings.ToLower(a) || a == strings.ToUpper(a)) {
			lower := strings.ToLower(a)
			hrp := 2
			if strings.HasPrefix(lower, "bcrt") {
				hrp = 4
			}
			return comparedAddress{"bech32", lower[hrp+2:], lower}, true
		}
		// Legacy base58: drop the version character; case matters.
		if lookalikeBase58.MatchString(a) {
			return comparedAddress{"base58", a[1:], a}, true
		}
	}
	return comparedAddress{}, false
}

func sharedPrefix(a, b string) int {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func sharedSuffix(a, b string, limit int) int {
	n := min(len(a), len(b), limit)
	i := 0
	for i < n && a[len(a)-1-i] == b[len(b)-1-i] {
		i++
	}
	return i
}

// SameL1Address reports whether a and b are the same address on this
// network (EVM and bech32 ignore case; Tron and legacy base58 do not).
func SameL1Address(network, a, b string) bool {
	x, okX := comparablePart(network, a)
	y, okY := comparablePart(network, b)
	return okX && okY && x.kind == y.kind && x.full == y.full
}

// FindLookalike returns the trusted address candidate most resembles, or nil.
// A candidate equal to a trusted address is known, not a lookalike.
//
// STRONG: the first 3 and last 4 characters match. WEAK: the first 2 and
// last 2, or 6 or more at one end alone. Tron and legacy base58 compare
// their ends ignoring case (c/C, k/K, ... look alike to a person); equality
// stays exact.
func FindLookalike(network, candidate string, trusted []string) *Lookalike {
	c, ok := comparablePart(network, candidate)
	if !ok {
		return nil
	}
	folded := c.kind == "tron" || c.kind == "base58"
	cmp := func(part string) string {
		if folded {
			return strings.ToLower(part)
		}
		return part
	}
	cPart := cmp(c.part)
	var best *Lookalike
	bestScore := -1
	for _, k := range trusted {
		p, ok := comparablePart(network, k)
		if !ok || p.kind != c.kind {
			continue
		}
		if p.full == c.full {
			return nil
		}
		pPart := cmp(p.part)
		if pPart == cPart {
			// The same compared part with a different prefix, or only a
			// different case on a base58 kind: as close as it gets.
			if score := 2000 + len(cPart); score > bestScore {
				bestScore = score
				best = &Lookalike{Of: k, Level: "strong", Start: len(cPart), End: 0}
			}
			continue
		}
		start := sharedPrefix(cPart, pPart)
		end := sharedSuffix(cPart, pPart, min(len(cPart), len(pPart))-start)
		level := ""
		switch {
		case start >= LookalikeStrongStart && end >= LookalikeStrongEnd:
			level = "strong"
		case (start >= LookalikeWeakStart && end >= LookalikeWeakEnd) || start >= LookalikeOneEnd || end >= LookalikeOneEnd:
			level = "weak"
		}
		if level == "" {
			continue
		}
		score := start + end
		if level == "strong" {
			score += 1000
		}
		if score > bestScore {
			bestScore = score
			best = &Lookalike{Of: k, Level: level, Start: start, End: end}
		}
	}
	return best
}
