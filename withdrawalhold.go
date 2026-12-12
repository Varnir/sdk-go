package varnir

import (
	"encoding/json"
	"math"
	"regexp"
	"strings"
	"time"
)

// The new-recipient withdrawal hold (the new-recipient hold design): the
// types a hold is reported with, and the pure parsing and key rules behind
// them, ported from the reference's withdrawal-hold.ts. No I/O here - holds.go
// does the reads and writes.
//
// Every shape is the one Varnir.CryptoTransfer writes: the `hold` block on an
// `l1.presign` or `l2.hold` stream, what its $responses carry, and the
// identity's `withdrawHold` setting. Until the contract's kill switch is on
// nothing carries a hold, every parser here answers nil, and nothing changes.

// Hold states.
const (
	// HoldStateHeld: nothing has gone out yet; cancel or speed-up still possible.
	HoldStateHeld = "held"
	// HoldStateReleasedEarly: the owner redeemed the emailed code with the owner key.
	HoldStateReleasedEarly = "released-early"
	// HoldStateReleased: `until` has passed. Implicit on the ledger (its state
	// still says held); worked out from the clock.
	HoldStateReleased = "released"
	// HoldStateCancelled: the full amount went back to the sender's balance.
	HoldStateCancelled = "cancelled"
)

const (
	// HoldMS is the hold length: the contract's HOLDMS.
	HoldMS = 24 * 60 * 60 * 1000
	// HoldDisableDelayMS is how long turning the protection off takes.
	HoldDisableDelayMS = 24 * 60 * 60 * 1000
	// HoldMaxAttempts is how many wrong speed-up codes lock speed-up.
	HoldMaxAttempts = 5
	// HoldLearnBatch is the items per holdlearn transaction (`$r.sign<N>`
	// streams and umids together): the contract's HOLDLEARNMAX.
	HoldLearnBatch = 20
)

// HoldCodePattern is the speed-up code's shape: 16 characters from
// Varnir.Recovery's alphabet (no 0, 1, I, L or O).
var HoldCodePattern = regexp.MustCompile(`^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{16}$`)

// TransferHold is a payment the ledger accepted and debited but is holding
// for 24 hours, because it is this identity's first payment to that
// recipient.
type TransferHold struct {
	// ID is the hold's own stream id: the l1.presign for a withdrawal, the
	// l2.hold for a ledger transfer. What SpeedUpTransfer and
	// CancelHeldTransfer take.
	ID string `json:"id"`
	// Until is the ISO instant the hold ends by itself, judged on the
	// ledger's consensus clock.
	Until string `json:"until"`
	// State is one of the HoldState* values.
	State string `json:"state"`
	// Reason is always "new-address".
	Reason string `json:"reason"`
	// Emailed: true once the gateway recorded the email with the cancel link
	// and speed-up code; nil when not known yet (a fresh send result is
	// usually nil, the email goes out seconds later).
	Emailed *bool `json:"emailed"`
	// Kind is "l1" for an on-chain withdrawal, "l2" for a ledger transfer.
	Kind string `json:"kind"`
	// AttemptsLeft is the wrong speed-up codes left before speed-up locks.
	AttemptsLeft int `json:"attemptsLeft"`
}

// WithdrawalHoldSetting is the protection setting read off an identity
// stream (`withdrawHold`).
type WithdrawalHoldSetting struct {
	// Enabled says whether new recipients are held right now.
	Enabled bool `json:"enabled"`
	// DisableAt is when a pending turn-off takes effect (in the future), else
	// nil.
	DisableAt *string `json:"disableAt"`
	// Configured is false when the identity never wrote a setting: the
	// default applies, off until the owner turns it on.
	Configured bool `json:"configured"`
	// Known are the settled known-recipient keys (WithdrawalHoldKey /
	// LedgerHoldKey), in the order the ledger stores them.
	Known []string `json:"known"`
}

// NormaliseHoldCode upper-cases a speed-up code and drops spaces and dashes -
// the normalisation Varnir.Recovery applies to a guardian code.
func NormaliseHoldCode(code string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || isJSWhitespace(r) {
			return -1
		}
		return r
	}, strings.ToUpper(code))
}

// IsPlausibleHoldCode reports whether a code could be right after
// normalising. A code that fails this is never sent, so it never costs an
// attempt.
func IsPlausibleHoldCode(code string) bool {
	return HoldCodePattern.MatchString(NormaliseHoldCode(code))
}

// HoldKeyNetwork is the network half of a known-recipient key: the
// contract's own canonicalNetwork() (TRX-NILE and niles are one network).
func HoldKeyNetwork(network string) string {
	lower := strings.ToLower(network)
	switch lower {
	case "trx-nile", "niles":
		return "niles"
	case "trx-shasta", "shasta":
		return "shasta"
	}
	return lower
}

// WithdrawalHoldKey is the `withdrawHold.known` key for an L1 address: an
// EVM address lower-cased, anything else (Tron, base58) kept exactly, after
// trimming - the contract's holdL1Key.
func WithdrawalHoldKey(network, address string) string {
	trimmed := strings.TrimFunc(address, isJSWhitespace)
	if evmAddressPattern.MatchString(trimmed) {
		trimmed = strings.ToLower(trimmed)
	}
	return HoldKeyNetwork(network) + ":" + trimmed
}

// LedgerHoldKey is the `withdrawHold.known` key for a Varnir identity paid
// on the ledger - the contract's holdLedgerKey.
func LedgerHoldKey(identity string) string {
	return "ledger:" + strings.ToLower(identity)
}

// ParseTransferHold reads a raw `hold` block (decoded JSON) into a
// TransferHold, or nil when it is not one. fallbackID and fallbackKind are
// used when the block does not carry its own (empty means none).
//
// Fails safe: an unknown state reads as held, never as released, so a shape
// change can only make a payment look less settled than it is.
func ParseTransferHold(raw any, fallbackID, fallbackKind string, now time.Time) *TransferHold {
	hold, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	until, ok := isoOrEmpty(hold["until"])
	if !ok {
		return nil
	}
	id := fallbackID
	if s, _ := hold["id"].(string); s != "" {
		id = s
	} else if s, _ := hold["stream"].(string); s != "" {
		id = s
	}
	if id == "" {
		return nil
	}

	var state string
	switch hold["state"] {
	case HoldStateCancelled, HoldStateReleasedEarly, HoldStateReleased:
		state = hold["state"].(string)
	default:
		// "released" is implicit on the ledger: the state stays "held" and
		// the consensus clock passing `until` is what lets the release through.
		at, _ := parseJSDate(until)
		if !at.After(now) {
			state = HoldStateReleased
		} else {
			state = HoldStateHeld
		}
	}

	var emailed *bool
	if notify, ok := hold["notify"].(map[string]any); ok {
		if sent, _ := notify["sentAt"].(string); sent != "" {
			yes := true
			emailed = &yes
		}
	}

	failed := 0.0
	if f, ok := hold["failedAttempts"].(float64); ok && !math.IsInf(f, 0) && !math.IsNaN(f) {
		failed = f
	}
	kind := fallbackKind
	if k, _ := hold["kind"].(string); k == "l1" || k == "l2" {
		kind = k
	}
	if kind == "" {
		kind = "l1"
	}
	left := int(math.Max(0, HoldMaxAttempts-math.Max(0, math.Floor(failed))))
	return &TransferHold{
		ID:           id,
		Until:        until,
		State:        state,
		Reason:       "new-address",
		Emailed:      emailed,
		Kind:         kind,
		AttemptsLeft: left,
	}
}

// HoldKindOfDoc says which kind of hold a stream document is: an l1.presign
// carries the withdrawal's toAddress/wallet/preSignedStream, an l2.hold none
// of them. ParseTransferHold prefers the block's own `kind`.
func HoldKindOfDoc(doc map[string]any) string {
	for _, field := range []string{"toAddress", "wallet", "preSignedStream"} {
		if _, ok := doc[field].(string); ok {
			return "l1"
		}
	}
	return "l2"
}

// HeldInvoiceWallet is the invoice wallet a held ledger payment of an invoice
// reserves, or "" for any other hold. A held payinvoice (Varnir.CryptoTransfer)
// records invoice {id, wallet, key, tenantId} on its l2.hold stream, and the
// contract refuses a cancel or release of that hold unless it names this
// wallet as $o.wallet. Ported from heldInvoiceWallet in withdrawal-hold.ts.
func HeldInvoiceWallet(doc map[string]any) string {
	invoice, ok := doc["invoice"].(map[string]any)
	if !ok {
		return ""
	}
	wallet, _ := invoice["wallet"].(string)
	return wallet
}

// HoldFromResponses finds the hold a transaction's $responses report, if
// any: a held withdrawal's {hex, layer2, hold}, a held transfer's
// [{id, partitions}, {id: holdId, hold}], and the {hold} holdrelease and
// holdcancel return. It looks one level into each response, and into
// arrays, down to depth 2.
func HoldFromResponses(responses any, kind string, now time.Time) *TransferHold {
	list, ok := responses.([]any)
	if !ok {
		return nil
	}
	var visit func(value any, depth int) *TransferHold
	visit = func(value any, depth int) *TransferHold {
		if value == nil || depth > 2 {
			return nil
		}
		switch v := value.(type) {
		case []any:
			for _, item := range v {
				if found := visit(item, depth+1); found != nil {
					return found
				}
			}
		case map[string]any:
			if block, ok := v["hold"].(map[string]any); ok {
				id, _ := v["id"].(string)
				return ParseTransferHold(block, id, kind, now)
			}
		}
		return nil
	}
	for _, response := range list {
		if found := visit(response, 0); found != nil {
			return found
		}
	}
	return nil
}

// ReadWithdrawalHoldSetting reads `withdrawHold` off an identity stream
// document, given as its raw JSON so the known recipients keep the ledger's
// order.
//
// A turn-off is stored as {enabled: false, disableAt} and applies only from
// disableAt: still in the future means on now, off from then. Off until
// turned on: an absent block, or one without enabled: true (holdlearn alone
// writes one), reads as off.
func ReadWithdrawalHoldSetting(stream []byte, now time.Time) WithdrawalHoldSetting {
	var doc struct {
		WithdrawHold any `json:"withdrawHold"`
	}
	_ = json.Unmarshal(stream, &doc)
	block, _ := doc.WithdrawHold.(map[string]any)

	known := []string{}
	if knownMap, ok := block["known"].(map[string]any); ok {
		for _, key := range objectKeys(stream, "withdrawHold", "known") {
			entry, _ := knownMap[key].(map[string]any)
			until, ok := isoOrEmpty(entry["until"])
			if !ok {
				known = append(known, key)
				continue
			}
			// A pending entry becomes known only once its own hold has run out.
			if at, _ := parseJSDate(until); !at.After(now) {
				known = append(known, key)
			}
		}
	}
	if block == nil {
		return WithdrawalHoldSetting{Known: known}
	}
	if disableAt, ok := isoOrEmpty(block["disableAt"]); ok {
		at, _ := parseJSDate(disableAt)
		pending := at.After(now)
		setting := WithdrawalHoldSetting{Enabled: pending, Configured: true, Known: known}
		if pending {
			setting.DisableAt = &disableAt
		}
		return setting
	}
	enabled, _ := block["enabled"].(bool)
	return WithdrawalHoldSetting{Enabled: enabled, Configured: true, Known: known}
}

// isoOrEmpty is the reference's isoOrNull: a non-empty string that parses
// as a date, else ok false.
func isoOrEmpty(v any) (string, bool) {
	s, _ := v.(string)
	if s == "" {
		return "", false
	}
	if _, ok := parseJSDate(s); !ok {
		return "", false
	}
	return s, true
}

// parseJSDate parses the instants Date.parse reads and the ledger writes:
// ISO 8601 with a zone (the contracts' toISOString), or a bare date (UTC).
// NOT PINNED beyond those forms: Date.parse accepts other legacy spellings
// no Varnir document uses, and those read as unparseable here.
func parseJSDate(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04Z07:00", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// isJSWhitespace is the whitespace String.prototype.trim and the \s class
// remove: Unicode white space plus the byte-order mark.
func isJSWhitespace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0x00a0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}
