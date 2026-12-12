package varnir

import (
	"regexp"
	"strconv"
)

// Small deterministic helpers the reference exports alongside the client:
// whether Advanced wallets are offered on a network, the markets-access
// message a user signs, and the tenant a membership record names.

// mpcEnabled and advancedFamilies are @varnir/plan-limits' MPC_ENABLED and
// ADVANCED_FAMILIES: which environments run MPC at all, and which chain
// families have Advanced wallets.
var (
	mpcEnabled       = map[string]bool{"testnet": true, "production": false}
	advancedFamilies = map[string]bool{"evm": true, "tron": true, "solana": false, "bitcoin": true}
)

// AdvancedOfferedOn reports whether Advanced (MPC) wallets are offered on a
// network in an environment ("testnet" or "production"). A network the
// registry does not know is refused.
func AdvancedOfferedOn(networkCode, environment string) bool {
	family, ok := NetworkFamily(networkCode)
	return ok && mpcEnabled[environment] && advancedFamilies[family]
}

// Markets-access message tag lines: a wallet can recognise such a request by
// them and show it plainly before signing.
const (
	MarketsAccessJoinPrefix  = "Markets access: join\n"
	MarketsAccessLeavePrefix = "Markets access: leave\n"
)

// MarketsOperatorName is how a brand may spell an operator name
// (Varnir.Tenants brand.name).
var MarketsOperatorName = regexp.MustCompile(`^[A-Za-z0-9 .&'-]{1,32}$`)

// MarketsAccessFields are what a markets-access message names.
type MarketsAccessFields struct {
	Operator string
	Tenant   string
	Identity string
	Nonce    string
	// At is the request time, ms since epoch.
	At int64
}

// MarketsAccessMessage is the text a user signs (as a Varnir signed message)
// to join an operator's prediction markets, or to leave them: action "join"
// (the default when empty) or "leave". The two texts differ, so a join can
// never be replayed as a leave.
func MarketsAccessMessage(r MarketsAccessFields, action string) string {
	words := MarketsAccessJoinPrefix + "Join " + r.Operator + " markets and show my activity on its scanner."
	if action == "leave" {
		words = MarketsAccessLeavePrefix + "Leave " + r.Operator + " markets: stop showing my activity on its scanner."
	}
	return words + "\ntenant: " + r.Tenant + "\nidentity: " + r.Identity + "\nnonce: " + r.Nonce +
		"\ntime: " + strconv.FormatInt(r.At, 10)
}

var hex64Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// MembershipMasterOf is the tenant master id a membership record names
// (`tm.m`), or "" for an older record without one, a malformed value, or no
// record. Pass the decoded `tm` field of an identity stream.
func MembershipMasterOf(tm any) string {
	record, ok := tm.(map[string]any)
	if !ok {
		return ""
	}
	if m, _ := record["m"].(string); hex64Pattern.MatchString(m) {
		return m
	}
	return ""
}
