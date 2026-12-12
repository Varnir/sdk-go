package varnir

import (
	"fmt"

	al "github.com/activeledger/SDK-Golang/v2"
	"math/big"
	"regexp"
)

// Tag-free tenancy fees, client side (plan
// the tenancy-leave and tag-free-fees design B7;
// review M3/M4/R2 in the backlog). The port of chain-client
// tenant-tag.ts's membershipTenancyId, identityTenancy, isSwitchOffTagRefusal,
// proposalEscrowShard and feeBoundShape.

// MembershipTenancyID is the tenancy the sender's own membership record names
// (tm.m, 64 lower-case hex), or "" when there is no record or it has no m.
func MembershipTenancyID(senderState map[string]any) string {
	tm, _ := senderState["tm"].(map[string]any)
	m, _ := tm["m"].(string)
	if !reHex64.MatchString(m) {
		return ""
	}
	return m
}

// IdentityTenancy is the tenancy whose shard a send with no caller-named
// tenancy must name, or "" to send untagged as before. Mirrors
// Varnir.CryptoTransfer's tenantOfIdentity: the record names tm.m; master is
// the tenant master there; tm.h hashes to it; tm.issued is after its
// revokedBefore; suspended is exactly false; a sub's parent is a tenant master
// at its parentId that is not suspended; and it signs in `membership` mode.
// Never names a tenancy the sender is not a member of. master and parent are
// the documents read off the ledger (nil: absent).
func IdentityTenancy(senderID string, senderState, master, parent map[string]any) string {
	m := MembershipTenancyID(senderState)
	if m == "" {
		return ""
	}
	tm := senderState["tm"].(map[string]any)
	if master == nil || master["kind"] != "varnir.tenant" || master["tenantId"] != m {
		return ""
	}
	if tm["h"] != tenantMemberHash(master, senderID) {
		return ""
	}
	before := 0.0
	if isSafeInteger(master["revokedBefore"]) {
		before = master["revokedBefore"].(float64)
	}
	if !isSafeInteger(tm["issued"]) || !(tm["issued"].(float64) > before) {
		return ""
	}
	if master["suspended"] != false {
		return ""
	}
	if parentID, isSub := master["parentId"].(string); isSub {
		if parent == nil || parent["kind"] != "varnir.tenant" || parent["tenantId"] != parentID {
			return ""
		}
		if parent["suspended"] != false {
			return ""
		}
	}
	if mode, err := signingMode(master); err != nil || mode != "membership" {
		return ""
	}
	return m
}

// switchOffTagRefusals are the ledger's refusals of a tagged transfer that
// mean tag-free fees (tenantFeeFromIdentity) are off: a co-sign raise, a
// spending-policy key, a shard out of credits. A tag the client added on its
// own is then sent once more untagged.
var switchOffTagRefusals = []*regexp.Regexp{
	regexp.MustCompile(`a shard named without a tenant id needs tag-free fees`),
	regexp.MustCompile(`a tenant-tagged transfer cannot be held for co-signing yet`),
	regexp.MustCompile(`a key with a spending policy cannot send a tenant-tagged transfer`),
	regexp.MustCompile(`this tenant is out of credits`),
}

// nameItsShard is the untagged retry's refusal once tag-free fees are on: the
// first refusal is then the one returned.
var nameItsShard = regexp.MustCompile(`belongs to a tenancy: name its shard`)

// IsSwitchOffTagRefusal says whether a ledger refusal means tag-free fees are
// off (see switchOffTagRefusals).
func IsSwitchOffTagRefusal(message string) bool {
	for _, r := range switchOffTagRefusals {
		if r.MatchString(message) {
			return true
		}
	}
	return false
}

// ProposalEscrowShard is the shard a confirm of a co-sign proposal must name
// as $o.tenant (R2): the proposal holds its tenancy fee in escrow
// (tenantFee.state "held"). "" when it holds none.
func ProposalEscrowShard(proposalDoc map[string]any) string {
	e, _ := proposalDoc["tenantFee"].(map[string]any)
	if e == nil || e["state"] != "held" {
		return ""
	}
	shard, _ := e["shard"].(string)
	if !reHex64.MatchString(shard) {
		return ""
	}
	return shard
}

var reWholeDigits = regexp.MustCompile(`^[0-9]{1,40}$`)

// FeeBoundShape is the shape a member's self-tagged transfer is sent in
// (chain-client feeBoundShape), from the gateway-shape tx
// BuildMembershipTransfer returns, the fee quoted at build time and the
// caller's OPTIONAL cap maxFee (smallest unit, "" = none; optional by Adam's
// decision of 2026-11-30, HIGHLY RECOMMENDED: pass the fee the user was
// shown). The ledger: no cap, the send processes (refused if the fee is above 3% of the amount, and refused right after a fee rise until a cap is signed);
// fee <= cap, it processes; fee > cap, it fails.
//
//   - A cap: the tagged form, maxFee = the cap (id and $r.tenant kept). Below
//     the quote, or not a whole-number string: ErrValidation, nothing signed.
//   - No cap: the tag-free form: no id, no maxFee, no $r.tenant (parentVersion
//     and $r.parent kept for a sub).
//
// Returns a new object; tx is not changed.
func FeeBoundShape(tx *al.Object, quoteFee, maxFee string) (*al.Object, error) {
	ownerV, _ := tx.Get("$i")
	owner, _ := ownerV.(*al.Object).Get("owner")
	tagV, _ := owner.(*al.Object).Get("tenant")
	tag := tagV.(*al.Object)
	var newTag *al.Object
	if maxFee != "" {
		if !reWholeDigits.MatchString(maxFee) {
			return nil, refuse("MaxTenantFee must be a whole-number string in the asset's smallest unit")
		}
		f, _ := new(big.Int).SetString(quoteFee, 10)
		m, _ := new(big.Int).SetString(maxFee, 10)
		if f.Cmp(m) > 0 {
			return nil, refuse(fmt.Sprintf("This identity's tenancy now charges a fee of %s on this transfer, above the %s agreed. Nothing was signed; review the fee and send again.", quoteFee, maxFee))
		}
		newTag = copyWithout(tag).Set("maxFee", maxFee)
	} else {
		newTag = copyWithout(tag, "id", "maxFee")
	}
	newOwner := copyWithout(owner.(*al.Object)).Set("tenant", newTag)
	out := al.NewObject()
	for _, k := range tx.Keys() {
		v, _ := tx.Get(k)
		switch k {
		case "$i":
			out.Set(k, copyWithout(v.(*al.Object)).Set("owner", newOwner))
		case "$r":
			if maxFee != "" {
				out.Set(k, v)
				continue
			}
			r := copyWithout(v.(*al.Object), "tenant")
			if r.Len() > 0 {
				out.Set(k, r)
			}
		default:
			out.Set(k, v)
		}
	}
	return out, nil
}

// copyWithout is a shallow copy of o, in its key order, leaving out drop.
func copyWithout(o *al.Object, drop ...string) *al.Object {
	out := al.NewObject()
	for _, k := range o.Keys() {
		skip := false
		for _, d := range drop {
			if k == d {
				skip = true
			}
		}
		if !skip {
			v, _ := o.Get(k)
			out.Set(k, v)
		}
	}
	return out
}
