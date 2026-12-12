package varnir

import (
	"strconv"

	al "github.com/activeledger/SDK-Golang/v2"
)

// The five transaction shapes Varnir signs.
//
// FIELD ORDER IS THE CONTRACT. The signature is over the exact bytes of the
// serialised transaction, so a field in the wrong place is a different
// message - and the ledger's answer is "1220 Signature Incorrect", which says
// nothing about serialisation. That is why every shape below is built with
// al.Object, whose Set preserves insertion order, rather than a Go map, whose
// iteration order is deliberately random.
//
// Three rules a port gets wrong by being reasonable, each learned the hard way
// in an earlier port:
//
//   - $expire is appended LAST. In the TypeScript reference it is assigned
//     onto an already-built object, which in JavaScript appends.
//   - onboard and key-change OMIT $entry entirely - absent, not empty.
//   - an unsupplied optional field is ABSENT, never present-and-empty.
//     {"to":""} and an omitted "to" are different bytes, so two peers
//     disagreeing about which to send disagree about what the payment is.
//
// The serialisation itself is upstream's al.CanonicalJSON, checked against the
// shared golden vectors. This package builds the shape; it does not serialise.

// Expire is the absolute ms-since-epoch expiry stamped on a transaction.
type Expire = int64

// OnboardTx builds the transaction that mints an identity from its first key.
//
// Note "otk" as the $i key: no identity exists yet to key by, which is the one
// case where $sigs is not keyed by a stream id.
//
// keyType is what makes this work in Go at all. The ledger takes the type
// from this field - it does not impose one - so an identity minted here names
// "ml-dsa-65" and is signable by this SDK from then on. Varnir's Falcon-512
// default is a choice its other clients make, not a rule.
func OnboardTx(publicKey, keyType, contract, namespace string, expire Expire) *al.Object {
	return al.NewObject().
		Set("$contract", contract).
		Set("$namespace", namespace).
		Set("$i", al.NewObject().Set("otk", al.NewObject().
			Set("publicKey", publicKey).
			Set("type", keyType))).
		Set("$expire", expire)
}

// SendArgs is a withdrawal to a Layer-1 address.
type SendArgs struct {
	Identity string
	Network  string
	Token    string
	Amount   string
	// To is the L1 recipient. EMPTY MEANS OMITTED, not empty - the field is
	// left out of the transaction entirely, which is a different signed
	// message from one carrying "".
	To string
	// Ref and Repeat are the repeat-payment guard's fields, appended LAST
	// inside owner - after To - and Repeat only when true. EMPTY/false MEANS
	// OMITTED: a caller that sets neither signs exactly the same bytes as
	// before. Matches the TypeScript reference's repeatFields wire order.
	Ref       string
	Repeat    bool
	Contract  string
	Namespace string
	Expire    Expire
}

// Send builds a withdrawal out to Layer 1.
func Send(a SendArgs) *al.Object {
	owner := al.NewObject().
		Set("$stream", a.Identity).
		Set("network", a.Network).
		Set("token", a.Token).
		Set("amount", a.Amount)
	if a.To != "" {
		owner.Set("to", a.To)
	}
	if a.Ref != "" {
		owner.Set("ref", a.Ref)
	}
	if a.Repeat {
		owner.Set("repeat", true)
	}
	return al.NewObject().
		Set("$contract", a.Contract).
		Set("$namespace", a.Namespace).
		Set("$entry", "sign").
		Set("$i", al.NewObject().Set("owner", owner)).
		Set("$r", al.NewObject()).
		Set("$expire", a.Expire)
}

// TransferArgs is a Layer-2 transfer to another Varnir identity.
type TransferArgs struct {
	Identity string
	// To is the recipient IDENTITY, not an L1 address.
	To      string
	Network string
	Token   string
	Amount  string
	// Wallet is the recipient's own WALLET stream id, set only when To was
	// resolved from an L1 address rather than named directly - written as
	// $o.to.wallet, right after $stream. The contract checks it against that
	// wallet's own on-ledger owner and refuses the credit if they no longer
	// match (e.g. the wallet's owner identity was since recovered to a
	// successor). EMPTY MEANS OMITTED, not empty.
	Wallet string
	// ToAddress is the L1 address this transfer stands in for, set only for
	// an address-routed Client.Send - written as $i.owner.toAddress, LAST
	// inside owner (after amount). Recorded for audit/display only: the
	// contract still credits To (and checks it against Wallet), never this
	// string. EMPTY MEANS OMITTED, not empty.
	ToAddress string
	// Ref and Repeat are the repeat-payment guard's fields, appended LAST
	// inside owner - after ToAddress - and Repeat only when true. EMPTY/false
	// MEANS OMITTED. Matches the TypeScript reference's repeatFields wire
	// order.
	Ref       string
	Repeat    bool
	Contract  string
	Namespace string
	Expire    Expire
}

// TransferOnLedger builds an instant, gas-free transfer inside Varnir.
func TransferOnLedger(a TransferArgs) *al.Object {
	owner := al.NewObject().
		Set("$stream", a.Identity).
		Set("network", a.Network).
		Set("token", a.Token).
		Set("amount", a.Amount)
	if a.ToAddress != "" {
		owner.Set("toAddress", a.ToAddress)
	}
	if a.Ref != "" {
		owner.Set("ref", a.Ref)
	}
	if a.Repeat {
		owner.Set("repeat", true)
	}
	to := al.NewObject().Set("$stream", a.To)
	if a.Wallet != "" {
		to.Set("wallet", a.Wallet)
	}
	return al.NewObject().
		Set("$contract", a.Contract).
		Set("$namespace", a.Namespace).
		Set("$entry", "transfer").
		Set("$i", al.NewObject().Set("owner", owner)).
		Set("$o", al.NewObject().Set("to", to)).
		Set("$expire", a.Expire)
}

// AddKey builds the key-change transaction that attaches an authority.
//
// No $entry, deliberately - see the package note above.
func AddKey(identity, publicKey, keyType, contract, namespace string, expire Expire) *al.Object {
	return al.NewObject().
		Set("$contract", contract).
		Set("$namespace", namespace).
		Set("$i", al.NewObject().Set("owner", al.NewObject().
			Set("$stream", identity).
			Set("add", al.NewObject().
				Set("public", publicKey).
				Set("type", keyType)))).
		Set("$expire", expire)
}

// Canonical serialises a transaction to the exact bytes that get signed.
//
// Upstream's, not ours. Serialise ONCE and sign THOSE bytes - re-serialising
// is not guaranteed to reproduce them, and a caller who signs one
// serialisation and sends another has built a transaction the ledger will
// refuse for reasons that look like anything but that.
func Canonical(tx *al.Object) (string, error) {
	return al.CanonicalJSON(tx)
}

// Envelope wraps a transaction with its signature, ready to submit.
//
// $sigs is keyed by the STREAM ID being signed for, never by the $i object
// key. Keying it "owner" fails with "Input Signature Incorrect". Onboard is
// the one exception, using the literal "otk", because no identity exists yet.
func Envelope(tx *al.Object, sigKey, signature string) *al.Object {
	return EnvelopeSigned(tx, al.NewObject().Set(sigKey, signature))
}

// EnvelopeSigned wraps a transaction with a whole $sigs object - the form a
// swap needs, where both parties sign the same transaction.
//
// $sigs comes FIRST. The signature covers $tx alone, so the order does not
// change validity; it matches the reference's own emission order so the
// recorded request vectors can be compared as bytes rather than as meaning.
func EnvelopeSigned(tx *al.Object, sigs *al.Object) *al.Object {
	return al.NewObject().
		Set("$sigs", sigs).
		Set("$tx", tx)
}

// EnvelopeSelfSigned wraps an ONBOARD transaction, which signs for itself.
//
// $selfsign is the difference, and it is not optional: nothing on the ledger
// vouches for this key yet, so the transaction carries the public key inline
// and the node verifies the signature against that rather than against a
// stored authority. Without the flag the node goes looking for a stream that
// does not exist, and its refusal says nothing about the missing field.
//
// $selfsign sits OUTSIDE $tx, so it is not part of the signed message.
func EnvelopeSelfSigned(tx *al.Object, sigKey, signature string) *al.Object {
	return al.NewObject().
		Set("$selfsign", true).
		Set("$sigs", al.NewObject().Set(sigKey, signature)).
		Set("$tx", tx)
}

// RemoveKeyTx builds the key-change transaction that detaches an authority.
//
// No $entry, like AddKey - see the package note above. The public key is the
// UNTAGGED on-wire value, which is what the ledger stores in the authority it
// has to match.
func RemoveKeyTx(identity, publicKey, contract, namespace string, expire Expire) *al.Object {
	return al.NewObject().
		Set("$contract", contract).
		Set("$namespace", namespace).
		Set("$i", al.NewObject().Set("owner", al.NewObject().
			Set("$stream", identity).
			Set("remove", publicKey))).
		Set("$expire", expire)
}

// SetApprovalThresholdTx builds the key-change transaction that arms, re-arms
// or suspends co-sign approval.
//
// The threshold is a STRING even though it is a number of smallest units:
// Varnir.Keys gates the whole write on `if ($i.owner.treasury)`, so a numeric
// 0 - the natural way to write "approve everything" - is falsy and silently
// writes nothing, leaving the identity ungated.
func SetApprovalThresholdTx(identity, threshold, contract, namespace string, expire Expire) *al.Object {
	return SetApprovalThresholdObjectTx(identity, threshold, contract, namespace, expire)
}

// SetApprovalThresholdObjectTx is the same shape with the threshold left
// open: a single string, or an ordered al.Object of per-asset rules.
//
// One builder for both because the contract reads one field either way -
// `$i.owner.treasury` is a string or an object, and nothing else about the
// transaction changes.
func SetApprovalThresholdObjectTx(identity string, threshold any, contract, namespace string, expire Expire) *al.Object {
	return al.NewObject().
		Set("$contract", contract).
		Set("$namespace", namespace).
		Set("$i", al.NewObject().Set("owner", al.NewObject().
			Set("$stream", identity).
			Set("treasury", threshold))).
		Set("$expire", expire)
}

// ProposalRequest is a held proposal's stored terms, as the ledger recorded
// them. A confirmation restates them; it does not choose them.
type ProposalRequest struct {
	Network string
	Token   string
	Amount  string
	To      string
}

// ConfirmTransferTx builds the transaction that executes a held proposal.
//
// NOT PINNED BY requests.json. The recorder stopped at the proposal read
// because the write never happened, so this shape is transcribed from the
// reference (`varnir-client.ts`'s confirmTransfer) rather than from a
// recorded request - the one shape in this file that is not evidence.
//
// Two things here look wrong and are not:
//
//   - $entry is "sign", not "confirm". The contract overwrites it from the
//     proposal's own stored entry; it is sent only because a transaction
//     needs one.
//   - the terms are restated on $i.owner and then ignored. Every one of them
//     is replaced by the stored request before the contract acts, so a
//     confirmer cannot alter what it is confirming. They are sent so the
//     shape matches what the contract expects.
//
// $o.approved carries {$stream: id}, not the bare id: ActiveLedger resolves
// the streams a transaction names, and an unresolvable output comes back as
// "Stream(s) not found" - which reads like the proposal does not exist.
//
// recipientStream is the proposal's stored recipient for an on-ledger
// transfer, "" for a withdrawal. When set it is named on $o.to: the contract
// credits that stream, only a stream the transaction names is loaded for
// writing, and the contract refuses a confirm naming any other one. A term
// the proposal does not carry is omitted, as the reference's JSON.stringify
// drops an undefined field - an on-ledger transfer has no `to`.
func ConfirmTransferTx(identity, proposalID string, request ProposalRequest, recipientStream, contract, namespace string, expire Expire) *al.Object {
	owner := al.NewObject().Set("$stream", identity)
	for _, term := range []struct{ key, value string }{
		{"network", request.Network},
		{"token", request.Token},
		{"amount", request.Amount},
		{"to", request.To},
	} {
		if term.value != "" {
			owner = owner.Set(term.key, term.value)
		}
	}
	outputs := al.NewObject().Set("approved", al.NewObject().Set("$stream", proposalID))
	if recipientStream != "" {
		outputs = outputs.Set("to", al.NewObject().Set("$stream", recipientStream))
	}
	return al.NewObject().
		Set("$contract", contract).
		Set("$namespace", namespace).
		Set("$entry", "sign").
		Set("$i", al.NewObject().Set("owner", owner)).
		Set("$o", outputs).
		Set("$r", al.NewObject()).
		Set("$expire", expire)
}

// VoidTransferTx builds the transaction that retires a held proposal without
// executing it.
//
// NOT PINNED BY requests.json either - see ConfirmTransferTx.
//
// Named on $o.proposal, NOT $o.approved. That slot is what the confirm
// machinery reads, and a void deliberately stays out of it so no path can
// read one operation as the other. It carries no amount, network, token or
// recipient: a void moves no money and the contract never reads them for this
// entry.
func VoidTransferTx(identity, proposalID, contract, namespace string, expire Expire) *al.Object {
	return al.NewObject().
		Set("$contract", contract).
		Set("$namespace", namespace).
		Set("$entry", "void").
		Set("$i", al.NewObject().Set("owner", al.NewObject().Set("$stream", identity))).
		Set("$o", al.NewObject().Set("proposal", al.NewObject().Set("$stream", proposalID))).
		Set("$r", al.NewObject()).
		Set("$expire", expire)
}

// AssignOwnerTx claims ownership of a pregenerated L1 wallet.
//
// NOT PINNED BY requests.json: the recorder's pool claim failed, so the write
// that follows it was never issued. Transcribed from the reference.
//
// The owner is an INPUT, not an output - AssignOwner's vote() reads $i.owner,
// so the owner's own signature is what authorises the claim. Nothing
// server-side decides who owns what.
func AssignOwnerTx(identity, walletStream, contract, namespace string, expire Expire) *al.Object {
	return assignOwnerTx(identity, []string{walletStream}, contract, namespace, expire)
}

// assignOwnerTx is AssignOwnerTx for several wallets in one transaction: the
// contract assigns every $o stream. The first keeps the label "wallet"; the
// rest are "wallet2", "wallet3"... in order, so one wallet is byte-identical
// to AssignOwnerTx.
func assignOwnerTx(identity string, walletStreams []string, contract, namespace string, expire Expire) *al.Object {
	outputs := al.NewObject()
	for i, stream := range walletStreams {
		label := "wallet"
		if i > 0 {
			label = "wallet" + strconv.Itoa(i+1)
		}
		outputs.Set(label, al.NewObject().Set("$stream", stream))
	}
	return al.NewObject().
		Set("$contract", contract).
		Set("$namespace", namespace).
		Set("$i", al.NewObject().Set("owner", al.NewObject().
			Set("$stream", identity).
			Set("personal", true))).
		Set("$o", outputs).
		Set("$expire", expire)
}

// SwapArgs is an atomic two-leg swap: the maker gives one leg, the taker the
// other, and one transaction settles both or neither.
type SwapArgs struct {
	Maker     SwapLeg
	Taker     SwapLeg
	Contract  string
	Namespace string
	Expire    Expire
}

// SwapLeg is one side of a swap, already resolved to on-ledger form.
type SwapLeg struct {
	Identity string
	Network  string
	Token    string
	Amount   string
}

// SwapTxBody builds the unsigned swap transaction.
//
// BOTH parties are inputs, so both must sign it before it can be submitted -
// which is the whole reason the swap is atomic rather than two transfers that
// might half-happen.
func SwapTxBody(a SwapArgs) *al.Object {
	leg := func(l SwapLeg) *al.Object {
		return al.NewObject().
			Set("$stream", l.Identity).
			Set("network", l.Network).
			Set("token", l.Token).
			Set("amount", l.Amount)
	}
	return al.NewObject().
		Set("$contract", a.Contract).
		Set("$namespace", a.Namespace).
		Set("$entry", "swap").
		Set("$i", al.NewObject().
			Set("maker", leg(a.Maker)).
			Set("taker", leg(a.Taker))).
		Set("$expire", a.Expire)
}

// FillArgs is a taker taking a maker's resting order.
type FillArgs struct {
	// Taker is the filling identity - THIS client, which signs.
	Taker string
	// Order is the maker's signed order, carried whole so the contract can
	// verify the maker's signature itself.
	Order SignedOrder
	// Amount is the portion of the order's want leg the taker gives, in
	// smallest units. A full fill is the order's own want amount.
	Amount string
	// MinReceive is this fill's own floor, in smallest units of the order's
	// GIVE asset. EMPTY MEANS OMITTED: leaving it out keeps the signed bytes
	// identical to a fill built before the option existed.
	MinReceive string
	Contract   string
	Namespace  string
	Expire     Expire
}

// FillTx builds the transaction that settles a fill.
//
// The taker gives, and signs. The maker rides in $o - writable without the
// maker being present - carrying its signed order for the contract to verify
// in-contract. That is what lets a maker rest an order offline.
func FillTx(a FillArgs) *al.Object {
	taker := al.NewObject().
		Set("$stream", a.Taker).
		Set("network", a.Order.Order.Want.Network).
		Set("token", a.Order.Order.Want.Token).
		Set("amount", a.Amount)
	if a.MinReceive != "" {
		taker.Set("minReceive", a.MinReceive)
	}
	return al.NewObject().
		Set("$contract", a.Contract).
		Set("$namespace", a.Namespace).
		Set("$entry", "fill").
		Set("$i", al.NewObject().Set("taker", taker)).
		Set("$o", al.NewObject().Set("maker", al.NewObject().
			Set("$stream", a.Order.Order.Maker).
			Set("order", a.Order.Order.object()).
			Set("sig", a.Order.Sig))).
		Set("$expire", a.Expire)
}

// MatchArgs is two resting orders settled against each other by a third party.
type MatchArgs struct {
	// Submitter is the neutral matcher. It signs the transaction and is
	// neither debited nor credited.
	Submitter string
	A         SignedOrder
	B         SignedOrder
	Contract  string
	Namespace string
	Expire    Expire
}

// MatchTx builds the transaction that settles an auto-match.
//
// NEITHER party is live, so both ride in $o and the contract verifies BOTH
// order signatures itself. The submitter's own authority moves no funds - it
// authorises the submission only - which is what keeps a matcher
// from moving funds.
func MatchTx(a MatchArgs) *al.Object {
	side := func(s SignedOrder) *al.Object {
		return al.NewObject().
			Set("$stream", s.Order.Maker).
			Set("order", s.Order.object()).
			Set("sig", s.Sig)
	}
	return al.NewObject().
		Set("$contract", a.Contract).
		Set("$namespace", a.Namespace).
		Set("$entry", "match").
		Set("$i", al.NewObject().Set("submitter", al.NewObject().Set("$stream", a.Submitter))).
		Set("$o", al.NewObject().
			Set("a", side(a.A)).
			Set("b", side(a.B))).
		Set("$expire", a.Expire)
}

// CancelTx builds the transaction that consumes one of this maker's own
// resting orders.
//
// The maker signs its own cancel - it is an input, so the ledger requires it.
// After this, any fill carrying that order is rejected, which is what makes a
// cancel provable rather than merely advertised.
func CancelTx(maker, orderHash, contract, namespace string, expire Expire) *al.Object {
	return al.NewObject().
		Set("$contract", contract).
		Set("$namespace", namespace).
		Set("$entry", "cancel").
		Set("$i", al.NewObject().Set("maker", al.NewObject().
			Set("$stream", maker).
			Set("orderHash", orderHash))).
		Set("$expire", expire)
}
