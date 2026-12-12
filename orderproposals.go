package varnir

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Order proposals: approval and hold (treasury trading design, 5.14).
//
// An order that needs a second key's approval - a treasury identity's
// non-owner key over `requiresTreasury`, or a key over its own `coSignOver` -
// is raised on the ledger with Varnir.Swap `proposeOrder`. A different key
// with stake 80 or more approves it with `approveOrder`, which moves the
// whole give out of the balance into `orderHold[orderHash]` on this
// identity's own stream; the gateways then book it and it settles from the
// hold, in parts, up to its signed maximum, price and expiry.

// Order placement outcomes (PlacedOrder.Status).
const (
	OrderPosted           = "posted"
	OrderAwaitingApproval = "awaiting_approval"
)

// PlacedOrder is a signed order, and where it went.
type PlacedOrder struct {
	SignedOrder
	// Status is OrderPosted (on every gateway's book) or
	// OrderAwaitingApproval (raised for a second key's approval).
	Status string
	// Proposal is the proposal's stream id, when awaiting approval: what
	// ApproveOrder and VoidOrderProposal take.
	Proposal string
	// UMID is the proposeOrder transaction, when awaiting approval.
	UMID string
	// ExpiresAt is when the proposal stops being approvable, when the ledger
	// said; else empty.
	ExpiresAt string
}

// OrderProposal is an order proposal read off its own swap.order-proposal
// stream - the authority on its terms. Empty strings stand for absent.
type OrderProposal struct {
	ID string
	// Identity is the identity the order is for.
	Identity string
	Order    Order
	// Sig is the order signature, by the proposing key.
	Sig       string
	OrderHash string
	// ProposedBy is the hash of the key that raised it. The approver must be
	// a different key.
	ProposedBy string
	At         string
	// ExpiresAt is when it stops being approvable.
	ExpiresAt string
	// IsExpired: past ExpiresAt (a missing one reads as expired, as
	// Varnir.Swap reads it) or past the order's own expire.
	IsExpired bool
	// Approved is the approving transaction's umid.
	Approved   string
	ApprovedAt string
	ApprovedBy string
	// Voided is the voiding transaction's umid.
	Voided   string
	VoidedAt string
	VoidedBy string

	// expireOK: the order's expire is a finite number.
	expireOK bool
}

// PendingOrderApproval is an order proposal waiting for an approving key.
type PendingOrderApproval struct {
	ID        string
	OrderHash string
	Give      AssetAmount
	Want      AssetAmount
	// Expire is the order's own expiry, ms since epoch, or nil.
	Expire     *int64
	ProposedBy string
	At         string
	ExpiresAt  string
	IsExpired  bool
}

// OrderApproval is what ApproveOrder submitted.
type OrderApproval struct {
	Proposal  string
	OrderHash string
	UMID      string
}

// OrderNeedsApproval reports whether an order giving `give` needs a second
// key's approval before it can trade - Varnir.Swap's rule as far as a
// client can judge it from the identity's state and the signing key's stake
// and spend policy (ListLedgerKeys' Stake and Policy):
//
//   - a treasury identity (`hasTreasury`) and a non-owner key (stake below
//     100), with the WHOLE give over `requiresTreasury` (a string, or keyed
//     "<network>.<token>"; "-1" never, "0" or missing always); or
//   - the key's own coSignOver, per asset first and then the top-level
//     value, armed at 0 and above, exceeded by the give.
//
// The contract stays the authority; this decides whether to propose. An
// amount that is not an integer is an error (the reference throws).
func OrderNeedsApproval(state map[string]any, stake int, policy map[string]any, give AssetAmount) (bool, error) {
	amount, ok := new(big.Int).SetString(give.Amount, 10)
	if !ok {
		return false, &Error{Code: ErrValidation, Message: fmt.Sprintf("order give amount %q is not an integer", give.Amount)}
	}
	if jsTruthy(state["hasTreasury"]) && stake < 100 {
		minimum := any("0")
		switch req := state["requiresTreasury"].(type) {
		case string:
			minimum = req
		case map[string]any:
			if v, ok := req[give.Network+"."+give.Token]; ok && v != nil {
				minimum = v
			}
		}
		if minimum != "-1" {
			threshold, err := toBigInt(minimum)
			if err != nil || threshold.Sign() == 0 || threshold.Cmp(amount) < 0 {
				return true, nil
			}
		}
	}
	if policy != nil {
		var rule map[string]any
		rules, _ := policy["rules"].(map[string]any)
		// Object.keys order decides which of two case-variant keys wins; Go
		// maps have none, so the keys are walked sorted. Only a policy with
		// two rules differing in case alone could tell the difference.
		keys := make([]string, 0, len(rules))
		for k := range rules {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, ruleKey := range keys {
			sep := strings.Index(ruleKey, ":")
			network, token := ruleKey, ""
			if sep >= 0 {
				network, token = ruleKey[:sep], ruleKey[sep+1:]
			} else {
				// slice(0, -1) and slice(0) of a key with no ':'.
				network, token = ruleKey[:max(len(ruleKey)-1, 0)], ruleKey
			}
			if strings.EqualFold(network, give.Network) && strings.EqualFold(token, give.Token) {
				rule, _ = rules[ruleKey].(map[string]any)
				break
			}
		}
		coSignOver, present := rule["coSignOver"]
		if !present || coSignOver == nil {
			coSignOver = policy["coSignOver"]
		}
		if coSignOver != nil {
			// An unreadable threshold is the contract's to judge.
			if threshold, err := toBigInt(coSignOver); err == nil && threshold.Sign() >= 0 && amount.Cmp(threshold) > 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

// heldByPartition is what an identity's approved orders hold, per partition
// key ("<network>:<token>"), raw units, in the order the stream lists them.
// Empty for a recovered identity: recovery copies its holds to the new one.
func heldByPartition(stream map[string]any, raw []byte) (map[string]*big.Int, []string) {
	held := map[string]*big.Int{}
	var order []string
	if recovered, _ := stream["recoveredTo"].(string); recovered != "" {
		return held, order
	}
	holds, _ := stream["orderHold"].(map[string]any)
	for _, hash := range objectKeys(raw, "orderHold") {
		hold, _ := holds[hash].(map[string]any)
		network, ok := hold["network"].(string)
		if !ok {
			continue
		}
		token, _ := hold["token"].(string)
		if token == "" {
			token = "#native"
		}
		amount, err := jsBigInt(hold["amount"])
		if err != nil {
			continue
		}
		key := network + ":" + token
		if _, seen := held[key]; !seen {
			held[key] = new(big.Int)
			order = append(order, key)
		}
		held[key].Add(held[key], amount)
	}
	return held, order
}

// heldOrderHashes names this identity's approved orders (its orderHold keys).
func heldOrderHashes(stream map[string]any) map[string]bool {
	out := map[string]bool{}
	holds, _ := stream["orderHold"].(map[string]any)
	for hash := range holds {
		out[hash] = true
	}
	return out
}

// jsBigInt is BigInt(String(v)) for the values a hold's amount can hold.
func jsBigInt(v any) (*big.Int, error) {
	switch x := v.(type) {
	case string:
		trimmed := strings.TrimFunc(x, isJSWhitespace)
		if trimmed == "" {
			return new(big.Int), nil
		}
		return toBigInt(trimmed)
	case float64:
		return toBigInt(x)
	case bool:
		if x {
			return big.NewInt(1), nil
		}
		return new(big.Int), nil
	}
	return nil, fmt.Errorf("cannot convert %v to a BigInt", v)
}

// orderFromAny reads an order off a decoded document, leniently: a field of
// the wrong type reads as its zero value.
func orderFromAny(v any) Order {
	m, _ := v.(map[string]any)
	asset := func(x any) AssetAmount {
		a, _ := x.(map[string]any)
		network, _ := a["network"].(string)
		token, _ := a["token"].(string)
		amount, _ := a["amount"].(string)
		return AssetAmount{Network: network, Token: token, Amount: amount}
	}
	o := Order{Give: asset(m["give"]), Want: asset(m["want"])}
	o.Maker, _ = m["maker"].(string)
	o.Salt, _ = m["salt"].(string)
	if expire, ok := jsNumberOf(m["expire"]); ok && expire == math.Trunc(expire) && math.Abs(expire) < 1<<53 {
		o.Expire = int64(expire)
	}
	if d, ok := m["domain"].(map[string]any); ok {
		o.Domain.Namespace, _ = d["namespace"].(string)
		o.Domain.Contract, _ = d["contract"].(string)
	}
	return o
}

// jsNumberOf is Number(v) for a number or a numeric string; ok false for NaN.
func jsNumberOf(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case string:
		trimmed := strings.TrimFunc(x, isJSWhitespace)
		if trimmed == "" {
			return 0, true
		}
		f, err := strconv.ParseFloat(trimmed, 64)
		return f, err == nil
	}
	return 0, false
}

// isInstantPast is fail-closed, as the contract reads it: a missing or
// unreadable instant is already past.
func isInstantPast(at string, now time.Time) bool {
	t, ok := parseJSDate(at)
	return !ok || !now.Before(t)
}

func docString(doc map[string]any, key string) string {
	s, _ := doc[key].(string)
	return s
}

// orderProposalFromDoc reads an order proposal from its stream document, or
// nil when the document is not one (kind "swap-order").
func orderProposalFromDoc(id string, doc map[string]any, now time.Time) *OrderProposal {
	if doc == nil || doc["kind"] != "swap-order" {
		return nil
	}
	rawOrder, ok := doc["order"].(map[string]any)
	if !ok {
		return nil
	}
	order := orderFromAny(rawOrder)
	expire, numeric := jsNumberOf(rawOrder["expire"])
	p := &OrderProposal{
		ID:         id,
		Identity:   docString(doc, "identity"),
		Order:      order,
		Sig:        docString(doc, "sig"),
		OrderHash:  docString(doc, "orderHash"),
		ProposedBy: docString(doc, "proposedBy"),
		At:         docString(doc, "at"),
		ExpiresAt:  docString(doc, "expiresAt"),
		Approved:   docString(doc, "approved"),
		ApprovedAt: docString(doc, "approvedAt"),
		ApprovedBy: docString(doc, "approvedBy"),
		Voided:     docString(doc, "voided"),
		VoidedAt:   docString(doc, "voidedAt"),
		VoidedBy:   docString(doc, "voidedBy"),
	}
	p.expireOK = numeric && !math.IsInf(expire, 0) && !math.IsNaN(expire)
	p.IsExpired = isInstantPast(p.ExpiresAt, now) || !(numeric && expire > float64(now.UnixMilli()))
	return p
}

// PlaceOrder signs an order and places it: posted to every gateway's book
// when it can trade on this key's own signature, or raised for approval
// (ProposeOrder) when it needs a second key's - check Status. Whether
// approval is needed is read from this identity's state and this key's
// policy (OrderNeedsApproval); the contract stays the authority.
//
// When this client judged no approval was needed but the gateways refuse the
// order as needing one (TREASURY_GATED), THAT signed order is raised for
// approval once and returned awaiting approval. It does not retry again.
//
// NOT PINNED past its reads: requests.json records the authority and state
// reads only. This port reads the state document once, where the reference
// reads it twice (once for the keys, once for the stream) - the same
// document, so the same answer.
func (c *Client) PlaceOrder(ctx context.Context, opts CreateOrderOptions) (*PlacedOrder, error) {
	needs, err := c.orderNeedsApprovalFor(ctx, opts)
	if err != nil {
		return nil, err
	}
	if needs {
		return c.ProposeOrder(ctx, opts)
	}
	signed, err := c.CreateOrder(ctx, opts)
	if err != nil {
		return nil, err
	}
	if err := c.PostOrder(ctx, signed); err != nil {
		var ve *Error
		if errors.As(err, &ve) && ve.Code == ErrTreasuryGated {
			return c.submitOrderProposal(ctx, signed)
		}
		return nil, err
	}
	return &PlacedOrder{SignedOrder: *signed, Status: OrderPosted}, nil
}

// orderNeedsApprovalFor is OrderNeedsApproval for this key's order.
func (c *Client) orderNeedsApprovalFor(ctx context.Context, opts CreateOrderOptions) (bool, error) {
	network, token, amount, err := c.resolveAsset(ctx, opts.Give.Chain, opts.Give.Token, opts.Give.Amount)
	if err != nil {
		return false, err
	}
	_, ownWire, err := OnWirePublicKey(c.PublicKey)
	if err != nil {
		return false, &Error{Code: ErrValidation, Message: err.Error()}
	}
	keys, state, err := c.listLedgerKeysAndState(ctx)
	if err != nil {
		return false, err
	}
	own := findOwnKey(keys, ownWire)
	if own == nil {
		return false, nil
	}
	return OrderNeedsApproval(state, own.Stake, own.Policy, AssetAmount{Network: network, Token: token, Amount: amount})
}

// findOwnKey is the authority whose public key is this client's, or nil.
func findOwnKey(keys []LedgerKey, ownWire string) *LedgerKey {
	for i := range keys {
		if strings.EqualFold(keys[i].PublicKey, ownWire) {
			return &keys[i]
		}
	}
	return nil
}

// ProposeOrder raises an order for approval (Varnir.Swap proposeOrder): it
// signs it as CreateOrder does and records it on the ledger as a proposal.
// Moves and holds nothing. The order's ExpireMs must be at most 7 days away;
// the proposal itself can be approved for 24 hours.
func (c *Client) ProposeOrder(ctx context.Context, opts CreateOrderOptions) (*PlacedOrder, error) {
	if _, err := c.requireContract("ProposeOrder", c.SwapContract, "SwapContract"); err != nil {
		return nil, err
	}
	signed, err := c.CreateOrder(ctx, opts)
	if err != nil {
		return nil, err
	}
	return c.submitOrderProposal(ctx, signed)
}

// submitOrderProposal submits Varnir.Swap proposeOrder for a signed order.
func (c *Client) submitOrderProposal(ctx context.Context, signed *SignedOrder) (*PlacedOrder, error) {
	contract, err := c.requireContract("ProposeOrder", c.SwapContract, "SwapContract")
	if err != nil {
		return nil, err
	}
	tx := al.NewObject().
		Set("$contract", contract).
		Set("$namespace", c.Namespace).
		Set("$entry", "proposeOrder").
		// The proposing key signs both the order and this transaction; the
		// contract requires the two to be the same key.
		Set("$i", al.NewObject().Set("maker", al.NewObject().
			Set("$stream", c.Identity).
			Set("order", signed.Order.object()).
			Set("sig", signed.Sig))).
		Set("$expire", c.expire())
	res, err := c.submitSigned(ctx, tx)
	if err != nil {
		return nil, err
	}
	proposal, expiresAt := "", ""
	if list, ok := res.Responses.([]any); ok {
		for _, r := range list {
			if m, ok := r.(map[string]any); ok {
				if id, ok := m["proposal"].(string); ok {
					proposal = id
					expiresAt, _ = m["expiresAt"].(string)
					break
				}
			}
		}
	}
	if proposal == "" && len(res.CreatedStreams) > 0 {
		proposal = res.CreatedStreams[0]
	}
	if proposal == "" {
		return nil, &Error{
			Code:          ErrOutcomeUnknown,
			CommittedUmid: res.UMID,
			Message: fmt.Sprintf("order proposal %s COMMITTED, but the ledger named no proposal stream. Do NOT "+
				"resend: check ListPendingOrderApprovals once the gateways catch up", res.UMID),
		}
	}
	return &PlacedOrder{SignedOrder: *signed, Status: OrderAwaitingApproval, Proposal: proposal, UMID: res.UMID, ExpiresAt: expiresAt}, nil
}

// GetOrderProposal reads an order proposal by its stream id, or nil when
// that stream is not one.
func (c *Client) GetOrderProposal(ctx context.Context, id string) (*OrderProposal, error) {
	doc, _, err := c.readDocChecked(ctx, id)
	if err != nil {
		return nil, err
	}
	return orderProposalFromDoc(id, doc, time.Now()), nil
}

// ListPendingOrderApprovals reads the order proposals on this identity
// waiting for an approving key: off the identity's own
// pendingOrderApprovals, each checked against its proposal stream, so one
// already approved or voided is not reported. A proposal that cannot be read
// is left out.
func (c *Client) ListPendingOrderApprovals(ctx context.Context) ([]PendingOrderApproval, error) {
	raw, err := c.Transport.GetChecked(ctx, "/console/stream/"+EncodePathSegment(c.Identity))
	if err != nil {
		return nil, err
	}
	var stream map[string]any
	_ = json.Unmarshal(raw, &stream)
	summaries, _ := stream["pendingOrderApprovals"].(map[string]any)
	out := []PendingOrderApproval{}
	for _, id := range objectKeys(raw, "pendingOrderApprovals") {
		proposal, err := c.GetOrderProposal(ctx, id)
		if err != nil || proposal == nil || proposal.Approved != "" || proposal.Voided != "" {
			continue
		}
		summary, _ := summaries[id].(map[string]any)
		leg := func(field string, fallback AssetAmount) AssetAmount {
			if v, ok := summary[field].(map[string]any); ok {
				return orderFromAny(map[string]any{"give": v}).Give
			}
			return fallback
		}
		entry := PendingOrderApproval{
			ID:         id,
			OrderHash:  proposal.OrderHash,
			Give:       leg("give", proposal.Order.Give),
			Want:       leg("want", proposal.Order.Want),
			ProposedBy: proposal.ProposedBy,
			At:         proposal.At,
			ExpiresAt:  proposal.ExpiresAt,
			IsExpired:  proposal.IsExpired,
		}
		if proposal.expireOK {
			expire := proposal.Order.Expire
			entry.Expire = &expire
		}
		out = append(out, entry)
	}
	return out, nil
}

// ApproveOrder approves an order proposal (Varnir.Swap approveOrder): the
// order's whole give moves from the balance into a hold on this identity's
// stream and the gateways book it. Needs a live key with stake 80 or more
// that is not read-only or off-ledger and did not raise the proposal - all
// checked here first; the contract is the enforcement, and also refuses when
// the balance does not cover the order.
func (c *Client) ApproveOrder(ctx context.Context, proposalID string) (*OrderApproval, error) {
	contract, err := c.requireContract("ApproveOrder", c.SwapContract, "SwapContract")
	if err != nil {
		return nil, err
	}
	proposal, err := c.GetOrderProposal(ctx, proposalID)
	if err != nil {
		return nil, err
	}
	if proposal == nil {
		return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf("%s is not an order proposal on this network.", proposalID)}
	}
	if proposal.Approved != "" {
		return nil, &Error{Code: ErrAlreadySettled, Message: fmt.Sprintf("Order proposal %s was already approved by %s.", proposalID, proposal.ApprovedBy)}
	}
	if proposal.Voided != "" {
		return nil, &Error{Code: ErrAlreadySettled, Message: fmt.Sprintf("Order proposal %s was voided by %s and cannot be approved.", proposalID, proposal.VoidedBy)}
	}
	if proposal.IsExpired {
		message := fmt.Sprintf("Order proposal %s can no longer be approved: the order itself has expired. Void it.", proposalID)
		if isInstantPast(proposal.ExpiresAt, time.Now()) {
			at := ""
			if proposal.ExpiresAt != "" {
				at = " at " + proposal.ExpiresAt
			}
			message = fmt.Sprintf("Order proposal %s can no longer be approved: its approval window ended%s. Void it, or raise it again.", proposalID, at)
		}
		return nil, &Error{Code: ErrExpired, Message: message}
	}
	_, ownWire, err := OnWirePublicKey(c.PublicKey)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	keys, err := c.ListLedgerKeys(ctx)
	if err != nil {
		return nil, err
	}
	own := findOwnKey(keys, ownWire)
	if !hasTreasuryAuthority(own) || own.IsExpired {
		reason := "is not attached to this identity at all"
		if own != nil {
			reason = fmt.Sprintf("has role '%s' at stake %d", own.Role, own.Stake)
			if own.IsExpired {
				reason += " and has expired"
			}
		}
		return nil, &Error{Code: ErrNotOwner, Message: fmt.Sprintf(
			"This key cannot approve order proposal %s: approving needs a live key with stake >= 80 that is not read-only or off-ledger, and this key %s.",
			proposalID, reason)}
	}
	if proposal.ProposedBy != "" && proposal.ProposedBy == keyHash("", ownWire) {
		return nil, &Error{Code: ErrTreasuryGated, Message: fmt.Sprintf(
			"Cannot verify your own proposal: %s was raised by this same key. Approve it with a different key.", proposalID)}
	}
	tx := al.NewObject().
		Set("$contract", contract).
		Set("$namespace", c.Namespace).
		Set("$entry", "approveOrder").
		Set("$i", al.NewObject().Set("maker", al.NewObject().Set("$stream", c.Identity))).
		// The terms are re-read by the contract from this stream; nothing
		// about them is sent.
		Set("$o", al.NewObject().Set("proposal", al.NewObject().Set("$stream", proposalID))).
		Set("$expire", c.expire())
	res, err := c.submitSigned(ctx, tx)
	if err != nil {
		return nil, err
	}
	return &OrderApproval{Proposal: proposalID, OrderHash: proposal.OrderHash, UMID: res.UMID}, nil
}

// VoidOrderProposal retires an unapproved order proposal (Varnir.Swap
// voidOrder). Open to the key that raised it, or any key with stake 80 or
// more that is not read-only or off-ledger; allowed after it expires. Moves
// nothing. An approved order is cancelled with CancelOrder instead. Returns
// the void's umid.
func (c *Client) VoidOrderProposal(ctx context.Context, proposalID string) (string, error) {
	contract, err := c.requireContract("VoidOrderProposal", c.SwapContract, "SwapContract")
	if err != nil {
		return "", err
	}
	proposal, err := c.GetOrderProposal(ctx, proposalID)
	if err != nil {
		return "", err
	}
	if proposal == nil {
		return "", &Error{Code: ErrNotFound, Message: fmt.Sprintf("%s is not an order proposal on this network.", proposalID)}
	}
	if proposal.Approved != "" {
		return "", &Error{Code: ErrAlreadySettled, Message: fmt.Sprintf(
			"Order proposal %s was already approved. Cancel the order with CancelOrder(%q) instead.", proposalID, proposal.OrderHash)}
	}
	if proposal.Voided != "" {
		return "", &Error{Code: ErrAlreadySettled, Message: fmt.Sprintf("Order proposal %s was already voided by %s.", proposalID, proposal.VoidedBy)}
	}
	_, ownWire, err := OnWirePublicKey(c.PublicKey)
	if err != nil {
		return "", &Error{Code: ErrValidation, Message: err.Error()}
	}
	isProposer := proposal.ProposedBy != "" && proposal.ProposedBy == keyHash("", ownWire)
	keys, err := c.ListLedgerKeys(ctx)
	if err != nil {
		return "", err
	}
	own := findOwnKey(keys, ownWire)
	readOrOffledger := own != nil && (own.Role == RoleReadonly || own.Role == RoleOffledger)
	if readOrOffledger || (!isProposer && !hasTreasuryAuthority(own)) {
		reason := "is not attached to this identity at all"
		if own != nil {
			reason = fmt.Sprintf("has role '%s' at stake %d", own.Role, own.Stake)
		}
		return "", &Error{Code: ErrNotOwner, Message: fmt.Sprintf(
			"This key cannot void order proposal %s: voiding needs the key that raised it or a key with stake >= 80, never a read-only or off-ledger key, and this key %s.",
			proposalID, reason)}
	}
	tx := al.NewObject().
		Set("$contract", contract).
		Set("$namespace", c.Namespace).
		Set("$entry", "voidOrder").
		Set("$i", al.NewObject().Set("maker", al.NewObject().Set("$stream", c.Identity))).
		Set("$o", al.NewObject().Set("proposal", al.NewObject().Set("$stream", proposalID))).
		Set("$expire", c.expire())
	res, err := c.submitSigned(ctx, tx)
	if err != nil {
		return "", err
	}
	return res.UMID, nil
}

// ReleaseOrderHold returns an approved order's hold to its owner's balance
// (Varnir.Swap release), once the order can no longer settle: closed,
// expired, its proposing key gone, or moved by social recovery.
// Permissionless - this client only submits it, and the contract credits
// nobody but owner (this identity when owner is empty). The gateways sweep
// these themselves; this is for not waiting on them.
func (c *Client) ReleaseOrderHold(ctx context.Context, orderHash, owner string) (string, error) {
	contract, err := c.requireContract("ReleaseOrderHold", c.SwapContract, "SwapContract")
	if err != nil {
		return "", err
	}
	if owner == "" {
		owner = c.Identity
	}
	tx := al.NewObject().
		Set("$contract", contract).
		Set("$namespace", c.Namespace).
		Set("$entry", "release").
		Set("$i", al.NewObject().Set("submitter", al.NewObject().Set("$stream", c.Identity))).
		Set("$o", al.NewObject().Set("owner", al.NewObject().Set("$stream", owner).Set("orderHash", orderHash))).
		Set("$expire", c.expire())
	res, err := c.submitSigned(ctx, tx)
	if err != nil {
		return "", err
	}
	return res.UMID, nil
}
