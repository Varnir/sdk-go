package varnir

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// agreedStream is one stream read from the ledger nodes: the agreed document,
// or nil with why.
type agreedStream struct {
	doc map[string]any
	why string
}

// readStreamsFromNodes is ReadStreamsFromNodes; a variable only so the shared
// vectors can give a read the outcome they name (pay-invoice-mb.json
// `confirms`). Not public API.
var readStreamsFromNodes = ReadStreamsFromNodes

// readAgreedStreams reads ids straight from the ledger nodes with
// NodeReadQuorum (1 = one node, more = that many agreeing; noderead.go): per id, the agreed document, or nil
// with why (not found on a quorum, or no quorum). Only when
// NodeReadGatewayFallback is set is a stream that reached no quorum read
// through the gateways instead.
func (c *Client) readAgreedStreams(ctx context.Context, ids []string) (map[string]agreedStream, error) {
	return c.readAgreedStreamsWith(ctx, ids, c.NodeReadQuorum, c.NodeReadGatewayFallback)
}

// readAgreedStreamsWith is readAgreedStreams with the quorum and the gateway
// fallback chosen for this one read.
func (c *Client) readAgreedStreamsWith(ctx context.Context, ids []string, quorum int, fallback bool) (map[string]agreedStream, error) {
	reads, err := readStreamsFromNodes(ctx, c.Transport.HTTP, c.LedgerNodes, ids, quorum, c.NodeReadTimeout)
	if err != nil {
		return nil, err
	}
	out := make(map[string]agreedStream, len(ids))
	for _, id := range ids {
		r := reads[id]
		switch {
		case r.OK && r.Doc != nil:
			out[id] = agreedStream{doc: r.Doc}
		case r.OK:
			why := "not found on the ledger node read"
			if quorum > 1 {
				why = fmt.Sprintf("not found on %d agreeing nodes", quorum)
			}
			out[id] = agreedStream{why: why}
		case fallback:
			out[id] = agreedStream{
				doc: c.readStreamDoc(ctx, id),
				why: r.Reason + "; the gateway fallback found nothing either",
			}
		default:
			out[id] = agreedStream{why: r.Reason}
		}
	}
	return out, nil
}

// readStreamDoc is one stream's document off the gateways, or nil for a
// not-found or error body (or any failure: it only backs a fallback).
func (c *Client) readStreamDoc(ctx context.Context, id string) map[string]any {
	var doc map[string]any
	if err := c.readStream(ctx, id, &doc); err != nil || doc == nil {
		return nil
	}
	if jsTruthy(doc["notFound"]) || jsTruthy(doc["error"]) {
		return nil
	}
	return doc
}

// buildTenantTagged reads the tenant master, a sub-tenant's parent and this
// identity's own stream (for its tm record) from the ledger nodes, then
// builds the tagged transfer with BuildMembershipTransfer, which refuses early
// with a TENANT_* code. No gateway is asked unless NodeReadGatewayFallback.
// ownTenancy is what ownTenancyDocs read: the tenancy this identity's own
// record makes it a member of, and the documents the tag is built from.
type ownTenancy struct {
	tenantID              string
	master, parent, state map[string]any
	tmKey                 string
	// retryOf is the refusal that started the one tagged rebuild after a
	// stale switch-off memory: returned as is, with no second send, when the
	// rebuild cannot be made.
	retryOf error
}

// ownTenancyDocs is TransferOnLedger with no Tenant: the tenancy this
// identity's own membership record names, when IdentityTenancy says the ledger
// counts it a member of a live tenancy; else nil (untagged). Own stream
// unreadable or absent, or no LedgerNodes: nil (the ledger decides). The
// tenancy unreadable: ErrTenantReadFailed. remembered is true when it is nil
// only because a switch-off refusal is remembered for this record. useMemory
// false skips that memory: a capped transfer (its form names the tenancy id,
// which the ledger accepts with the switch off too) and QuoteTenantFee. A
// withdrawal always uses it: even capped it names no id. kind ("transfer",
// "withdrawal" or "send") is only for the ErrTenantReadFailed message.
func (c *Client) ownTenancyDocs(ctx context.Context, useMemory bool, kind string) (own *ownTenancy, remembered bool, err error) {
	if len(c.LedgerNodes) == 0 {
		return nil, false, nil
	}
	read, err := c.readAgreedStreams(ctx, []string{c.Identity})
	if err != nil {
		return nil, false, nil
	}
	state := read[c.Identity].doc
	tenantID := MembershipTenancyID(state)
	if tenantID == "" {
		return nil, false, nil
	}
	// A switch-off refusal remembered for this same membership record: send
	// untagged without reading the tenancy (in memory, per client).
	tmKey, _ := CanonicalJSONSorted(state["tm"])
	if useMemory && c.tagFreeOffActive(tmKey) {
		return nil, true, nil
	}
	readOrNil := func(id, what string) (map[string]any, error) {
		r, err := c.readAgreedStreams(ctx, []string{id})
		if err != nil {
			return nil, err
		}
		if r[id].doc != nil {
			return r[id].doc, nil
		}
		if strings.HasPrefix(r[id].why, "not found") {
			return nil, nil
		}
		return nil, &Error{Code: ErrTenantReadFailed, Retryable: true, Message: fmt.Sprintf(
			"Could not read %s %s from the ledger nodes (%s), so whether this %s carries its tenancy fee is unknown. Nothing was signed. Retry shortly.", what, id, r[id].why, kind)}
	}
	master, err := readOrNil(tenantID, "this identity's tenancy")
	if err != nil {
		return nil, false, err
	}
	var parent map[string]any
	if parentID, isSub := master["parentId"].(string); isSub && parentID != "" {
		if parent, err = readOrNil(parentID, "this identity's tenancy's parent"); err != nil {
			return nil, false, err
		}
	}
	if IdentityTenancy(c.Identity, state, master, parent) == "" {
		return nil, false, nil
	}
	return &ownTenancy{tenantID: tenantID, master: master, parent: parent, state: state, tmKey: tmKey}, false, nil
}

// tagFreeOffMemory is how long a switch-off refusal of a self-added tenancy
// tag is remembered (in memory, per client, never persisted).
const tagFreeOffMemory = 5 * time.Minute

// tagFreeOffActive says whether a switch-off refusal is remembered for this
// membership record (tmKey); a changed record or an expired one clears it.
func (c *Client) tagFreeOffActive(tmKey string) bool {
	c.tagFreeOffMu.Lock()
	defer c.tagFreeOffMu.Unlock()
	if c.tagFreeOffTm == "" {
		return false
	}
	if time.Now().Before(c.tagFreeOffUntil) && c.tagFreeOffTm == tmKey {
		return true
	}
	c.tagFreeOffTm = ""
	return false
}

// forgetTagFreeOff ends a remembered switch-off refusal (the switch is on).
func (c *Client) forgetTagFreeOff() {
	c.tagFreeOffMu.Lock()
	defer c.tagFreeOffMu.Unlock()
	c.tagFreeOffTm = ""
}

// rememberTagFreeOff records a switch-off refusal for this membership record.
func (c *Client) rememberTagFreeOff(tmKey string) {
	c.tagFreeOffMu.Lock()
	defer c.tagFreeOffMu.Unlock()
	c.tagFreeOffUntil = time.Now().Add(tagFreeOffMemory)
	c.tagFreeOffTm = tmKey
}

// buildOwnWithdrawal is sendOnL1's member-paid withdrawal (W2) for the
// tenancy this identity's own record names: built nil to send the plain
// withdrawal (not a member the ledger counts; a remembered switch-off refusal
// for the same record, remembered true; or a tenancy whose config the builder
// cannot use: the ledger decides). The memory applies with a cap too (the
// capped form names no id either). The caller's own amount or cap, malformed
// or below the quote, is refused: nothing signed. tmKey is the membership
// record a switch-off refusal is remembered for.
func (c *Client) buildOwnWithdrawal(ctx context.Context, tx *al.Object, amountRaw, maxFee string) (built *MemberWithdrawal, tmKey string, remembered bool, err error) {
	own, remembered, err := c.ownTenancyDocs(ctx, true, "withdrawal")
	if err != nil || own == nil {
		return nil, "", remembered, err
	}
	built, err = BuildMemberWithdrawal(MemberWithdrawalInput{
		Tx: tx, From: c.Identity, Amount: amountRaw, TenantID: own.tenantID,
		Master: own.master, Parent: own.parent, SenderState: own.state, MaxFee: maxFee,
	})
	if err != nil {
		var ve *Error
		if errors.As(err, &ve) && (strings.HasPrefix(ve.Message, "amount must") ||
			strings.HasPrefix(ve.Message, "MaxTenantFee must") ||
			strings.HasPrefix(ve.Message, "This identity's tenancy now charges")) {
			return nil, "", false, err
		}
		return nil, own.tmKey, false, nil
	}
	return built, own.tmKey, false, nil
}

// TenantFeeQuote is the tenancy fee a member's send pays, per route, as
// QuoteTenantFee returns it. Amounts are raw, in the smallest unit of the
// asset sent.
type TenantFeeQuote struct {
	// TenantID is the tenancy the sender's own membership record names (tm.m).
	TenantID string
	// ShardID is the sender's one valid shard of it.
	ShardID string
	// Transfer is the fee on a send that settles on the ledger (and an
	// invoice payment); Withdrawal the fee on an L1 withdrawal (W2).
	Transfer, Withdrawal MemberFee
}

// QuoteTenantFee is the tenancy fee a send of amountRaw (smallest unit of the
// asset sent) from this identity would carry, for the review a wallet shows
// before signing, or nil when this identity sends as the hub (no membership
// record, a record without m, revoked, a stopped or `live` tenancy:
// IdentityTenancy, the rule Send tags by). Priced with the functions the send
// is built with (QuoteMemberFee) from the master's current fee config:
// Transfer for a send that settles on the ledger, Withdrawal for an L1
// withdrawal. Pass the one shown as SendOptions.MaxTenantFee, so a fee that
// rose in between is refused before signing.
//
// Reads only (this identity's stream, its tenancy and a sub-tenancy's parent,
// from the ledger nodes, ignoring the switch-off memory) and signs nothing.
// ErrTenantReadFailed when the tenancy cannot be read; ErrValidation for an
// amount that is not a whole-number string or a fee config the quote cannot
// use.
func (c *Client) QuoteTenantFee(ctx context.Context, amountRaw string) (*TenantFeeQuote, error) {
	if !reDigits.MatchString(amountRaw) {
		return nil, refuse("amountRaw must be a whole-number string in the smallest unit of the asset sent.")
	}
	own, _, err := c.ownTenancyDocs(ctx, false, "send")
	if err != nil || own == nil {
		return nil, err
	}
	cannot := func(err error) error {
		return refuse("This identity's tenancy fee cannot be quoted: " + err.Error())
	}
	index, err := shardIndexFor(c.Identity, own.master["feeConfig"])
	if err != nil {
		return nil, cannot(err)
	}
	transfer, err := QuoteMemberFee(own.master, own.parent, "transfer", amountRaw)
	if err != nil {
		return nil, cannot(err)
	}
	withdrawal, err := QuoteMemberFee(own.master, own.parent, "withdrawal", amountRaw)
	if err != nil {
		return nil, cannot(err)
	}
	return &TenantFeeQuote{
		TenantID: own.tenantID, ShardID: shardStreamID(own.tenantID, index),
		Transfer: transfer, Withdrawal: withdrawal,
	}, nil
}

func (c *Client) buildTenantTagged(ctx context.Context, to, network, tokenKey, amountRaw string, options LedgerTransferOptions, own *ownTenancy) (*MembershipTransfer, error) {
	if own != nil {
		return c.buildTaggedFrom(to, network, tokenKey, amountRaw, options, own.tenantID, own.master, own.parent, own.state)
	}
	tenantID := options.Tenant.ID
	if !reHex64.MatchString(tenantID) {
		return nil, refuse("tenant.id must be the 64-character hex id of the tenant master this identity joined.")
	}
	if len(c.LedgerNodes) == 0 {
		return nil, refuse("A tenant-tagged TransferOnLedger reads the tenant straight from the ledger nodes and submits to them: pass Options.LedgerNodes (the public node URLs, in node order).")
	}

	first, err := c.readAgreedStreams(ctx, []string{tenantID, c.Identity})
	if err != nil {
		return nil, err
	}
	master, senderState := first[tenantID], first[c.Identity]
	// An empty read is not found OR nodes that did not agree: neither proves
	// "not a member".
	if master.doc == nil {
		return nil, &Error{Code: ErrTenantReadFailed, Retryable: true, Message: fmt.Sprintf(
			"Could not read the tenant master %s from the ledger nodes (%s). Check the id, or retry.", tenantID, master.why)}
	}
	if senderState.doc == nil {
		return nil, &Error{Code: ErrTenantReadFailed, Retryable: true, Message: fmt.Sprintf(
			"Could not read this identity's own stream (%s) from the ledger nodes (%s), so its membership is unknown. Retry shortly.", c.Identity, senderState.why)}
	}
	var parent map[string]any
	if parentID, isSub := master.doc["parentId"].(string); isSub {
		read, err := c.readAgreedStreams(ctx, []string{parentID})
		if err != nil {
			return nil, err
		}
		if read[parentID].doc == nil {
			return nil, &Error{Code: ErrTenantReadFailed, Retryable: true, Message: fmt.Sprintf(
				"Could not read the sub-tenant's parent master %s from the ledger nodes (%s). Retry shortly.", parentID, read[parentID].why)}
		}
		parent = read[parentID].doc
	}
	return c.buildTaggedFrom(to, network, tokenKey, amountRaw, options, tenantID, master.doc, parent, senderState.doc)
}

// buildTaggedFrom builds the tagged transfer from documents already read.
func (c *Client) buildTaggedFrom(to, network, tokenKey, amountRaw string, options LedgerTransferOptions, tenantID string, master, parent, senderState map[string]any) (*MembershipTransfer, error) {
	contract := c.TransferContract // already checked non-empty by the caller
	ownerExtra := al.NewObject()
	if options.ToAddress != "" {
		ownerExtra.Set("toAddress", options.ToAddress)
	}
	if options.Ref != "" {
		ownerExtra.Set("ref", options.Ref)
	}
	if options.Repeat {
		ownerExtra.Set("repeat", true)
	}
	var toExtra *al.Object
	if options.Wallet != "" {
		toExtra = al.NewObject().Set("wallet", options.Wallet)
	}
	return BuildMembershipTransfer(MembershipTransferInput{
		CryptoTransferID: contract,
		Namespace:        c.Namespace,
		From:             c.Identity,
		To:               to,
		Network:          network,
		Token:            tokenKey,
		Amount:           amountRaw,
		TenantID:         tenantID,
		Master:           master,
		Parent:           parent,
		SenderState:      senderState,
		Expire:           time.Now().Add(c.ExpireAfter).UnixMilli(),
		OwnerExtra:       ownerExtra,
		ToExtra:          toExtra,
	})
}

// transferTenantTagged is TransferOnLedger with a Tenant: build, check the
// balance covers amount + fee, sign with this identity's key only, and submit
// through the tenant family's entry node.
func (c *Client) transferTenantTagged(ctx context.Context, to, network, tokenKey, raw string, options LedgerTransferOptions, own *ownTenancy) (*SendResult, error) {
	plain := func() *al.Object {
		return TransferOnLedger(TransferArgs{
			Identity: c.Identity, To: to, Network: network, Token: tokenKey,
			Amount: raw, Contract: contractRef(c.TransferContract), Namespace: c.Namespace, Expire: c.expire(),
			Wallet: options.Wallet, ToAddress: options.ToAddress,
			Ref: options.Ref, Repeat: options.Repeat,
		})
	}
	tagged, err := c.buildTenantTagged(ctx, to, network, tokenKey, raw, options, own)
	if err != nil {
		// A tenancy the ledger counts this identity a member of but whose config
		// the builder cannot use is sent untagged (the ledger decides).
		var built *Error
		if own == nil || !errors.As(err, &built) {
			return nil, err
		}
		if own.retryOf != nil {
			return nil, own.retryOf
		}
		if err := c.assertWithinAvailable(ctx, network, tokenKey, raw, "TransferOnLedger"); err != nil {
			return nil, err
		}
		return c.submitTransfer(ctx, plain(), "l2")
	}
	// A tag this SDK added on its own carries the caller's cap as maxFee
	// (optional, highly recommended; below the quote refused here), or with no
	// cap the tag-free form: no bound filled in, the ledger refuses a fee above 3% of the amount
	// (FeeBoundShape). A named tenancy keeps the gateway shape unless capped.
	if own != nil || options.MaxTenantFee != "" {
		shaped, err := FeeBoundShape(tagged.Tx, tagged.Quote.Fee, options.MaxTenantFee)
		if err != nil {
			return nil, err
		}
		tagged.Tx = shaped
	}
	// Advisory phantom-order guard: a tagged transfer also debits the tenant
	// fee, in the same asset, so it is checked against amount + fee.
	if err := c.assertWithinAvailable(ctx, network, tokenKey, bigSum(raw, tagged.Quote.Fee), "TransferOnLedger"); err != nil {
		return nil, err
	}
	// A tagged transfer writes the tenant's shard: it enters at the tenant
	// family's node, as the tenant gateway and the minigates send every
	// tenant write (entrynode.go), so it does not race their writes.
	label := TenantEntryLabel(tagged.EntryLabel)
	result, err := c.submitTransferVia(ctx, tagged.Tx, "l2", func(ctx context.Context, env *al.Object) (*SubmitResult, error) {
		return c.Transport.SubmitToStreamNode(ctx, c.LedgerNodes, label, env)
	})
	if err != nil {
		// A tag this SDK added on its own (own), refused only because tag-free
		// fees are off: the same transfer untagged, once.
		var rej *Error
		if own == nil || !errors.As(err, &rej) || rej.AfterTransportFailure || !IsSwitchOffTagRefusal(rej.Message) {
			return nil, err
		}
		result, second := c.submitTransfer(ctx, plain(), "l2")
		var rej2 *Error
		if second != nil && errors.As(second, &rej2) && nameItsShard.MatchString(rej2.Message) {
			return nil, err
		}
		if second == nil {
			// The switch is off: skip self-tagging for a while.
			c.rememberTagFreeOff(own.tmKey)
		}
		return result, second
	}
	result.Tenant = &TenantTransfer{ShardID: tagged.ShardID, Quote: tagged.Quote}
	return result, nil
}

func bigSum(a, b string) string {
	x, _ := new(big.Int).SetString(a, 10)
	y, _ := new(big.Int).SetString(b, 10)
	return new(big.Int).Add(x, y).String()
}
