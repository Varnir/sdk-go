package varnir

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Settlement chooses where Client.Send moves money. The zero value is
// SettlementAuto, so a caller that never mentions it gets today's smartest
// default rather than an unset/invalid mode.
type Settlement int

const (
	// SettlementAuto (the zero value, and the default) settles on the ledger
	// (no L1 gas) when `to` is a Varnir identity, or an address of a Varnir
	// wallet whose owner can still be credited; otherwise falls back to the
	// L1 path. A lookup outage, or a wallet whose owner was recovered to a
	// successor identity, also falls back here - SettlementAuto never blocks
	// a payment on the ledger route not being available.
	SettlementAuto Settlement = iota
	// SettlementL1 always withdraws over the chain, exactly as Send always
	// did before Settlement existed. The address lookup is never even
	// attempted.
	SettlementL1
	// SettlementLedger only ever settles on the ledger; refuses (VALIDATION,
	// nothing sent) rather than falling back to L1, including on a lookup
	// failure or a recovered-identity refusal.
	SettlementLedger
)

var identityIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IsIdentityID reports whether value is a Varnir identity id - exactly 64
// lowercase hex characters, no 0x - as opposed to an L1 address. Send uses
// this to decide whether `to` names an identity directly (settle on the
// ledger, no lookup needed) or might instead be an address of a Varnir
// wallet (needs a GET /wallets/by-address/... lookup to find out).
func IsIdentityID(value string) bool {
	return identityIDPattern.MatchString(value)
}

// isNotFoundLookup reports whether error is GetChecked reporting an HTTP 404
// - "not a Varnir address" for Send's routing lookup, as opposed to any
// other failure (a genuine outage, a timeout, a 5xx). See GatewayHTTPError.
func isNotFoundLookup(err error) bool {
	var httpErr *GatewayHTTPError
	return errors.As(err, &httpErr) && httpErr.Status == 404
}

// isRecoveredIdentityRefusal reports whether the ledger refused a ledger
// credit because the wallet's owner was recovered to a successor identity
// (Varnir.Recovery). Matched by substring, exactly as the reference does,
// against the underlying rejection message when there is one.
func isRecoveredIdentityRefusal(err error) bool {
	var ve *Error
	if errors.As(err, &ve) {
		return strings.Contains(ve.Message, "Identity recovered")
	}
	return strings.Contains(err.Error(), "Identity recovered")
}

// SendResult is what a transfer actually did.
//
// A SEND CAN SUCCEED WITHOUT MOVING MONEY. Over the signing key's co-sign
// threshold the ledger records a proposal instead of executing, and nothing is
// thrown either way. Treating "no error" as "money moved" reports a payment
// that has not happened - so this type makes the caller look.
type SendResult struct {
	UMID string
	// Settled is true only when the money actually moved.
	Settled bool
	// Held is true when the transfer is waiting for a co-signature. NO MONEY
	// HAS MOVED and it never will until a different key confirms it.
	Held bool
	// ProposalID identifies the held proposal, when Held.
	ProposalID string
	// SettledOn is which path Send actually took: "ledger" when the
	// recipient was a Varnir identity or an address of a Varnir wallet
	// (moved by TransferOnLedger, no L1 gas), "l1" when it went out over the
	// chain (the L1 withdrawal path). Set on every Send() result path.
	// Empty for TransferOnLedger called directly - see its own doc comment.
	SettledOn string
	// Speed is the payout speed this L1 withdrawal asked for:
	// SendOptions.Speed, or PayoutSpeedEconomy when the caller left it empty.
	// Set only on an L1 withdrawal that actually went out - empty on a ledger
	// settlement (which has no payout to speed up) and on a Held result
	// (nothing went out; the speed is not carried into the proposal, and
	// ConfirmTransfer does not record one).
	//
	// Not acted on yet: every withdrawal goes out immediately and is charged
	// at the Standard rate whatever this says. See SendOptions.Speed.
	Speed PayoutSpeed
	// SpeedRecorded says whether Varnir's API stored the speed choice. It is
	// set (non-nil) only when the caller passed SendOptions.Speed explicitly -
	// an omitted speed is the default and is not sent anywhere. true when the
	// API answered 2xx, including "already recorded" (the first choice for a
	// umid wins). false when it could not be recorded: the API was
	// unreachable or refused it, the client has no ApiBaseUrl, or this
	// client's key is not the identity's own onboarding key (the route only
	// accepts that key).
	//
	// false NEVER means the send failed. The money already moved; only the
	// record of a preference nothing charges on yet is missing.
	SpeedRecorded *bool
	// Tenant is set when the send named this identity's tenancy shard: a
	// tenant-tagged ledger transfer, or a member-paid L1 withdrawal (W2: the
	// tenancy's `withdrawal` fee goes to the shard), held proposals included.
	// Nil when it went untagged.
	Tenant *TenantTransfer
	// Hold is set when the new-recipient protection holds this payment for
	// 24 hours (the first payment to this recipient). The sender is debited
	// but NOTHING HAS GONE OUT: Settled is false. The owner can cancel it
	// (CancelHeldTransfer) or release it now with the emailed code
	// (SpeedUpTransfer); WaitForTransfer refuses it with WITHDRAWAL_HELD
	// rather than poll for a day. An L1 withdrawal's Speed still applies once
	// the hold ends.
	Hold *TransferHold
}

// LedgerTransferOptions narrows TransferOnLedger for an address-routed send.
// Fields are optional and independent - see TransferArgs for the exact field
// placement each writes.
type LedgerTransferOptions struct {
	// Wallet is the recipient's own WALLET stream id, when toIdentity was
	// resolved from an L1 address rather than named directly - written as
	// $o.to.wallet. Omit when toIdentity is the identity itself.
	Wallet string
	// ToAddress is the L1 address this transfer stands in for, when it was
	// raised on behalf of an address-routed Send - written as
	// $i.owner.toAddress. Recorded for audit/display only.
	ToAddress string
	// Ref distinguishes an otherwise-identical payment for the
	// repeat-payment guard's fingerprint - two transfers that differ only in
	// Ref are not a repeat. Any key may set it; outside 1-256 characters it
	// returns ErrValidation before any request is made.
	Ref string
	// Repeat deliberately resends an identical payment made in the last 10
	// minutes. Only the stake-100 owner key may set it, else the ledger
	// refuses with ErrNotOwner ("Repeat override needs the owner key").
	Repeat bool
	// Tenant tags this transfer for a tenant this identity is a MEMBER of,
	// in the tenant's `membership` signing mode (sub-tenancy spec 4.5). The
	// SDK reads the tenant master (and a sub-tenant's parent) and this
	// identity's own membership record straight from Options.LedgerNodes
	// (POST /a/stream, accepted only when NodeReadQuorum nodes agree, no
	// gateway involved), refuses early with a TENANT_* code if the
	// membership is unusable, then builds the tagged transfer exactly as the
	// tenant gateway's /v1/prepare would (the quoted fee as maxFee, the shard
	// as an unsigned $o.tenant) and submits it to the ledger nodes itself,
	// entering at the tenant family's node. No tenant-gateway signature.
	//
	// The tenant fee is charged ON TOP of the amount, in the same asset;
	// SendResult.Tenant says how much. Needs Options.LedgerNodes.
	//
	// Errors, all before anything is signed: ErrTenantNotMember (no record or
	// revoked; no membership lease), ErrTenantNeedsGateway (a `live` tenant),
	// ErrTenantReadFailed (a read that did not reach a quorum - NOT a verdict
	// on membership; retry), ErrNotFound, ErrContractRejected (suspended) and
	// ErrValidation.
	//
	// NIL (the usual case, and every Send): the SDK reads this identity's own
	// stream and, when its membership record names a tenancy (tm.m) that is
	// live, not stopped, in `membership` signing and still counts it a member
	// (IdentityTenancy, the ledger's rule), tags the transfer for it exactly as
	// above, except that with no MaxTenantFee it sends the tag-free form (the
	// shard, {version}, no id, no bound). Anyone else sends untagged, as
	// before. A self-added tag the ledger
	// refuses only because tag-free fees are off (IsSwitchOffTagRefusal) is
	// sent once more untagged. Own stream unreadable, or no LedgerNodes:
	// untagged; tenancy unreadable: ErrTenantReadFailed.
	Tenant *TenantRef
	// MaxTenantFee (OPTIONAL, HIGHLY RECOMMENDED) is the most tenancy fee
	// this transfer may carry, in the asset's smallest unit: pass the fee the
	// user was shown. A tagged transfer signs it as its fee bound (maxFee); one
	// below the quoted fee is refused before signing (ErrValidation). The
	// ledger: no cap, the send processes (refused if the fee is above 3% of the amount, and refused right after a fee rise until a cap is signed); fee <=
	// cap, it processes; fee > cap, it fails. With no cap a self-added tag is
	// sent in the tag-free form (no id, no bound filled in).
	MaxTenantFee string
}

// TenantRef names the tenant a transfer is tagged for.
type TenantRef struct {
	// ID is the tenant's (or sub-tenant's) master stream id: 64 lower-case
	// hex, the one the identity joined.
	ID string
}

// TenantTransfer is what a tenant-tagged transfer was built as.
type TenantTransfer struct {
	// ShardID is the tenant shard stream the transfer wrote its fee to.
	ShardID string
	// Quote is the fee signed as maxFee, and amount + fee as Total.
	Quote TenantQuote
}

// SendOptions configures an optional call to Send beyond chain/to/amount/
// token. The zero value is today's default: SettlementAuto, no ref, no
// repeat, no explicit payout speed.
type SendOptions struct {
	Settlement Settlement
	// Ref and Repeat are the repeat-payment guard's fields - see
	// LedgerTransferOptions for exactly what each does.
	Ref    string
	Repeat bool
	// MaxTenantFee is the most tenancy fee a member agreed to (smallest unit;
	// optional, HIGHLY RECOMMENDED), signed as the fee bound. On the ledger
	// route see LedgerTransferOptions.MaxTenantFee. An L1 withdrawal by a
	// member names its shard too (W2, member-paid), and the cap bounds the
	// tenancy's `withdrawal` fee, which differs from its `transfer` fee:
	// quote both with QuoteTenantFee and pass the one for the route the send
	// takes (pin Settlement), or the larger when the route is not known. A
	// cap below the fee quoted at build time is refused before signing
	// (ErrValidation) on either route. Plain Send has no cap.
	MaxTenantFee string
	// Speed is how quickly an L1 withdrawal should go out. Applies only to
	// L1 withdrawals; a send that settles on the ledger ignores it.
	//
	//   - PayoutSpeedEconomy  out within 24 hours. The default when empty.
	//   - PayoutSpeedStandard out within an hour.
	//   - PayoutSpeedInstant  out straight away, on its own.
	//
	// Payout speeds are not built on the network yet: every withdrawal still
	// goes out immediately and is charged at the Standard rate. The choice is
	// recorded for when batching ships - see SendResult.Speed and
	// SendResult.SpeedRecorded for what the result says about it.
	//
	// Not part of the signed transaction: it never changes the $tx, the umid
	// or the repeat-payment fingerprint. An explicit speed is recorded with
	// Varnir's API in a separate request after the withdrawal is accepted.
	//
	// Empty means omitted. Any other value not in PayoutSpeeds() returns
	// ErrValidation before anything is sent, whichever route the send would
	// have taken.
	Speed PayoutSpeed
}

// PayoutSpeed is how quickly an L1 withdrawal asks to go out. See
// SendOptions.Speed.
type PayoutSpeed string

// The payout speeds an L1 withdrawal can ask for.
const (
	// PayoutSpeedEconomy: out within 24 hours. The default.
	PayoutSpeedEconomy PayoutSpeed = "economy"
	// PayoutSpeedStandard: out within an hour.
	PayoutSpeedStandard PayoutSpeed = "standard"
	// PayoutSpeedInstant: out straight away, on its own.
	PayoutSpeedInstant PayoutSpeed = "instant"
)

// PayoutSpeeds lists every PayoutSpeed, in the order a picker should show
// them (slowest and cheapest first). A fresh slice each call, so a caller
// cannot change the set this package validates against.
func PayoutSpeeds() []PayoutSpeed {
	return []PayoutSpeed{PayoutSpeedEconomy, PayoutSpeedStandard, PayoutSpeedInstant}
}

// defaultPayoutSpeed is what an L1 withdrawal gets when SendOptions.Speed is
// empty.
const defaultPayoutSpeed = PayoutSpeedEconomy

// validatePayoutSpeed refuses, before any request, a speed that is neither
// empty (omitted) nor one of PayoutSpeeds().
func validatePayoutSpeed(speed PayoutSpeed) error {
	if speed == "" {
		return nil
	}
	names := make([]string, 0, 3)
	for _, known := range PayoutSpeeds() {
		if speed == known {
			return nil
		}
		names = append(names, string(known))
	}
	return &Error{
		Code:    ErrValidation,
		Message: fmt.Sprintf("Send: speed must be one of: %s (got %q). Nothing was sent.", strings.Join(names, ", "), string(speed)),
	}
}

// validateRef fails fast, before any request, on a ref outside 1-256
// characters. An empty ref means omitted, so it is not validated.
func validateRef(ref, method string) error {
	if ref == "" {
		return nil
	}
	if len(ref) > 256 {
		return &Error{Code: ErrValidation, Message: fmt.Sprintf("%s: ref must be 1-256 characters", method)}
	}
	return nil
}

// Send sends amount to `to`, choosing where it settles per settlement
// (default SettlementAuto, i.e. the zero value - omit it entirely for
// today's smartest default):
//
//   - to is a Varnir identity (IsIdentityID): always settles on the ledger
//     via TransferOnLedger - no lookup needed, no L1 gas.
//   - to is an L1 address: SettlementAuto/SettlementLedger look it up first
//     with GET /wallets/by-address/<ledgerCode>/<to>. If it names a Varnir
//     wallet with a live owner, the transfer settles on the ledger the same
//     way, carrying wallet/toAddress so the contract can confirm the
//     wallet's owner still matches before crediting it. If the lookup finds
//     nothing (404), the wallet has no owner (an unassigned pool wallet), or
//     SettlementL1 was passed (skipping the lookup entirely), it falls back
//     to the pre-existing L1 withdrawal path. A lookup failure that is NOT a
//     404 (an outage, a timeout) also falls back under SettlementAuto - a
//     lookup being unavailable should never block a payment - but is
//     rethrown under SettlementLedger, which never silently downgrades to
//     L1.
//   - The wallet's owner having been recovered to a successor identity
//     (Varnir.Recovery) refuses the ledger credit outright. SettlementAuto
//     falls back to L1 for this case too - the deposit lands there and is
//     later swept to the new identity - while SettlementLedger rethrows.
//   - SettlementLedger with no ledger route available throws a *Error
//     (ErrValidation) and sends nothing.
//
// Every result carries SettledOn so a caller can tell which path was
// actually taken. See sendOnL1's own doc comment for everything about the L1
// path itself (presign, native vs token, the co-sign/treasury proposal case)
// - none of that changed, it just moved there.
//
// This is the original, back-compat signature - unchanged since before the
// repeat-payment guard. A caller that also needs Ref/Repeat uses
// SendWithOptions instead; both route through the same internal
// implementation.
func (c *Client) Send(ctx context.Context, chain, to, amount, token string, settlement ...Settlement) (*SendResult, error) {
	var mode Settlement
	if len(settlement) > 0 {
		mode = settlement[0]
	}
	return c.sendWithOptions(ctx, chain, to, amount, token, SendOptions{Settlement: mode})
}

// SendWithOptions is Send with the repeat-payment guard's Ref/Repeat also
// available, via SendOptions. Exists as a separate method, rather than a
// variadic on Send itself, because Go permits only one variadic parameter
// and Send's already carries Settlement.
func (c *Client) SendWithOptions(ctx context.Context, chain, to, amount, token string, opts SendOptions) (*SendResult, error) {
	return c.sendWithOptions(ctx, chain, to, amount, token, opts)
}

// sendWithOptions is Send and SendWithOptions's shared implementation.
func (c *Client) sendWithOptions(ctx context.Context, chain, to, amount, token string, options SendOptions) (*SendResult, error) {
	// Checked before anything - including the address lookup - goes out.
	if err := validatePayoutSpeed(options.Speed); err != nil {
		return nil, err
	}
	if err := validateRef(options.Ref, "Send"); err != nil {
		return nil, err
	}
	mode := options.Settlement
	// The destination must be a well-formed address for THIS network before the
	// by-address lookup, the ledger or a signature sees it (core contract
	// 5.2). An identity id is a ledger target, not an L1 address, unless the
	// caller pinned SettlementL1.
	if mode == SettlementL1 || !IsIdentityID(to) {
		if err := validateL1Address(chain, to); err != nil {
			return nil, err
		}
	}
	if mode == SettlementL1 {
		return c.sendOnL1(ctx, chain, to, amount, token, options.Ref, options.Repeat, options.Speed, options.MaxTenantFee, nil)
	}

	cfg, ok := ChainConfig(chain)
	if !ok {
		return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("unknown chain %q", chain)}
	}

	if IsIdentityID(to) {
		moved, err := c.TransferOnLedger(ctx, chain, to, amount, token, LedgerTransferOptions{Ref: options.Ref, Repeat: options.Repeat, MaxTenantFee: options.MaxTenantFee})
		if err != nil {
			return nil, err
		}
		moved.SettledOn = "ledger"
		return moved, nil
	}

	owner, walletID, lookupErr := c.lookupWalletByAddress(ctx, cfg.LedgerCode, to)
	if lookupErr != nil {
		// 404 = not a Varnir address. Any other failure: SettlementAuto must
		// not block a payment on a lookup outage, but SettlementLedger must
		// never fall back to L1.
		if mode == SettlementLedger && !isNotFoundLookup(lookupErr) {
			return nil, lookupErr
		}
	}

	if owner != "" && walletID != "" {
		moved, err := c.TransferOnLedger(ctx, chain, owner, amount, token, LedgerTransferOptions{
			Wallet: walletID, ToAddress: to, Ref: options.Ref, Repeat: options.Repeat, MaxTenantFee: options.MaxTenantFee,
		})
		if err == nil {
			moved.SettledOn = "ledger"
			return moved, nil
		}
		// The wallet's owner has been recovered to a new identity. On L1 the
		// deposit lands and is swept to the new identity, so SettlementAuto
		// goes there.
		if mode == SettlementLedger || !isRecoveredIdentityRefusal(err) {
			return nil, err
		}
		return c.sendOnL1(ctx, chain, to, amount, token, options.Ref, options.Repeat, options.Speed, options.MaxTenantFee, nil)
	}

	if mode == SettlementLedger {
		return nil, &Error{
			Code:    ErrValidation,
			Message: fmt.Sprintf("%s is not a Varnir identity or wallet on %s, and settlement 'ledger' does not allow L1", to, chain),
		}
	}
	return c.sendOnL1(ctx, chain, to, amount, token, options.Ref, options.Repeat, options.Speed, options.MaxTenantFee, nil)
}

// lookupWalletByAddress resolves an L1 address to a Varnir wallet, through
// the status-checked gateway lookup (GetChecked) so a 404 can be told apart
// from a real outage. owner is "" when the lookup itself failed, or when the
// wallet exists but has no live owner (an unassigned pool wallet) - both
// read the same way to a caller: no ledger route.
func (c *Client) lookupWalletByAddress(ctx context.Context, ledgerCode, address string) (owner, walletID string, err error) {
	raw, err := c.Transport.GetChecked(ctx, "/wallets/by-address/"+EncodePathSegment(ledgerCode)+"/"+EncodePathSegment(address))
	if err != nil {
		return "", "", err
	}
	var found struct {
		ID    string `json:"id"`
		Owner string `json:"owner"`
	}
	if err := json.Unmarshal(raw, &found); err != nil {
		return "", "", &Error{Code: ErrValidation, Message: fmt.Sprintf("wallet lookup returned unreadable JSON: %v", err)}
	}
	return found.Owner, found.ID, nil
}

// sendOnL1 sends the chain's native currency (ETH on Sepolia, TRX on Tron
// Nile) out of one of this identity's own wallets - the pre-existing L1
// withdrawal path, called directly when SettlementL1 is requested, and as the
// fallback from Send's ledger-routing logic in every other case.
//
// This submits ONE transaction and returns its umid. It does NOT wait for
// the money to move: what the ledger accepts is a *presign* request, and the
// real L1 broadcast is finished asynchronously by the gateway's own presign
// queue.
//
// Handles both native and token sends. Native skips fee calculation
// entirely - the wallet pays its own L1 gas out of the native balance it
// holds, so this needs a wallet that is already funded. A token send goes
// down Varnir.CryptoTransfer's delegation/fee branch instead, with the
// token's L1 contract and decimals resolved against the on-ledger registry.
//
// No $r.wallet: this client does not CHOOSE which wallet signs. Its view of
// L1 balances is stale by construction, and a caller naming the wallet is the
// same shape as one naming the network or the token contract - both of which
// have been exploitable. The gateway is the last hop before signing and picks
// a wallet that actually covers the send.
//
// $entry is "sign" - what the contract is written to be asked for; its
// vote() rewrites it to 'presign' itself for every network in its own
// forcedNetworks list, which is both of Varnir's.
//
// speed is never signed into the $tx. On a withdrawal that went out (not
// Held) the result carries it (economy when empty), and an EXPLICIT speed is
// then recorded with the API - see recordWithdrawalSpeed.
//
// A MEMBER of a tenancy (IdentityTenancy, the rule TransferOnLedger tags by)
// names its shard UNSIGNED in $o.tenant with the fee bound $i.owner.tenant =
// {version, [parentVersion,] [maxFee]} (BuildMemberWithdrawal, W2), entering
// at the tenant family's node: with tag-free fees on, the tenancy's
// `withdrawal` fee goes to the shard and SendResult.Tenant reports it. With
// them off the ledger refuses the shard (a switch-off refusal) and the plain
// withdrawal is sent once more, remembered for tagFreeOffMemory as for a
// transfer. maxTenantFee ("" = none) bounds that withdrawal fee; a non-member's
// is ignored. retryOf is set on the one rebuild that names the shard after a
// remembered switch-off went stale: the refusal that started it, returned as
// is (no second send) when the fresh reads find no usable tenancy.
func (c *Client) sendOnL1(ctx context.Context, chain, to, amount, token, ref string, repeat bool, speed PayoutSpeed, maxTenantFee string, retryOf error) (*SendResult, error) {
	contract, err := c.requireContract("Send", c.TransferContract, "TransferContract")
	if err != nil {
		return nil, err
	}
	network, tokenKey, raw, err := c.resolveAsset(ctx, chain, token, amount)
	if err != nil {
		return nil, err
	}
	plain := func() *al.Object {
		return Send(SendArgs{
			Identity: c.Identity, Network: network, Token: tokenKey,
			Amount: raw, To: to, Ref: ref, Repeat: repeat,
			Contract: contract, Namespace: c.Namespace, Expire: c.expire(),
		})
	}
	// A member names its shard (W2); everyone else sends the plain withdrawal.
	member, tmKey, remembered, err := c.buildOwnWithdrawal(ctx, plain(), raw, maxTenantFee)
	if err != nil {
		return nil, err
	}
	if retryOf != nil && member == nil {
		return nil, retryOf
	}
	// Advisory phantom-order guard: a member's withdrawal also debits the
	// tenancy fee, in the same asset.
	checked := raw
	if member != nil {
		checked = bigSum(raw, member.Quote.Fee)
	}
	if err := c.assertWithinAvailable(ctx, network, tokenKey, checked, "Send"); err != nil {
		return nil, err
	}

	var result *SendResult
	if member != nil {
		// It writes the tenancy's shard: it enters at the tenant family's
		// node, as a tagged transfer does.
		label := TenantEntryLabel(member.EntryLabel)
		result, err = c.submitTransferVia(ctx, member.Tx, "l1", func(ctx context.Context, env *al.Object) (*SubmitResult, error) {
			return c.Transport.SubmitToStreamNode(ctx, c.LedgerNodes, label, env)
		})
	} else {
		result, err = c.submitTransfer(ctx, plain(), "l1")
	}
	if err != nil {
		var rej *Error
		if !errors.As(err, &rej) {
			return nil, err
		}
		// Plain only because a switch-off refusal was remembered, and refused
		// "name its shard": the switch has since been turned on. Forget it and
		// build the withdrawal again, naming the shard (fresh reads), once.
		if member == nil && remembered && nameItsShard.MatchString(rej.Message) {
			c.forgetTagFreeOff()
			if retryOf != nil || rej.AfterTransportFailure {
				return nil, err
			}
			return c.sendOnL1(ctx, chain, to, amount, token, ref, repeat, speed, maxTenantFee, err)
		}
		// Refused only because tag-free fees are off: the plain withdrawal,
		// once. Never after a transport failure (the first may have
		// committed). Refused again "name its shard" (the switch is on): the
		// first refusal is returned.
		if member == nil || rej.AfterTransportFailure || !IsSwitchOffTagRefusal(rej.Message) {
			return nil, err
		}
		second, secondErr := c.submitTransfer(ctx, plain(), "l1")
		if secondErr != nil {
			var rej2 *Error
			if errors.As(secondErr, &rej2) && nameItsShard.MatchString(rej2.Message) {
				return nil, err
			}
			return nil, secondErr
		}
		result, member = second, nil // nothing was charged
		c.rememberTagFreeOff(tmKey)
	}
	result.SettledOn = "l1"
	if member != nil {
		result.Tenant = &TenantTransfer{ShardID: member.ShardID, Quote: member.Quote}
	}
	if result.Held {
		// Held for co-sign: nothing went out, so there is no payout to speed
		// up and nothing is recorded. The proposal does not carry the speed.
		return result, nil
	}
	result.Speed = defaultPayoutSpeed
	if speed != "" {
		result.Speed = speed
		// Only an EXPLICIT choice is recorded. An omitted speed is the
		// default and sends no extra request, so existing callers' traffic is
		// unchanged.
		recorded := c.recordWithdrawalSpeed(ctx, result.UMID, speed)
		result.SpeedRecorded = &recorded
	}
	return result, nil
}

// TransferOnLedger moves funds to another Varnir identity - instant, gas-free,
// and staying inside Varnir. Use it instead of Send when the recipient is a
// Varnir identity rather than an L1 address.
//
// The recipient rides in $o, never as a `to` on the input: the contract
// rejects the transaction outright if the input carries one, because the
// recipient must be a stream it can credit rather than a string it would have
// to trust.
//
// opts is optional (pass none for a direct identity-to-identity transfer).
// When given, Wallet/ToAddress let Send raise this on behalf of an
// address-routed send it already resolved - see LedgerTransferOptions.
//
// Its own result does NOT carry SettledOn (that field is optional precisely
// because this method, and confirmTransfer, do not set it) - only Send's own
// result is guaranteed to.
func (c *Client) TransferOnLedger(ctx context.Context, chain, toIdentity, amount, token string, opts ...LedgerTransferOptions) (*SendResult, error) {
	var options LedgerTransferOptions
	if len(opts) > 0 {
		options = opts[0]
	}
	if err := validateRef(options.Ref, "TransferOnLedger"); err != nil {
		return nil, err
	}
	contract, err := c.requireContract("TransferOnLedger", c.TransferContract, "TransferContract")
	if err != nil {
		return nil, err
	}
	network, tokenKey, raw, err := c.resolveAsset(ctx, chain, token, amount)
	if err != nil {
		return nil, err
	}
	if options.Tenant != nil {
		return c.transferTenantTagged(ctx, toIdentity, network, tokenKey, raw, options, nil)
	}
	own, remembered, err := c.ownTenancyDocs(ctx, options.MaxTenantFee == "", "transfer")
	if err != nil {
		return nil, err
	}
	if own != nil {
		return c.transferTenantTagged(ctx, toIdentity, network, tokenKey, raw, options, own)
	}
	if err := c.assertWithinAvailable(ctx, network, tokenKey, raw, "TransferOnLedger"); err != nil {
		return nil, err
	}

	tx := TransferOnLedger(TransferArgs{
		Identity: c.Identity, To: toIdentity, Network: network, Token: tokenKey,
		Amount: raw, Contract: contract, Namespace: c.Namespace, Expire: c.expire(),
		Wallet: options.Wallet, ToAddress: options.ToAddress,
		Ref: options.Ref, Repeat: options.Repeat,
	})
	result, err := c.submitTransfer(ctx, tx, "l2")
	// Untagged only because a switch-off refusal was remembered, and refused
	// "name its shard": the switch has since been turned on. Forget it and
	// build the transfer again, tagged (fresh reads), once, in this same call.
	var rej *Error
	if err != nil && remembered && errors.As(err, &rej) && nameItsShard.MatchString(rej.Message) {
		c.forgetTagFreeOff()
		if rej.AfterTransportFailure {
			return nil, err
		}
		// No usable tenancy on the fresh read: the refusal, with no second send.
		own, _, readErr := c.ownTenancyDocs(ctx, options.MaxTenantFee == "", "transfer")
		if readErr != nil {
			return nil, readErr
		}
		if own == nil {
			return nil, err
		}
		own.retryOf = err
		return c.transferTenantTagged(ctx, toIdentity, network, tokenKey, raw, options, own)
	}
	return result, err
}

// TransferProposal is a transfer the ledger HELD rather than executed,
// because it crossed the signing key's co-sign threshold.
type TransferProposal struct {
	// ID is the proposal's own stream id - what ConfirmTransfer takes.
	ID string
	// UMID is the transaction that raised it.
	UMID string
	// Request is the terms as stored. A confirmer executes exactly these.
	Request ProposalRequest
	// Entry is "transfer" for an on-ledger transfer, "payinvoice" for an
	// invoice paid from the balance (PayInvoice), "sign" for an L1 withdrawal.
	Entry string
	// Recipient is who an on-ledger transfer credits, as stored at the raise.
	// Nil on a withdrawal, and on a transfer proposal raised before the ledger
	// stored a recipient - void and resubmit that one.
	Recipient *ProposalRecipient
	// ApprovedBy is the confirming transaction's umid once executed. A
	// proposal is single-use.
	ApprovedBy string
	ApprovedAt string
	// ProposedBy is the hash of the key that raised it. The same key may not
	// also confirm it.
	ProposedBy string
	VoidedBy   string
	VoidedAt   string
	// ExpiresAt is the absolute instant this stops being confirmable.
	ExpiresAt string
	// IsExpired FAILS CLOSED - see proposalExpired.
	IsExpired bool
	// TenantFee is the tenancy fee a co-sign raise holds in escrow (state
	// "held" until the confirm pays it to "shard"), as the ledger stored it;
	// ConfirmTransfer names that shard as $o.tenant while it is held. Nil
	// when none is held.
	TenantFee map[string]any
	// Invoice is the invoice a `payinvoice` proposal pays, as the ledger stored
	// it at the raise. ConfirmTransfer names both again ($o.invoice,
	// $o.wallet), as the ledger requires. Nil on any other entry; a
	// `payinvoice` proposal without it cannot be confirmed (void it and pay
	// again).
	Invoice *ProposalInvoice
}

// ProposalInvoice is the stored invoice of a held `payinvoice` proposal: the
// invoice id and the wallet it is paid to.
type ProposalInvoice struct {
	ID     string
	Wallet string
}

// ProposalRecipient is the stored recipient of a held on-ledger transfer. The
// contract restores it on confirm, never taking it from the confirmer.
type ProposalRecipient struct {
	Stream    string
	Wallet    string
	ToAddress string
}

// PendingApproval is one proposal on this identity waiting for a treasury
// key.
type PendingApproval struct {
	ID        string
	UMID      string
	Network   string
	Token     string
	Amount    string
	To        string
	At        string
	ExpiresAt string
	IsExpired bool
}

// proposalExpired reports whether a proposal's own expiry has passed.
//
// FAILS CLOSED: no expiresAt at all reads as EXPIRED, not as "never expires"
// and not as "unknown". That is the rule Varnir.CryptoTransfer's confirm
// branch enforces, and it is the OPPOSITE of authorityExpired a few files
// over. The two must never be copied onto each other - one of them is about
// whether money may still move, the other about whether a key still works.
func proposalExpired(expiresAt string) bool {
	if expiresAt == "" {
		return true
	}
	at, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return true
	}
	return !time.Now().Before(at)
}

// GetTransferProposal reads a held proposal by its stream id.
//
// Returns nil - not an error - when that stream is not a proposal. The normal
// send path creates streams of its own, so "this is not one" is an ordinary
// answer rather than a failure.
func (c *Client) GetTransferProposal(ctx context.Context, id string) (*TransferProposal, error) {
	proposal, _, _, err := c.readProposal(ctx, id)
	return proposal, err
}

// readProposal is GetTransferProposal that also says whether the stream was
// visible at all (a not-found body is (nil, false, nil, nil)), and returns
// the stream's `hold` block, decoded, when it carries one - the new-recipient
// hold lives on the l1.presign / l2.hold stream a send creates.
func (c *Client) readProposal(ctx context.Context, id string) (*TransferProposal, bool, any, error) {
	var doc struct {
		RequiresTreasury bool   `json:"requiresTreasury"`
		UMID             string `json:"umid"`
		Request          struct {
			Network string `json:"network"`
			Token   string `json:"token"`
			Amount  string `json:"amount"`
			To      string `json:"to"`
		} `json:"request"`
		Entry     string `json:"entry"`
		Recipient *struct {
			Stream    string `json:"stream"`
			Wallet    string `json:"wallet"`
			ToAddress string `json:"toAddress"`
		} `json:"recipient"`
		Approved   string `json:"approved"`
		ApprovedAt string `json:"approvedAt"`
		ProposedBy string `json:"proposedBy"`
		Voided     string `json:"voided"`
		VoidedAt   string `json:"voidedAt"`
		ExpiresAt  string `json:"expiresAt"`
		NotFound   bool   `json:"notFound"`
		Error      string `json:"error"`
		Hold       any    `json:"hold"`
		TenantFee  any    `json:"tenantFee"`
		Invoice    any    `json:"invoice"`
	}
	if err := c.readStream(ctx, id, &doc); err != nil {
		return nil, false, nil, err
	}
	if doc.NotFound || doc.Error != "" {
		return nil, false, nil, nil
	}
	if !doc.RequiresTreasury {
		return nil, true, doc.Hold, nil
	}
	proposal := &TransferProposal{
		ID:   id,
		UMID: doc.UMID,
		Request: ProposalRequest{
			Network: doc.Request.Network,
			Token:   doc.Request.Token,
			Amount:  doc.Request.Amount,
			To:      doc.Request.To,
		},
		ApprovedBy: doc.Approved,
		ApprovedAt: doc.ApprovedAt,
		ProposedBy: doc.ProposedBy,
		VoidedBy:   doc.Voided,
		VoidedAt:   doc.VoidedAt,
		ExpiresAt:  doc.ExpiresAt,
		IsExpired:  proposalExpired(doc.ExpiresAt),
	}
	proposal.Entry = doc.Entry
	if fee, isMap := doc.TenantFee.(map[string]any); isMap {
		proposal.TenantFee = fee
	}
	// Both fields strings, or no invoice at all (other fields dropped).
	if inv, isMap := doc.Invoice.(map[string]any); isMap {
		id, idOK := inv["id"].(string)
		wallet, walletOK := inv["wallet"].(string)
		if idOK && walletOK {
			proposal.Invoice = &ProposalInvoice{ID: id, Wallet: wallet}
		}
	}
	if doc.Recipient != nil && doc.Recipient.Stream != "" {
		proposal.Recipient = &ProposalRecipient{
			Stream:    doc.Recipient.Stream,
			Wallet:    doc.Recipient.Wallet,
			ToAddress: doc.Recipient.ToAddress,
		}
	}
	return proposal, true, nil, nil
}

// createdStreamRetryDelays is the backoff between reads in
// readCreatedProposal: six reads over ~7.75 s. A variable only so tests can
// shorten it; not public API.
var createdStreamRetryDelays = []time.Duration{
	250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second,
}

// readCreatedProposal reads a stream the transaction just created until it is
// visible, and returns the proposal it holds, if any.
//
// Read-after-write: the gateway may read a node that has not yet written this
// commit (Activeledger v5's P2P commit replies before every peer has written).
// A not-found read used to mean "not a proposal", which reported a
// treasury-held send as settled. Every id in $streams.new exists once the
// commit has landed, so not-found here is lag: retry with backoff, and if it
// never appears, return ErrOutcomeUnknown carrying the committed umid rather
// than guess. It is not a resend signal.
//
// A cancelled or expired ctx ends the read-back early, but still as
// ErrOutcomeUnknown (Cause = ctx.Err()): the transaction has already
// committed, and a bare context error reads as a timeout a caller retries -
// which would pay twice.
func (c *Client) readCreatedProposal(ctx context.Context, id, umid string) (*TransferProposal, any, error) {
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			break
		}
		proposal, visible, hold, err := c.readProposal(ctx, id)
		if err == nil && visible {
			return proposal, hold, nil
		}
		if attempt >= len(createdStreamRetryDelays) {
			break
		}
		timer := time.NewTimer(createdStreamRetryDelays[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return nil, nil, &Error{
		Code:          ErrOutcomeUnknown,
		CommittedUmid: umid,
		Cause:         ctx.Err(),
		Message: fmt.Sprintf("transaction %s COMMITTED, but the stream it created (%s) could not be read back, "+
			"so whether it was held for co-sign is unknown. Do NOT resend: check GetTransferProposal(%q) "+
			"once the gateways catch up", umid, id, id),
	}
}

// ListPendingApprovals reads the proposals on this identity waiting for a
// treasury key.
//
// Off the identity's own stream, where the contract registers each one as it
// is created. That matters because proposal streams are readable only by id
// and nothing indexes them: without this, an approver would have to be told
// the id out of band - which is precisely what an automated approver cannot
// arrange.
//
// Each entry is verified against the proposal stream itself, so one left
// behind by a confirmation that could not tidy up after itself is not
// reported as still pending.
func (c *Client) ListPendingApprovals(ctx context.Context) ([]PendingApproval, error) {
	var doc struct {
		PendingTreasury map[string]struct {
			UMID    string `json:"umid"`
			Network string `json:"network"`
			Token   string `json:"token"`
			Amount  string `json:"amount"`
			To      string `json:"to"`
			At      string `json:"at"`
		} `json:"pendingTreasury"`
	}
	if err := c.readStream(ctx, c.Identity, &doc); err != nil {
		return nil, err
	}

	ids := make([]string, 0, len(doc.PendingTreasury))
	for id := range doc.PendingTreasury {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	pending := []PendingApproval{}
	for _, id := range ids {
		summary := doc.PendingTreasury[id]
		proposal, err := c.GetTransferProposal(ctx, id)
		if err != nil || proposal == nil || proposal.ApprovedBy != "" || proposal.VoidedBy != "" {
			continue
		}
		pending = append(pending, PendingApproval{
			ID: id, UMID: summary.UMID, Network: summary.Network, Token: summary.Token,
			Amount: summary.Amount, To: summary.To, At: summary.At,
			// Off the proposal stream, which is the authority on the terms -
			// so this is not a second read.
			ExpiresAt: proposal.ExpiresAt,
			IsExpired: proposal.IsExpired,
		})
	}
	return pending, nil
}

// ConfirmTransfer executes a held proposal on the terms the LEDGER stored -
// not on anything passed here.
//
// Needs a key holding treasury authority on this identity; an ordinary key is
// rejected by the contract, which is the entire point of the split.
//
// The authority check before submitting is not politeness. Without it, a key
// that cannot confirm still gets a umid back: the contract's cosign-confirm
// branch falls through to the ordinary agent-policy path and quietly re-files
// the request as a BRAND-NEW PROPOSAL instead of executing or rejecting. The
// caller sees success and nothing has moved.
//
// A proposal is single-use, and confirming one twice is rejected by the
// contract as "Approved Already" rather than sending twice - so a retry after
// an ambiguous timeout is safe.
func (c *Client) ConfirmTransfer(ctx context.Context, proposalID string) (string, error) {
	contract, err := c.requireContract("ConfirmTransfer", c.TransferContract, "TransferContract")
	if err != nil {
		return "", err
	}
	proposal, err := c.GetTransferProposal(ctx, proposalID)
	if err != nil {
		return "", err
	}
	if proposal == nil {
		return "", &Error{Code: ErrNotFound, Message: fmt.Sprintf("%s is not a treasury proposal on this network", proposalID)}
	}
	if proposal.ApprovedBy != "" {
		return "", &Error{
			Code:    ErrAlreadySettled,
			Message: fmt.Sprintf("proposal %s was already confirmed by %s - proposals are single-use", proposalID, proposal.ApprovedBy),
		}
	}
	if proposal.IsExpired {
		return "", &Error{
			Code: ErrExpired,
			Message: fmt.Sprintf(
				"proposal %s can no longer be confirmed (expiresAt %q; an absent expiry reads as expired, "+
					"fail-closed, the same as the contract). Void it instead if it is no longer wanted",
				proposalID, proposal.ExpiresAt),
		}
	}
	// A transfer raised before the ledger stored its recipient has nobody to
	// credit; the contract refuses it in the vote with this same message.
	if proposal.Entry == "transfer" && proposal.Recipient == nil {
		return "", &Error{
			Code:    ErrValidation,
			Message: fmt.Sprintf("proposal %s: proposal predates recipient storage; void and resubmit", proposalID),
		}
	}
	// A payinvoice proposal is confirmed by naming its own recipient, invoice
	// and wallet again; the ledger refuses it with this same message when it
	// recorded none of them.
	if proposal.Entry == "payinvoice" && (proposal.Recipient == nil || proposal.Invoice == nil) {
		return "", &Error{
			Code:    ErrValidation,
			Message: fmt.Sprintf("Proposal %s: PayInvoice - the proposal does not record its invoice; void it and pay again.", proposalID),
		}
	}
	if err := c.requireTreasuryAuthority(ctx, proposalID, "confirm"); err != nil {
		return "", err
	}
	// A payinvoice proposal (M-B) is paid on the ledger: for a tenancy invoice
	// the confirm names the creator's shard as $o.invoiceTenant, worked out now
	// from the agreed node read (the ledger re-runs every invoice check at the
	// confirm).
	invoiceTenant := ""
	if proposal.Entry == "payinvoice" {
		if invoiceTenant, err = c.confirmInvoiceTenant(ctx, proposal.Invoice.ID); err != nil {
			return "", err
		}
	}

	recipientStream := ""
	if proposal.Recipient != nil {
		recipientStream = proposal.Recipient.Stream
	}
	tx := ConfirmTransferTx(c.Identity, proposalID, proposal.Request, recipientStream, contract, c.Namespace, c.expire())
	// R2: a proposal holding its tenancy fee in escrow names that shard, which
	// the confirm pays; the ledger refuses a confirm without it.
	if shard := ProposalEscrowShard(map[string]any{"tenantFee": proposal.TenantFee}); shard != "" {
		if outputs, ok := tx.Get("$o"); ok {
			outputs.(*al.Object).Set("tenant", al.NewObject().Set("$stream", shard))
		}
	}
	// The invoice and its wallet as stored, then the creator's shard.
	if proposal.Entry == "payinvoice" {
		if outputs, ok := tx.Get("$o"); ok {
			o := outputs.(*al.Object)
			o.Set("invoice", al.NewObject().Set("$stream", proposal.Invoice.ID))
			o.Set("wallet", al.NewObject().Set("$stream", proposal.Invoice.Wallet))
			if invoiceTenant != "" {
				o.Set("invoiceTenant", al.NewObject().Set("$stream", invoiceTenant))
			}
		}
	}
	return c.submit(ctx, tx, c.Identity)
}

// VoidTransfer retires a held proposal without executing it. It moves no
// money, and cannot: the contract's void branch returns before it ever
// reaches the treasury or amount logic.
//
// Who may void, per the contract: the key that RAISED the proposal, or any
// key that could have confirmed it. A read-only or off-ledger key may never,
// regardless of stake - which is why the check is on role and not on a bare
// stake comparison, since a legacy read-only key still carries stake 9000.
func (c *Client) VoidTransfer(ctx context.Context, proposalID string) (string, error) {
	contract, err := c.requireContract("VoidTransfer", c.TransferContract, "TransferContract")
	if err != nil {
		return "", err
	}
	proposal, err := c.GetTransferProposal(ctx, proposalID)
	if err != nil {
		return "", err
	}
	if proposal == nil {
		return "", &Error{Code: ErrNotFound, Message: fmt.Sprintf("%s is not a treasury proposal on this network", proposalID)}
	}
	if proposal.ApprovedBy != "" {
		return "", &Error{
			Code:    ErrAlreadySettled,
			Message: fmt.Sprintf("proposal %s was already confirmed by %s - a confirmed proposal cannot be voided", proposalID, proposal.ApprovedBy),
		}
	}
	if proposal.VoidedBy != "" {
		return "", &Error{
			Code:    ErrAlreadySettled,
			Message: fmt.Sprintf("proposal %s was already voided by %s - voiding is single-use, the same as confirming", proposalID, proposal.VoidedBy),
		}
	}

	ownHash, err := c.ownKeyHash()
	if err != nil {
		return "", err
	}
	if proposal.ProposedBy == "" || proposal.ProposedBy != ownHash {
		if err := c.requireTreasuryAuthority(ctx, proposalID, "void"); err != nil {
			return "", err
		}
	}

	tx := VoidTransferTx(c.Identity, proposalID, contract, c.Namespace, c.expire())
	return c.submit(ctx, tx, c.Identity)
}

// submitTransfer signs, submits, and reads whether money actually moved.
// kind is "l1" for a withdrawal, "l2" for a ledger transfer: the kind of
// new-recipient hold it may report.
func (c *Client) submitTransfer(ctx context.Context, tx *al.Object, kind string) (*SendResult, error) {
	return c.submitTransferVia(ctx, tx, kind, c.Transport.SubmitDetailed)
}

// submitTransferVia is submitTransfer with the submission step chosen by the
// caller: the gateways in node order, or (tenant-tagged) the ledger nodes
// from the tenant's entry node.
func (c *Client) submitTransferVia(ctx context.Context, tx *al.Object, kind string, submit func(context.Context, *al.Object) (*SubmitResult, error)) (*SendResult, error) {
	signature, err := c.sign(tx)
	if err != nil {
		return nil, err
	}
	res, err := submit(ctx, Envelope(tx, c.Identity, signature))
	if err != nil {
		// A co-sign hold reported as a REJECTION is not an error: the ledger
		// refused to commit and said why. Reporting it as a failure would be
		// as wrong as reporting it as sent - both leave the caller with a
		// false picture of where the money is.
		if ve, ok := err.(*Error); ok && ve.Code == ErrPolicyCosignRequired {
			return &SendResult{Held: true, Settled: false}, nil
		}
		return nil, err
	}

	// AND THE OTHER WAY A TRANSFER IS HELD, which this port used to miss
	// entirely and report as a completed send.
	//
	// A treasury-gated transfer SUCCEEDS without sending: the contract
	// returns before it commits the transfer, having written the request to
	// a new stream instead. From out here the two outcomes are
	// indistinguishable - same commit, same shape of success, same umid - so
	// the only way to tell is to look at what was created. Reading the umid
	// alone reports a payment that has not happened, and the obvious next
	// move is to send it again.
	//
	// The reference does this, and so do the Python, PHP and Rust ports. Go
	// checked only the rejection above, which is why `send` could return
	// Settled on a transfer holding for a co-signature.
	//
	// EVERY created stream is read until visible, not just the first: reads
	// go to whichever gateway answers, so a failover between two reads can
	// land on a node that has not written this commit yet.
	//
	// The new-recipient hold is the third outcome: the ledger debited the
	// sender but holds the payment for 24 hours (first payment to that
	// recipient). Read from $responses first (no extra request); otherwise
	// off the hold block of a created stream - the same one read per created
	// stream, so a send with no hold makes exactly the reads it made before.
	now := time.Now()
	hold := HoldFromResponses(res.Responses, kind, now)
	for _, id := range res.CreatedStreams {
		proposal, rawHold, err := c.readCreatedProposal(ctx, id, res.UMID)
		if err != nil {
			return nil, err
		}
		if proposal != nil {
			return &SendResult{UMID: res.UMID, Held: true, Settled: false, ProposalID: proposal.ID}, nil
		}
		if hold == nil && jsTruthy(rawHold) {
			hold = ParseTransferHold(rawHold, id, kind, now)
		}
	}

	result := &SendResult{UMID: res.UMID, Settled: true}
	if hold != nil {
		// Debited, not delivered: Settled stays false until the hold ends.
		result.Settled = false
		result.Hold = hold
		c.rememberHold(res.UMID, *hold)
	}
	return result, nil
}
