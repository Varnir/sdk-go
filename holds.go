package varnir

import (
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// The new-recipient withdrawal hold, client side: reading a hold, speeding
// it up with the emailed code, cancelling it, the identity's protection
// setting, and teaching it the recipients already paid. The
// holdrelease/holdcancel/holdconfig/holdlearn entries of
// Varnir.CryptoTransfer, signed by this identity: $i.owner first, the hold
// stream on $o.hold, $r last. The contract is inert until its kill switch
// (contract data newAddressHold.enabled) is on.

// SpeedUpResult is what SpeedUpTransfer did.
type SpeedUpResult struct {
	UMID string `json:"umid"`
	// Released is true when the hold let the payment go. A wrong code is
	// not an error: Released is false and AttemptsLeft has gone down.
	Released     bool `json:"released"`
	AttemptsLeft int  `json:"attemptsLeft"`
}

// WithdrawalHoldChange is what SetWithdrawalHold did, and when it applies.
type WithdrawalHoldChange struct {
	UMID string `json:"umid"`
	// EffectiveAt is when the change applies (ISO): at once for on, 24 hours
	// later for off.
	EffectiveAt string `json:"effectiveAt"`
}

// LearnedAddresses is what LearnKnownAddresses did.
type LearnedAddresses struct {
	// UMID is the last batch's transaction; UMIDs every batch's, in order.
	UMID  string   `json:"umid"`
	UMIDs []string `json:"umids"`
	// Added is how many new recipients were learned.
	Added int `json:"added"`
}

// WaitOptions tunes WaitForTransfer.
type WaitOptions struct {
	// Hold is the hold the send reported (SendResult.Hold), when the caller
	// has it. A hold this client's own send reported is remembered anyway.
	Hold *TransferHold
	// Timeout defaults to 120 s, Interval (between receipt polls) to 2 s.
	Timeout  time.Duration
	Interval time.Duration
}

// knownHoldsCap bounds the client's memory of holds; past it the oldest goes.
const knownHoldsCap = 1000

// knownHoldEntry is one remembered hold and when (ms since the epoch) it was
// remembered.
type knownHoldEntry struct {
	umid string
	hold TransferHold
	at   int64
}

func (c *Client) rememberHold(umid string, hold TransferHold) {
	c.rememberHoldAt(umid, hold, time.Now().UnixMilli())
}

// rememberHoldAt keeps the memory bounded, for a long-running client: an entry
// goes when WaitForTransfer sees its hold released, when the hold is cancelled
// through this client, once it is older than a hold lasts (HoldMS: the hold
// has ended by then), and oldest first past knownHoldsCap. knownHoldOrder is
// age order; knownHoldUmids maps a hold id back to its umid, so forgetting one
// is a direct lookup.
func (c *Client) rememberHoldAt(umid string, hold TransferHold, now int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.knownHolds == nil {
		c.knownHolds = map[string]*list.Element{}
		c.knownHoldUmids = map[string]string{}
		c.knownHoldOrder = list.New()
	}
	// Lazily, from the oldest: an entry older than a hold lasts names a hold that has ended by itself.
	for front := c.knownHoldOrder.Front(); front != nil; front = c.knownHoldOrder.Front() {
		entry := front.Value.(*knownHoldEntry)
		if now-entry.at < HoldMS {
			break
		}
		c.forgetUmidLocked(entry.umid)
	}
	c.forgetUmidLocked(umid) // re-inserted at the back, as the newest
	c.knownHolds[umid] = c.knownHoldOrder.PushBack(&knownHoldEntry{umid: umid, hold: hold, at: now})
	c.knownHoldUmids[hold.ID] = umid
	for c.knownHoldOrder.Len() > knownHoldsCap {
		c.forgetUmidLocked(c.knownHoldOrder.Front().Value.(*knownHoldEntry).umid)
	}
}

// forgetUmidLocked drops one entry and its reverse key. The caller holds c.mu.
func (c *Client) forgetUmidLocked(umid string) {
	element, ok := c.knownHolds[umid]
	if !ok {
		return
	}
	entry := element.Value.(*knownHoldEntry)
	c.knownHoldOrder.Remove(element)
	delete(c.knownHolds, umid)
	if c.knownHoldUmids[entry.hold.ID] == umid {
		delete(c.knownHoldUmids, entry.hold.ID)
	}
}

func (c *Client) forgetHold(holdID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if umid, ok := c.knownHoldUmids[holdID]; ok {
		c.forgetUmidLocked(umid)
	}
}

func (c *Client) knownHold(umid string) *TransferHold {
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.knownHolds[umid]; ok {
		hold := element.Value.(*knownHoldEntry).hold
		return &hold
	}
	return nil
}

// isoMillis renders an instant as Date.prototype.toISOString does.
func isoMillis(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// GetTransferHold reads a held payment by its hold id (SendResult.Hold.ID),
// or nil when that stream carries no hold. State is "released" once Until
// has passed, even though the ledger's own record still says held.
func (c *Client) GetTransferHold(ctx context.Context, id string) (*TransferHold, error) {
	doc, _, err := c.readDocChecked(ctx, id)
	if err != nil {
		return nil, err
	}
	if doc == nil || !jsTruthy(doc["hold"]) {
		return nil, nil
	}
	return ParseTransferHold(doc["hold"], id, HoldKindOfDoc(doc), time.Now()), nil
}

// requireActiveHold reads a hold for an action on it, refusing a missing or
// finished one before anything is signed.
func (c *Client) requireActiveHold(ctx context.Context, holdID, action string) (*TransferHold, error) {
	hold, err := c.GetTransferHold(ctx, holdID)
	if err != nil {
		return nil, err
	}
	if hold == nil {
		return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf("%s is not a held payment on this network.", holdID)}
	}
	if hold.State != HoldStateHeld {
		was := "released"
		if hold.State == HoldStateCancelled {
			was = "cancelled"
		}
		return nil, &Error{Code: ErrHoldNotActive, Message: fmt.Sprintf("%s: hold %s is no longer active - it was %s.", action, holdID, was)}
	}
	return hold, nil
}

// signsWithOwnerKey reports whether this client's key is the identity's
// OWNER key (stake 100). An owner key hashes to its identity, which answers
// without a read (NOT PINNED: the vectors' key does not hash to their
// identity); otherwise the authority list is checked, a failed read counting
// as not the owner.
func (c *Client) signsWithOwnerKey(ctx context.Context) bool {
	_, wire, err := OnWirePublicKey(c.PublicKey)
	if err != nil {
		return false
	}
	if identity, err := ComputeIdentity(wire); err == nil && identity == strings.ToLower(c.Identity) {
		return true
	}
	keys, err := c.ListLedgerKeys(ctx)
	if err != nil {
		return false
	}
	own := findOwnKey(keys, wire)
	return own != nil && own.Stake == 100
}

// submitHoldTx signs and submits one hold entry against Varnir.CryptoTransfer.
func (c *Client) submitHoldTx(ctx context.Context, entry, action string, input, output *al.Object, read *al.Object) (*SubmitResult, error) {
	contract, err := c.requireContract(action, c.TransferContract, "TransferContract")
	if err != nil {
		return nil, err
	}
	tx := al.NewObject().
		Set("$contract", contract).
		Set("$namespace", c.Namespace).
		Set("$entry", entry).
		Set("$i", input)
	if output != nil {
		tx.Set("$o", output)
	}
	tx.Set("$r", read).Set("$expire", c.expire())
	return c.submitSigned(ctx, tx)
}

// submitHoldTxAt is submitHoldTx for an entry that writes a tenant's shard (a
// release naming $o.tenant): it enters at that tenant family's node
// (entrynode.go), as every tenant write does.
func (c *Client) submitHoldTxAt(ctx context.Context, entry, action string, input, output *al.Object, read *al.Object, entryTenant string) (*SubmitResult, error) {
	contract, err := c.requireContract(action, c.TransferContract, "TransferContract")
	if err != nil {
		return nil, err
	}
	tx := al.NewObject().
		Set("$contract", contract).
		Set("$namespace", c.Namespace).
		Set("$entry", entry).
		Set("$i", input).
		Set("$o", output).
		Set("$r", read).
		Set("$expire", c.expire())
	return c.submitPayInvoice(ctx, tx, entryTenant)
}

// heldFeeShard is the shard a release must name ($o.tenant) and its tenancy,
// or "" when the hold holds no fee to pay (none, settled, or malformed).
func heldFeeShard(doc map[string]any) (string, string) {
	tf, ok := doc["tenantFee"].(map[string]any)
	if !ok || tf["state"] != "held" {
		return "", ""
	}
	shard, _ := tf["shard"].(string)
	tenantID, _ := tf["tenantId"].(string)
	if !hex64Lower.MatchString(shard) || !hex64Lower.MatchString(tenantID) {
		return "", ""
	}
	return shard, tenantID
}

var (
	hex64Lower = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex64Any   = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// SpeedUpTransfer releases a held payment now, with the speed-up code from
// the hold email. Needs the identity's OWNER key (stake 100) as well as the
// code - an agent or treasury key is refused (HOLD_OWNER_KEY_REQUIRED) - so
// a stolen key without the mailbox, or the mailbox without the key, cannot
// release it.
//
// A wrong code is not an error: the ledger counts it and this returns
// Released false with the attempts left. At 0 speed-up is locked
// (HOLD_SPEEDUP_LOCKED on the next try) and the hold runs its full 24 hours.
// A code that is not even the right shape is refused here
// (HOLD_CODE_INVALID) and costs no attempt.
func (c *Client) SpeedUpTransfer(ctx context.Context, holdID, code string) (*SpeedUpResult, error) {
	if !IsPlausibleHoldCode(code) {
		return nil, &Error{Code: ErrHoldCodeInvalid, Message: "That is not a speed-up code: it is 16 letters and digits " +
			"(no 0, 1, I, L or O), exactly as in the hold email. Nothing was sent, so no attempt was used."}
	}
	if !c.signsWithOwnerKey(ctx) {
		return nil, &Error{Code: ErrHoldOwnerKeyRequired, Message: "Speeding up a held payment needs the identity's owner key " +
			"(stake 100) as well as the code. This client signs with another key. Wait for the hold to end, or use the owner key."}
	}
	hold, err := c.requireActiveHold(ctx, holdID, "speedUpTransfer")
	if err != nil {
		return nil, err
	}
	if hold.AttemptsLeft <= 0 {
		return nil, &Error{Code: ErrHoldSpeedupLocked, Message: fmt.Sprintf(
			"Speed-up is locked for hold %s after too many wrong codes. It will be released at %s, or can still be cancelled.", holdID, hold.Until)}
	}
	output := al.NewObject().Set("hold", al.NewObject().Set("$stream", holdID))
	entryTenant := ""
	if hold.Kind == "l2" {
		// A ledger hold credits its recipient on release, so the contract
		// needs that identity as an output - read off the hold stream (a
		// second read of it; NOT PINNED by requests.json, which shows one).
		doc, _, err := c.readDocChecked(ctx, holdID)
		if err != nil {
			return nil, err
		}
		// A held payment of an invoice (payinvoice) is released with the
		// invoice's streams as outputs ($o.wallet, $o.invoice,
		// $o.invoiceTenant); this call does not name them, so refuse before
		// an attempt is spent.
		if HeldInvoiceWallet(doc) != "" {
			return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("Hold %s is a payment of an invoice, and SpeedUpTransfer cannot release one. "+
				"Nothing was sent, so no attempt was used. Wait for the hold to end, or cancel it with CancelHeldTransfer.", holdID)}
		}
		recipient, _ := doc["to"].(string)
		if recipient == "" {
			return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf("Hold %s does not name its recipient.", holdID)}
		}
		output.Set("recipient", al.NewObject().Set("$stream", recipient))
		// Decision D3: a hold still holding the payer's tenancy fee
		// (tenantFee, state "held") pays it to the payer's shard on release,
		// so the release names that shard as $o.tenant and, because it writes
		// the shard, enters at that tenancy family's node (the parent's for a
		// sub-tenancy, read from the shard's copy) - as chain-client does.
		if shard, tenantID := heldFeeShard(doc); shard != "" {
			output.Set("tenant", al.NewObject().Set("$stream", shard))
			entryTenant = tenantID
			if shardDoc, _, serr := c.readDocChecked(ctx, shard); serr == nil && shardDoc != nil {
				if copyDoc, ok := shardDoc["copy"].(map[string]any); ok {
					if parent, ok := copyDoc["parentId"].(string); ok && hex64Any.MatchString(parent) {
						entryTenant = strings.ToLower(parent)
					}
				}
			}
		}
	}
	input := al.NewObject().Set("owner", al.NewObject().Set("$stream", c.Identity).Set("code", NormaliseHoldCode(code)))
	var res *SubmitResult
	if entryTenant == "" {
		// The code rides normalised; the contract normalises again.
		res, err = c.submitHoldTx(ctx, "holdrelease", "SpeedUpTransfer", input, output, al.NewObject())
	} else {
		res, err = c.submitHoldTxAt(ctx, "holdrelease", "SpeedUpTransfer", input, output, al.NewObject(), entryTenant)
	}
	if err != nil {
		return nil, err
	}
	after := HoldFromResponses(res.Responses, hold.Kind, time.Now())
	if after == nil {
		after, _ = c.GetTransferHold(ctx, holdID)
	}
	if after != nil && after.ID == holdID {
		if after.State == HoldStateReleasedEarly || after.State == HoldStateReleased {
			c.forgetHold(holdID)
			return &SpeedUpResult{UMID: res.UMID, Released: true, AttemptsLeft: after.AttemptsLeft}, nil
		}
		return &SpeedUpResult{UMID: res.UMID, Released: false, AttemptsLeft: after.AttemptsLeft}, nil
	}
	// The read-back failed: the attempt is on the ledger either way. Report
	// it as not released and assume one attempt was used.
	return &SpeedUpResult{UMID: res.UMID, Released: false, AttemptsLeft: max(0, hold.AttemptsLeft-1)}, nil
}

// CancelHeldTransfer cancels a held payment: the amount (and a native
// withdrawal's gas hold) goes back to this identity's balance and nothing is
// sent. Any key of the identity that can move funds may cancel - cancelling
// can only return money to its owner. Returns the cancel's umid.
//
// A held ledger payment of an invoice (payinvoice) reserves the invoice's
// wallet entry; the cancel then names that wallet as $o.wallet (read off the
// hold stream), which the contract requires so the reservation is cleared.
// Not yet proven live.
func (c *Client) CancelHeldTransfer(ctx context.Context, holdID string) (string, error) {
	hold, err := c.requireActiveHold(ctx, holdID, "cancelHeldTransfer")
	if err != nil {
		return "", err
	}
	output := al.NewObject().Set("hold", al.NewObject().Set("$stream", holdID))
	if hold.Kind == "l2" {
		doc, _, err := c.readDocChecked(ctx, holdID)
		if err != nil {
			return "", err
		}
		if wallet := HeldInvoiceWallet(doc); wallet != "" {
			output.Set("wallet", al.NewObject().Set("$stream", wallet))
		}
	}
	res, err := c.submitHoldTx(ctx, "holdcancel", "CancelHeldTransfer",
		al.NewObject().Set("owner", al.NewObject().Set("$stream", c.Identity)),
		output, al.NewObject())
	if err != nil {
		return "", err
	}
	c.forgetHold(holdID)
	return res.UMID, nil
}

// GetWithdrawalHoldSetting reads this identity's new-recipient protection
// setting off its own stream: whether it is on now, a pending turn-off, and
// the recipients it already counts as known.
func (c *Client) GetWithdrawalHoldSetting(ctx context.Context) (*WithdrawalHoldSetting, error) {
	raw, err := c.Transport.GetChecked(ctx, "/console/stream/"+EncodePathSegment(c.Identity))
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf(
			"GetWithdrawalHoldSetting: the stream state for '%s' could not be read: the gateway answered %s.", c.Identity, raw)}
	}
	if jsTruthy(doc["notFound"]) || jsTruthy(doc["error"]) {
		reason, _ := doc["error"].(string)
		if reason == "" {
			reason = "the gateway reported it as not found"
		}
		return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf(
			"GetWithdrawalHoldSetting: the stream state for '%s' could not be read: %s.", c.Identity, reason)}
	}
	setting := ReadWithdrawalHoldSetting(raw, time.Now())
	return &setting, nil
}

// SetWithdrawalHold turns new-recipient protection on or off and says when
// that takes effect. It is off until the owner turns it on. On takes effect
// at once, with any fund-authority key (and cancels a pending turn-off). Off
// needs the OWNER key and takes effect 24 hours later, with an email to the
// owner - so a stolen key cannot switch it off and empty the wallet in the
// same minute. Off when it was never on is immediate.
//
// NOT PINNED: on's EffectiveAt is the submit time, and off's last fallback
// (no $responses and no read-back) is submit time + 24 hours.
func (c *Client) SetWithdrawalHold(ctx context.Context, enabled bool) (*WithdrawalHoldChange, error) {
	if !enabled && !c.signsWithOwnerKey(ctx) {
		return nil, &Error{Code: ErrHoldOwnerKeyRequired, Message: "Turning new-recipient protection off needs the identity's " +
			"owner key (stake 100). This client signs with another key."}
	}
	submittedAt := time.Now()
	res, err := c.submitHoldTx(ctx, "holdconfig", "SetWithdrawalHold",
		al.NewObject().Set("owner", al.NewObject().Set("$stream", c.Identity).Set("enabled", enabled)), nil, al.NewObject())
	if err != nil {
		return nil, err
	}
	if enabled {
		return &WithdrawalHoldChange{UMID: res.UMID, EffectiveAt: isoMillis(submittedAt)}, nil
	}
	if at := disableAtFromResponses(res.Responses); at != "" {
		return &WithdrawalHoldChange{UMID: res.UMID, EffectiveAt: at}, nil
	}
	if setting, err := c.GetWithdrawalHoldSetting(ctx); err == nil && setting.DisableAt != nil {
		return &WithdrawalHoldChange{UMID: res.UMID, EffectiveAt: *setting.DisableAt}, nil
	}
	return &WithdrawalHoldChange{UMID: res.UMID, EffectiveAt: isoMillis(submittedAt.Add(HoldDisableDelayMS * time.Millisecond))}, nil
}

// disableAtFromResponses is holdconfig's return value -
// {withdrawHold: {enabled, disableAt?}, effectiveAt} - or "".
func disableAtFromResponses(responses any) string {
	list, _ := responses.([]any)
	for _, r := range list {
		record, ok := r.(map[string]any)
		if !ok {
			continue
		}
		value := record["effectiveAt"]
		if value == nil {
			if block, ok := record["withdrawHold"].(map[string]any); ok {
				value = block["disableAt"]
			}
		}
		if s, ok := isoOrEmpty(value); ok {
			return s
		}
	}
	return ""
}

// addedFromResponses is holdlearn's {added: n}, or ok false.
func addedFromResponses(responses any) (int, bool) {
	list, _ := responses.([]any)
	for _, r := range list {
		if record, ok := r.(map[string]any); ok {
			if n, ok := record["added"].(float64); ok {
				return int(n), true
			}
		}
	}
	return 0, false
}

var hex64Insensitive = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// LearnKnownAddresses teaches the protection the recipients this identity
// has already paid, so paying them again is not held: the l1.sign stream
// ids of past successful withdrawals, and the umids of past ledger
// transfers. The ledger checks each itself (that it was this identity's, and
// succeeded), so a wrong or foreign id is skipped, never trusted. Sent in
// batches of 20 (HoldLearnBatch). Added is how many new recipients were
// learned.
//
// Each id must be 64 hex (lower-cased and de-duplicated in order here), and
// at least one id must be given, else VALIDATION before anything is sent.
func (c *Client) LearnKnownAddresses(ctx context.Context, signStreamIDs, ledgerTransferUmids []string) (*LearnedAddresses, error) {
	clean := func(ids []string) ([]string, error) {
		out := []string{}
		seen := map[string]bool{}
		for _, id := range ids {
			if !hex64Insensitive.MatchString(id) {
				quoted, _ := json.Marshal(id)
				return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("LearnKnownAddresses: %s is not a 64-character hex id.", quoted)}
			}
			lower := strings.ToLower(id)
			if !seen[lower] {
				seen[lower] = true
				out = append(out, lower)
			}
		}
		return out, nil
	}
	signs, err := clean(signStreamIDs)
	if err != nil {
		return nil, err
	}
	umidsIn, err := clean(ledgerTransferUmids)
	if err != nil {
		return nil, err
	}
	if len(signs)+len(umidsIn) == 0 {
		return nil, &Error{Code: ErrValidation, Message: "LearnKnownAddresses: pass at least one id."}
	}

	before, beforeErr := c.GetWithdrawalHoldSetting(ctx)
	type item struct {
		sign bool
		id   string
	}
	items := make([]item, 0, len(signs)+len(umidsIn))
	for _, id := range signs {
		items = append(items, item{true, id})
	}
	for _, id := range umidsIn {
		items = append(items, item{false, id})
	}
	result := &LearnedAddresses{UMIDs: []string{}}
	reported, allReported := 0, true
	for i := 0; i < len(items); i += HoldLearnBatch {
		batch := items[i:min(i+HoldLearnBatch, len(items))]
		owner := al.NewObject().Set("$stream", c.Identity)
		umids := []al.Value{}
		read := al.NewObject()
		n := 0
		for _, it := range batch {
			if it.sign {
				// $r.sign<N>: the contract reads every $r label matching
				// /^sign\d+$/.
				read.Set(fmt.Sprintf("sign%d", n), it.id)
				n++
			} else {
				umids = append(umids, it.id)
			}
		}
		if len(umids) > 0 {
			owner.Set("umids", umids)
		}
		res, err := c.submitHoldTx(ctx, "holdlearn", "LearnKnownAddresses", al.NewObject().Set("owner", owner), nil, read)
		if err != nil {
			return nil, err
		}
		result.UMIDs = append(result.UMIDs, res.UMID)
		if added, ok := addedFromResponses(res.Responses); ok {
			reported += added
		} else {
			allReported = false
		}
	}
	result.UMID = result.UMIDs[len(result.UMIDs)-1]
	result.Added = reported
	if !allReported {
		after, afterErr := c.GetWithdrawalHoldSetting(ctx)
		if beforeErr == nil && afterErr == nil {
			result.Added = max(0, len(after.Known)-len(before.Known))
		}
	}
	return result, nil
}

// WaitForTransfer polls GetTransfer until the transfer reaches a terminal
// state, and returns its receipt.
//
// A payment held by the new-recipient protection will not produce a receipt
// for up to 24 hours, so it is refused at once (WITHDRAWAL_HELD, carrying
// HoldID and HoldUntil) instead of polled. Only a hold this call can see
// counts: WaitOptions.Hold, or one this client's own send reported. Its
// state is re-read first (it may have been sped up or cancelled since); a
// read that fails falls back to what was known. A cancelled hold is
// CONTRACT_REJECTED; a released one is polled as normal.
//
// A receipt with success false - a withdrawal that failed on L1 and was
// refunded - is CONTRACT_REJECTED at once. A timeout is a plain error, not a
// *Error: nothing failed, it is just not done yet.
func (c *Client) WaitForTransfer(ctx context.Context, umid string, opts ...WaitOptions) (map[string]any, error) {
	var options WaitOptions
	if len(opts) > 0 {
		options = opts[0]
	}
	known := options.Hold
	if known == nil {
		known = c.knownHold(umid)
	}
	if known != nil {
		hold, err := c.GetTransferHold(ctx, known.ID)
		if err != nil || hold == nil {
			hold = known
		}
		// Released is final (a released hold cannot be cancelled), so there is nothing left to remember.
		if hold.State == HoldStateReleased || hold.State == HoldStateReleasedEarly {
			c.forgetHold(hold.ID)
		}
		switch hold.State {
		case HoldStateHeld:
			return nil, &Error{
				Code: ErrWithdrawalHeld,
				Message: fmt.Sprintf("Transfer %s is held until %s: it is the first payment to this recipient, and new-recipient protection holds it for 24 hours. "+
					"Nothing has gone out yet. The owner can cancel it or speed it up with the emailed code (cancelHeldTransfer / speedUpTransfer on hold %s).",
					umid, hold.Until, hold.ID),
				HoldID:    hold.ID,
				HoldUntil: hold.Until,
			}
		case HoldStateCancelled:
			return nil, &Error{Code: ErrContractRejected, Message: fmt.Sprintf(
				"Transfer %s was held and then cancelled (hold %s); the full amount went back to the sender's balance.", umid, hold.ID)}
		}
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = 120 * time.Second
	}
	interval := options.Interval
	if interval == 0 {
		interval = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		receipt, err := c.GetTransfer(ctx, umid)
		if err == nil && receipt != nil {
			if receipt["success"] == false {
				fee := ""
				if confirmed, ok := receipt["confirmed"].(map[string]any); ok && jsTruthy(confirmed["gasFee"]) {
					fee = fmt.Sprintf(" (gas fee %s charged)", jsString(confirmed["gasFee"]))
				}
				return nil, &Error{Code: ErrContractRejected, Message: fmt.Sprintf("Transfer %s failed on-chain and was refunded%s.", umid, fee)}
			}
			return receipt, nil
		}
		if err := sleepContext(ctx, interval); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("transfer %s had not completed after %dms", umid, timeout.Milliseconds())
}

// jsString renders a decoded JSON scalar as a template literal would.
func jsString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return al.JSNumber(x)
	}
	raw, _ := json.Marshal(v)
	return string(raw)
}
