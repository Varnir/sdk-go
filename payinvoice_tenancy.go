package varnir

// Paying a TENANCY invoice, or paying as a tenancy member (Varnir.CryptoTransfer
// `payinvoice`; the tenancy invoice-payment decisions).
// A port of chain-client's invoice-tenancy.ts (invoiceTenancyOf,
// invoiceCreatorShard, invoiceUnpriceable), buildMemberPayInvoice,
// payInvoicePayerTenancy, payInvoiceMemberHereProblem and
// payInvoiceApprovalProblem (src/invoices.ts, src/ledger-invoices.ts), pinned
// by the shared pay-invoice-tenancy.json vectors. Not yet proven live.

import (
	"errors"
	"fmt"
	"math/big"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Invoice kinds (PayInvoiceFields.Kind): how an invoice is paid on the ledger.
const (
	// PayInvoiceHub: no tenancy; the payment names no shard.
	PayInvoiceHub = "hub"
	// PayInvoiceTenancy: names the creator's shard of its tenancy.
	PayInvoiceTenancy = "tenancy"
	// PayInvoiceMalformed: a tenancy invoice the ledger pays fee-free; names no shard.
	PayInvoiceMalformed = "malformed"
)

// InvoiceTenancyOf says whether inv is a tenancy invoice that must name
// `$o.invoiceTenant` (ledgerInvoiceFeeContext): "hub" (tenantId null: must not
// be named), "malformed" (not checked: paid fee-free, left unnamed) or
// "tenancy" (must be the creator's shard).
func InvoiceTenancyOf(inv map[string]any) string {
	tenantID, present := inv["tenantId"]
	if !present || tenantID == nil {
		return PayInvoiceHub
	}
	id, isStr := tenantID.(string)
	fees, _ := inv["fees"].(map[string]any)
	if !isStr || !reHex64.MatchString(id) || fees == nil {
		return PayInvoiceMalformed
	}
	if _, ok := fees["service"].(map[string]any); !ok {
		return PayInvoiceMalformed
	}
	return PayInvoiceTenancy
}

// copyFeeConfig is the fee config a shard's copy carries for tenantID (usable
// or not), or nil.
func copyFeeConfig(st map[string]any, tenantID string) map[string]any {
	copy, _ := st["copy"].(map[string]any)
	if copy == nil || copy["tenantId"] != tenantID {
		return nil
	}
	fc, _ := copy["feeConfig"].(map[string]any)
	return fc
}

func isShardOf(st map[string]any, tenantID string, index int) bool {
	return st != nil && st["kind"] == "varnir.tenant.shard" && st["tenantId"] == tenantID && st["index"] == float64(index)
}

// ReadStreamFunc reads one stream document for InvoiceCreatorShard: nil when
// the stream is absent (or could not be read; the caller decides what that
// means).
type ReadStreamFunc func(id string) map[string]any

// followCopies follows the shards' own copies from shard index until one
// places the creator on itself.
func followCopies(tenantID, creator string, index int, read ReadStreamFunc) (string, map[string]any, error) {
	tried := []int{}
	for {
		tried = append(tried, index)
		id := shardStreamID(tenantID, index)
		st := read(id)
		if !isShardOf(st, tenantID, index) {
			return "", nil, errors.New("the creator shard is not a shard of the tenancy")
		}
		fc := copyFeeConfig(st, tenantID)
		if fc == nil {
			return id, st, nil
		}
		next, err := shardIndexFor(creator, fc)
		if err != nil {
			// The copy cannot place anyone: the contract reads it as malformed and pays fee-free from any shard of the tenancy.
			return id, st, nil
		}
		if next == index {
			return id, st, nil
		}
		for _, t := range tried {
			if t == next {
				return "", nil, errors.New("the tenancy's shard copies disagree on the creator's shard")
			}
		}
		if len(tried) >= 3 {
			return "", nil, errors.New("the tenancy's shard copies disagree on the creator's shard")
		}
		index = next
	}
}

// InvoiceCreatorShard is the creator's shard of the invoice's tenancy, as the
// contract proves it: the shard whose own copy's fee config places the creator
// on it. It starts from the master's fee config and follows the shard's copy
// (during a reshard the copy may still place the creator elsewhere). The
// contract never reads the master, so when the master cannot be read, cannot
// place the creator, or points at a shard the node does not have yet, it starts
// again from shard 0's copy. Returns the shard's stream id and its state.
func InvoiceCreatorShard(tenantID, creator string, read ReadStreamFunc) (string, map[string]any, error) {
	id, st, first := func() (string, map[string]any, error) {
		master := read(tenantID)
		if master == nil || master["kind"] != "varnir.tenant" || master["tenantId"] != tenantID {
			return "", nil, errors.New("not the tenant master")
		}
		start, err := shardIndexFor(creator, master["feeConfig"])
		if err != nil {
			return "", nil, err
		}
		return followCopies(tenantID, creator, start, read)
	}()
	if first == nil {
		return id, st, nil
	}
	s0 := read(shardStreamID(tenantID, 0))
	var fc map[string]any
	if isShardOf(s0, tenantID, 0) {
		fc = copyFeeConfig(s0, tenantID)
	}
	if fc == nil {
		return "", nil, first
	}
	start, err := shardIndexFor(creator, fc)
	if err != nil {
		return "", nil, first
	}
	return followCopies(tenantID, creator, start, read)
}

// InvoiceUnpriceable says why the contract would refuse a payment of an open
// invoice priced from shard state st as "retry later", or "" for none.
// Mirrors ledgerInvoiceFeeContext: the copy must be usable (epoch, validUntil,
// shape), and unless the tenancy is off (suspended, a sub-tenant) the copy
// needs an invoice.service credit price of 1 to 1,000,000. A creator who left
// the tenancy is paid fee-free whatever the price says; that is not read here.
func InvoiceUnpriceable(st map[string]any, tenantID string, nowMs int64) string {
	copy, _ := st["copy"].(map[string]any)
	if copy == nil {
		return "the shard holds no fee config copy yet"
	}
	if copy["epoch"] != float64(copyEpoch) {
		return "the shard's fee config copy is from another contract epoch"
	}
	if !isSafeInteger(copy["validUntil"]) || !(float64(nowMs) <= copy["validUntil"].(float64)) {
		return "the shard's fee config copy has lapsed"
	}
	fc, _ := copy["feeConfig"].(map[string]any)
	if copy["tenantId"] != tenantID || !isSafeInteger(copy["seq"]) || fc == nil || !isInteger(fc["version"]) {
		return "the shard's fee config copy is malformed"
	}
	if _, isSub := copy["parentId"].(string); copy["suspended"] != false || isSub {
		return ""
	}
	prices, _ := copy["creditPrices"].(map[string]any)
	cp := prices["invoice.service"]
	if !isInteger(cp) || cp.(float64) < 1 || cp.(float64) > 1000000 {
		return "the tenancy has no invoice.service credit price"
	}
	return ""
}

// PayerTenancy is where a payer stands (PayInvoicePayerTenancy): exactly one of
// the three outcomes is set. Err is a refusal; Lookup is a tenancy master to
// read and call again with; otherwise the payment is tagged for TenantID
// ("" = untagged), and Named says the caller named it.
type PayerTenancy struct {
	TenantID string
	Named    bool
	Lookup   string
	Err      *PayInvoiceRefusal
}

// RecordMaster is the master a membership record names (tm.m), read with
// agreed reads. A nil Master means the nodes agree it is absent.
type RecordMaster struct{ Master map[string]any }

// liveRecord is the payer's membership record (`tm`), or nil. No lease
// (2026-11-30): any record counts, as the ledger counts it; tm.expires is not
// read. at is kept for callers.
func liveRecord(payerDoc map[string]any, at int64) map[string]any {
	tm, _ := payerDoc["tm"].(map[string]any)
	return tm
}

// PayInvoicePayerTenancy says whether the payer pays as a tenancy member, from
// the payer's own document (decisions Q1, Q2): a member's payment always
// carries its tenancy's tag. at is the latest time the payment can reach the
// ledger: max(now, $expire). named is the caller's tenant id ("" for none),
// taken as given: the membership is checked when the payment is built. record
// is nil until the master tm.m names has been read (the first call answers
// Lookup). The rules, in order, are in README-pay-invoice.md.
func PayInvoicePayerTenancy(invoice map[string]any, payer string, payerDoc map[string]any, at int64, named string, record *RecordMaster) PayerTenancy {
	if named != "" {
		return PayerTenancy{TenantID: named, Named: true}
	}
	tm := liveRecord(payerDoc, at)
	if tm == nil {
		return PayerTenancy{}
	}
	own := ""
	if id, ok := invoice["tenantId"].(string); ok && reHex64.MatchString(id) {
		own = id
	}
	if own != "" && tm["h"] == tenantMemberHash(map[string]any{"tenantId": own}, payer) {
		return PayerTenancy{TenantID: own}
	}
	m := MembershipMasterOf(tm)
	if m == "" {
		return PayerTenancy{Err: payRefuse(ErrValidation, "This identity belongs to a tenancy that its membership record does not name, and a member's payment carries its tenancy's tag: pass tenant: {id} naming that tenancy. Nothing was signed.")}
	}
	if record == nil {
		return PayerTenancy{Lookup: m}
	}
	master := record.Master
	if master == nil || master["kind"] != "varnir.tenant" || master["tenantId"] != m {
		return PayerTenancy{}
	}
	if tm["h"] != tenantMemberHash(master, payer) {
		if m == own {
			return PayerTenancy{Err: payRefuse(ErrValidation, "This identity's membership record names this invoice's tenancy but does not match it (it may be out of date): join the tenancy again, or pay the invoice's address on L1. Nothing was signed.")}
		}
		return PayerTenancy{Err: payRefuse(ErrValidation, fmt.Sprintf("This identity's membership record names tenancy %s but does not match it (it may be out of date): join the tenancy again, or pay the invoice's address on L1. Nothing was signed.", m))}
	}
	revokedBefore := 0.0
	if isSafeInteger(master["revokedBefore"]) {
		revokedBefore = master["revokedBefore"].(float64)
	}
	if !(isSafeInteger(tm["issued"]) && tm["issued"].(float64) > revokedBefore) {
		return PayerTenancy{}
	}
	if jsTruthy(master["suspended"]) {
		return PayerTenancy{Err: payRefuse(ErrContractRejected, payerTenancySuspendedMessage(m))}
	}
	sub := ""
	if parent, ok := master["parentId"].(string); ok {
		sub = fmt.Sprintf(" (a sub-tenancy of %s)", parent)
	}
	return PayerTenancy{Err: payRefuse(ErrValidation, fmt.Sprintf("This identity belongs to tenancy %s%s, not the invoice's, and a member's payment carries its own tenancy's tag: pass tenant: {id: '%s'} to pay as its member. Nothing was signed.", m, sub, m))}
}

func payerTenancySuspendedMessage(tenantID string) string {
	return fmt.Sprintf("This identity's tenancy %s is suspended, so a payment tagged with it is refused (revoked or suspended): leave the tenancy, or pay the invoice's address on L1. Nothing was signed.", tenantID)
}

// PayInvoiceMemberHereProblem is the refusal for a caller that cannot name a
// tenancy or show a member's fee (PayInvoiceOptions.AsMember "refuse": a wallet
// window, an agent tool), or nil: a payer with a live membership record (`tm`,
// unexpired at `at`). Read from the payer's own document only, so a record its
// tenancy revoked is refused here too.
func PayInvoiceMemberHereProblem(payerDoc map[string]any, at int64) *PayInvoiceRefusal {
	tm := liveRecord(payerDoc, at)
	if tm == nil {
		return nil
	}
	who := "a tenancy"
	if m := MembershipMasterOf(tm); m != "" {
		who = "tenancy " + m
	}
	return payRefuse(ErrValidation, fmt.Sprintf("This identity belongs to %s; paying invoices from the balance as a tenancy member is not available here yet. Pay the invoice's address on L1. Nothing was signed.", who))
}

// PayInvoiceKey is the signing key's authority on the payer's identity: its
// stake, its hash (the key restrictions are filed under) and its listed policy.
type PayInvoiceKey struct {
	Stake  int
	Hash   string
	Policy map[string]any
}

// PayInvoiceApprovalProblem is the key and approval refusals of paying an
// invoice (decision Q4), or nil: a payment that names a tenancy (a tenancy
// invoice, or a member payer's tag) is never raised for a co-signer's or the
// treasury's approval, so it is refused before signing when it would be. An
// untagged payment of a hub invoice is not checked. A nil key is the retryable
// NODE_UNREACHABLE. The policy is payerDoc.restrictions[key.Hash].policy, else
// key.Policy; a key with a policy cannot send a tagged payment at all. It is
// PayInvoiceApprovalProblemWith with the tag-free switch OFF.
func PayInvoiceApprovalProblem(payerDoc map[string]any, key *PayInvoiceKey, give AssetAmount, tagged, tenancyInvoice bool) *PayInvoiceRefusal {
	return PayInvoiceApprovalProblemWith(payerDoc, key, give, PayInvoiceApprovalOptions{Tagged: tagged, TenancyInvoice: tenancyInvoice})
}

// PayInvoiceApprovalOptions are what PayInvoiceApprovalProblemWith checks.
type PayInvoiceApprovalOptions struct {
	// Tagged: the payment carries the payer's tenancy tag (a member payer).
	Tagged bool
	// TenancyInvoice: the invoice belongs to a tenancy.
	TenancyInvoice bool
	// TagFreeOn (M-B, the held-fee decision for policy members):
	// tag-free tenancy fees are on (ReadTagFreeFeesOn). The ledger then takes a
	// member's TAGGED payment from a key with a spending policy (the policy
	// measures amount plus fee) and raises one that needs approval with the
	// payer's tenancy fee held in escrow on the proposal, so neither is refused
	// here. False (the default, and whenever the switch could not be read):
	// both are refused as before. An untagged payment of a tenancy invoice is
	// refused either way.
	TagFreeOn bool
}

// PayInvoiceApprovalProblemWith is PayInvoiceApprovalProblem with the
// tag-free switch (chain-client's payInvoiceApprovalProblem o.tagFreeOn).
func PayInvoiceApprovalProblemWith(payerDoc map[string]any, key *PayInvoiceKey, give AssetAmount, o PayInvoiceApprovalOptions) *PayInvoiceRefusal {
	tagged, tenancyInvoice := o.Tagged, o.TenancyInvoice
	if !tagged && !tenancyInvoice {
		return nil
	}
	if key == nil {
		return &PayInvoiceRefusal{Code: ErrNodeUnreachable, Message: "this client's key was not found among the identity's ledger keys, so whether the payment needs approval is unknown. Nothing was signed. Try again."}
	}
	var policy any
	if restrictions, ok := payerDoc["restrictions"].(map[string]any); ok && key.Hash != "" {
		if entry, ok := restrictions[key.Hash].(map[string]any); ok && jsTruthy(entry["policy"]) {
			policy = entry["policy"]
		}
	}
	if policy == nil && key.Policy != nil {
		policy = key.Policy
	}
	held := tagged && o.TagFreeOn
	if tagged && policy != nil && !held {
		return payRefuse(ErrValidation, "a key with a spending policy cannot send a payment tagged with its tenancy (the ledger refuses it): pay with the identity's owner key, or pay the invoice's address on L1. Nothing was signed.")
	}
	if held {
		return nil
	}
	policyMap, _ := policy.(map[string]any)
	needs, err := OrderNeedsApproval(payerDoc, key.Stake, policyMap, give)
	if err != nil {
		return payRefuse(ErrValidation, err.Error()+". Nothing was signed.")
	}
	if needs {
		what := "the payer's tenancy tag"
		if tenancyInvoice {
			what = "a tenancy invoice"
		}
		return payRefuse(ErrValidation, fmt.Sprintf("this payment needs a co-signer's or the treasury's approval, and a payment that names a tenancy (%s) cannot be raised for approval: pay with the identity's owner key, or pay the invoice's address on L1. Nothing was signed.", what))
	}
	return nil
}

// MemberPayInvoiceArgs is one tagged `payinvoice` entry (BuildMemberPayInvoice).
type MemberPayInvoiceArgs struct {
	Contract, Namespace             string
	Payer, Invoice, Wallet, Creator string
	Network, Token, Amount          string
	// InvoiceTenant is the creator's shard of the invoice's tenancy ("" for none).
	InvoiceTenant string
	// TenantID is the tenancy the payer joined, Master its state, Parent the
	// parent's for a sub-tenancy; PayerState is the payer's own stream state.
	TenantID       string
	Master, Parent map[string]any
	PayerState     map[string]any
	Expire, Now    int64
}

// BuildMemberPayInvoice builds the `payinvoice` a tenancy MEMBER signs: its
// tagged transfer (BuildMembershipTransfer: the tag with maxFee, its own shard
// as $o.tenant, $r as needed) to the invoice's creator with invoiceId and ref
// on $i.owner, $entry payinvoice, and the invoice, its wallet and (a tenancy
// invoice) the creator's shard as $o.invoice, $o.wallet and $o.invoiceTenant,
// exactly as the payinvoice drill builds it. The payer is debited the amount
// plus Quote.Fee (its own tenancy's transfer fee).
func BuildMemberPayInvoice(a MemberPayInvoiceArgs) (*MembershipTransfer, error) {
	built, err := BuildMembershipTransfer(MembershipTransferInput{
		CryptoTransferID: a.Contract, Namespace: a.Namespace, From: a.Payer, To: a.Creator,
		Network: a.Network, Token: a.Token, Amount: a.Amount, TenantID: a.TenantID,
		Master: a.Master, Parent: a.Parent, SenderState: a.PayerState, Expire: a.Expire, Now: a.Now,
		OwnerExtra: al.NewObject().Set("invoiceId", a.Invoice).Set("ref", a.Invoice),
	})
	if err != nil {
		return nil, err
	}
	built.Tx.Set("$entry", "payinvoice")
	out, _ := built.Tx.Get("$o")
	o := out.(*al.Object)
	o.Set("invoice", al.NewObject().Set("$stream", a.Invoice))
	o.Set("wallet", al.NewObject().Set("$stream", a.Wallet))
	if a.InvoiceTenant != "" {
		o.Set("invoiceTenant", al.NewObject().Set("$stream", a.InvoiceTenant))
	}
	return built, nil
}

// InvoiceServiceFee is the most a payment of gross (raw units) takes as the
// invoice tenancy's service fee, from the invoice's own fee snapshot (fees as
// the invoice document carries them; nil for a hub or malformed invoice, which
// takes nothing): bps of the gross rounded down, at least its minimum, plus its
// flat part, at most half the gross. Mirrors invoiceQuote's serviceFee. The
// ledger also clamps to the tenancy's current rule and Varnir's current
// ceiling, so the payment can only cost less than this.
func InvoiceServiceFee(fees map[string]any, gross string) string {
	a, ok := new(big.Int).SetString(gross, 10)
	if !ok {
		return "0"
	}
	service, _ := fees["service"].(map[string]any)
	if service == nil {
		return "0"
	}
	bps, mn, flat := service["bps"], service["min"], service["flat"]
	minText, minOK := feeDigits(mn)
	flatText, flatOK := feeDigits(flat)
	if !isInteger(bps) || !minOK || !flatOK {
		return "0"
	}
	fee := new(big.Int).Mul(a, big.NewInt(int64(bps.(float64))))
	fee.Quo(fee, big.NewInt(10000))
	minimum, _ := new(big.Int).SetString(minText, 10)
	if fee.Cmp(minimum) < 0 {
		fee = minimum
	}
	flatN, _ := new(big.Int).SetString(flatText, 10)
	fee.Add(fee, flatN)
	return lowerBig(fee, new(big.Int).Quo(a, big.NewInt(2))).String()
}
