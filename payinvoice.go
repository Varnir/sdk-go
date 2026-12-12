package varnir

// Paying an open hub ledger invoice from the payer's own balance
// (Varnir.CryptoTransfer `payinvoice`). A port of `buildPayInvoice`,
// `payInvoiceDocProblem`, `payInvoiceFundsProblem` and `payInvoice` in
// @varnir/chain-client (src/invoices.ts, src/ledger-invoices.ts), pinned by the
// shared pay-invoice.json vectors. The ledger switch for this entry is off:
// not yet proven live.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"

	al "github.com/activeledger/SDK-Golang/v2"
)

var (
	rePayInvoiceAmount  = regexp.MustCompile(`^[1-9][0-9]*$`)
	rePayInvoiceBalance = regexp.MustCompile(`^[0-9]+$`)
)

// PayInvoiceArgs is one `payinvoice` entry. Contract is the Varnir.CryptoTransfer id.
type PayInvoiceArgs struct {
	Contract  string
	Payer     string
	Invoice   string
	Wallet    string
	Creator   string
	Network   string
	Token     string
	Amount    string
	Namespace string
	Expire    Expire
	// InvoiceTenant is a tenancy invoice's creator's shard of its tenancy,
	// named last in $o as the ledger needs. "" for a hub or malformed invoice.
	InvoiceTenant string
}

// PayInvoiceTx builds the unsigned payment of an UNTAGGED payer (not a tenancy
// member; a member signs BuildMemberPayInvoice). The key order IS the signed
// bytes and follows the TypeScript builder: $namespace, $contract, $entry, $i,
// $o, $expire; a tenancy invoice's $o.invoiceTenant comes last in $o.
func PayInvoiceTx(a PayInvoiceArgs) *al.Object {
	o := al.NewObject().
		Set("invoice", al.NewObject().Set("$stream", a.Invoice)).
		Set("wallet", al.NewObject().Set("$stream", a.Wallet)).
		Set("to", al.NewObject().Set("$stream", a.Creator))
	if a.InvoiceTenant != "" {
		o.Set("invoiceTenant", al.NewObject().Set("$stream", a.InvoiceTenant))
	}
	return al.NewObject().
		Set("$namespace", a.Namespace).
		Set("$contract", contractRef(a.Contract)).
		Set("$entry", "payinvoice").
		Set("$i", al.NewObject().Set("owner", al.NewObject().
			Set("$stream", a.Payer).
			Set("network", a.Network).
			Set("token", a.Token).
			Set("amount", a.Amount).
			Set("invoiceId", a.Invoice).
			Set("ref", a.Invoice))).
		Set("$o", o).
		Set("$expire", a.Expire)
}

// PayInvoiceRefusal is a refusal before anything is signed: the SDK error code
// and its exact text.
type PayInvoiceRefusal struct {
	Code    ErrorCode
	Message string
}

// PayInvoiceFields is what the payment is built from, read off the invoice document.
type PayInvoiceFields struct {
	Wallet, Creator, Network, Token, Amount string
	// Key is the invoice's index key as read (any type: only a string finds an index entry).
	Key any
	// Kind is PayInvoiceHub, PayInvoiceTenancy or PayInvoiceMalformed.
	Kind string
	// TenantID and Fees are the invoice's tenancy and the fee terms it
	// snapshotted ("tenancy" only; "" and nil otherwise).
	TenantID string
	Fees     map[string]any
}

func payRefuse(code ErrorCode, message string) *PayInvoiceRefusal {
	return &PayInvoiceRefusal{Code: code, Message: message}
}

// jsText is String(v) for a decoded JSON value.
func jsText(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case float64:
		return jsNumber(x)
	case bool:
		return fmt.Sprint(x)
	}
	raw, _ := json.Marshal(v)
	return string(raw)
}

// PayInvoiceDocProblem is the pre-sign check that depends only on the invoice
// document (checks 1 to 7 of the shared vectors; first hit wins). It returns
// the refusal, or the fields the payment is built from. This is the hub-only
// form: a tenancy invoice is refused (pay-invoice.json). PayInvoice itself
// uses PayInvoiceDocProblemTenancy.
func PayInvoiceDocProblem(invoiceID, payer string, doc map[string]any, now int64) (*PayInvoiceRefusal, *PayInvoiceFields) {
	return payInvoiceDocProblem(invoiceID, payer, doc, now, false)
}

// PayInvoiceDocProblemTenancy is PayInvoiceDocProblem for a caller that builds
// tenancy payments: check 5 does not refuse, and the fields carry Kind,
// TenantID and Fees (pay-invoice-tenancy.json docChecks).
func PayInvoiceDocProblemTenancy(invoiceID, payer string, doc map[string]any, now int64) (*PayInvoiceRefusal, *PayInvoiceFields) {
	return payInvoiceDocProblem(invoiceID, payer, doc, now, true)
}

func payInvoiceDocProblem(invoiceID, payer string, doc map[string]any, now int64, tenancy bool) (*PayInvoiceRefusal, *PayInvoiceFields) {
	if doc["kind"] != "varnir.invoice" {
		return payRefuse(ErrNotFound, invoiceID+" is not an invoice."), nil
	}
	if doc["creator"] == payer {
		return payRefuse(ErrValidation, "an invoice cannot be paid by its own creator."), nil
	}
	if doc["state"] != "open" {
		return payRefuse(ErrAlreadySettled, fmt.Sprintf("this invoice is %s, not open.", jsText(doc["state"]))), nil
	}
	expires, isNum := float64(0), false
	switch x := doc["expires"].(type) {
	case float64:
		expires, isNum = x, true
	case int64:
		expires, isNum = float64(x), true
	case int:
		expires, isNum = float64(x), true
	case json.Number:
		if f, err := x.Float64(); err == nil {
			expires, isNum = f, true
		}
	}
	if !isNum || expires <= float64(now) {
		return payRefuse(ErrAlreadySettled, "this invoice has expired."), nil
	}
	kind := PayInvoiceHub
	if tenant, present := doc["tenantId"]; present && tenant != nil {
		kind = InvoiceTenancyOf(doc)
	}
	if kind != PayInvoiceHub && !tenancy {
		return payRefuse(ErrValidation, "this invoice belongs to a tenancy: paying it from a balance is not supported yet, pay its address on L1. Nothing was signed."), nil
	}
	wallet, wOK := doc["wallet"].(string)
	creator, cOK := doc["creator"].(string)
	if !wOK || !reInvoiceStreamID.MatchString(wallet) || !cOK || !reInvoiceStreamID.MatchString(creator) {
		return payRefuse(ErrValidation, "the invoice names no wallet or creator."), nil
	}
	network, nOK := doc["network"].(string)
	token, tOK := doc["token"].(string)
	amount, aOK := doc["amount"].(string)
	if !nOK || !tOK || !aOK || !rePayInvoiceAmount.MatchString(amount) {
		return payRefuse(ErrValidation, "the invoice has no readable asset or amount."), nil
	}
	fields := &PayInvoiceFields{Wallet: wallet, Creator: creator, Network: network, Token: token, Amount: amount, Key: doc["key"], Kind: kind}
	if kind == PayInvoiceTenancy {
		fields.TenantID, _ = doc["tenantId"].(string)
		fields.Fees, _ = doc["fees"].(map[string]any)
	}
	return nil, fields
}

// PayInvoiceFundsProblem is the wallet-index and balance check, after
// PayInvoiceDocProblem (checks 8 to 10). walletDoc and payerDoc may be nil
// (unreadable); a payer balance that is absent or not digits counts as 0.
func PayInvoiceFundsProblem(invoiceID string, fields PayInvoiceFields, walletDoc, payerDoc map[string]any) *PayInvoiceRefusal {
	return PayInvoiceFundsProblemWithFee(invoiceID, fields, walletDoc, payerDoc, "0")
}

// PayInvoiceFundsProblemWithFee is PayInvoiceFundsProblem for a member payer:
// payerFee is the payer's own tenancy fee `t` (the tag's maxFee), taken on top
// of the amount, so the balance must cover both.
func PayInvoiceFundsProblemWithFee(invoiceID string, fields PayInvoiceFields, walletDoc, payerDoc map[string]any, payerFee string) *PayInvoiceRefusal {
	var entry map[string]any
	if key, ok := fields.Key.(string); ok && walletDoc != nil {
		if idx, ok := walletDoc["openInvoices"].(map[string]any); ok {
			entry, _ = idx[key].(map[string]any)
		}
	}
	if entry == nil || entry["invoiceId"] != invoiceID {
		return payRefuse(ErrAlreadySettled, "the merchant's wallet no longer lists this invoice as open.")
	}
	if _, reserved := entry["reserved"]; reserved {
		return payRefuse(ErrValidation, "a payment of this invoice is already held; it is paid or returned when that hold ends.")
	}
	balance := new(big.Int)
	if layer2, ok := payerDoc["layer2"].(map[string]any); ok {
		if net, ok := layer2[fields.Network].(map[string]any); ok {
			if tok, ok := net[fields.Token].(map[string]any); ok {
				if text, ok := tok["balance"].(string); ok && rePayInvoiceBalance.MatchString(text) {
					balance.SetString(text, 10)
				}
			}
		}
	}
	amount, _ := new(big.Int).SetString(fields.Amount, 10)
	if balance.Cmp(amount) < 0 {
		return payRefuse(ErrInsufficientBalance, "the balance is below the invoice amount (a payment is never split between the balance and L1). Nothing was signed.")
	}
	if fee, ok := new(big.Int).SetString(payerFee, 10); ok && balance.Cmp(new(big.Int).Add(amount, fee)) < 0 {
		return payRefuse(ErrInsufficientBalance, fmt.Sprintf("the balance is below the invoice amount plus this identity's tenancy fee of %s (a payment is never split between the balance and L1). Nothing was signed.", payerFee))
	}
	return nil
}

// PayInvoiceOptions are the optional settings of PayInvoice.
type PayInvoiceOptions struct {
	// FixedExpireAt is the payment's own $expire (ms); 0 uses the client's default.
	FixedExpireAt int64
	// Tenant is the 64-hex id of the tenancy this identity pays as a member of,
	// when it is not the invoice's own (decision Q2): its payment carries that
	// tenancy's tag and fee. A member of the invoice's own tenancy is tagged
	// without it. "" for none.
	Tenant string
	// AsMember: "refuse" is for a caller that cannot name a tenancy or show a
	// member's fee (a wallet window, an agent tool): it signs nothing for a payer
	// with a live membership record. "" or "allow" (the default) pays as a member.
	AsMember string
}

// PaidInvoiceShards are the tenancy shards a payment writes.
type PaidInvoiceShards struct {
	// Invoice is the invoice creator's shard ("" for a hub or malformed invoice).
	Invoice string
	// Payer is the member payer's own shard ("" for an untagged payer).
	Payer string
}

// PaidInvoice is what a committed payment answers. Responses is the ledger's
// $responses, where a held payment (or a proposal id) shows.
type PaidInvoice struct {
	InvoiceID string
	UMID      string
	Responses any
	// ServiceFee is about the most the invoice's tenancy takes from the amount
	// (the invoice's snapshot terms; "0" for a hub or malformed invoice). The
	// ledger takes the lower of the snapshot and the tenancy's current rule,
	// clamped to Varnir's ceiling and half the amount, so usually less.
	ServiceFee string
	// PayerFee is the payer's own tenancy fee `t`, debited on top of the amount
	// ("0" for an untagged payer).
	PayerFee string
	Shards   PaidInvoiceShards
}

// PayInvoice pays an open ledger invoice, hub or tenancy, from this identity's
// balance (Varnir.CryptoTransfer `payinvoice`; needs Options.TransferContract).
// The invoice, the merchant wallet, the payer's own document and every tenancy
// involved are read from agreed ledger nodes, never a gateway, and the payment
// is refused before signing when it cannot be paid: ErrNotFound,
// ErrAlreadySettled (not open, expired, or already paid), ErrValidation (own
// invoice, a held payment already reserves it), ErrInsufficientBalance (below
// the amount, plus the payer's own tenancy fee when tagged).
//
// A tenancy invoice names its creator's shard ($o.invoiceTenant, worked out as
// the ledger proves it), and is refused with the retryable ErrNodeUnreachable
// when that shard cannot be worked out now or the tenancy cannot price the
// payment (its fee config copy unusable, or no invoice.service credit price).
//
// A tenancy MEMBER always pays tagged (decisions 2026-11-29 Q1, Q2):
// automatically for a member of the invoice's own tenancy, otherwise only with
// Options.Tenant naming its tenancy (ErrValidation without it). A tenancy that
// signs every transfer itself (signing live) is ErrTenantNeedsGateway (Q5); a
// revoked membership of a named tenancy is ErrTenantNotMember (no membership
// lease: expires is not read). A payment that names a tenancy and would need a
// co-signer's or the treasury's approval, or a tagged one from a key with a
// spending policy, is ErrValidation (Q4) - except (M-B) a member's TAGGED
// payment once tag-free tenancy fees are on (ReadTagFreeFeesOn, read fresh just
// before signing; any failure reads OFF): the ledger then enforces the policy,
// and one that needs approval is raised as a proposal with the payer's tenancy
// fee held in escrow (TransferProposal.TenantFee; ConfirmTransfer confirms it).
// An untagged payment of a tenancy invoice that needs approval is refused
// either way.
//
// The ledger switch for this entry is off: while it is, the ledger refuses. A
// refusal that follows a node that timed out re-reads the invoice: paid by this
// identity is ErrAlreadySettled, anything else ErrOutcomeUnknown. Does not touch
// Send or its routing. Not yet proven live.
func (c *Client) PayInvoice(ctx context.Context, invoiceID string, options ...PayInvoiceOptions) (*PaidInvoice, error) {
	if err := c.requireInvoiceReads("PayInvoice"); err != nil {
		return nil, err
	}
	contract, err := c.requireContract("PayInvoice", c.TransferContract, "TransferContract")
	if err != nil {
		return nil, err
	}
	if !reInvoiceStreamID.MatchString(invoiceID) {
		return nil, refuse("PayInvoice: the invoice id is 64 hex characters.")
	}
	var opt PayInvoiceOptions
	if len(options) > 0 {
		opt = options[0]
	}
	if opt.Tenant != "" && !reInvoiceStreamID.MatchString(opt.Tenant) {
		return nil, refuse("PayInvoice: Tenant is the tenancy master's 64-hex stream id.")
	}
	if opt.AsMember != "" && opt.AsMember != "allow" && opt.AsMember != "refuse" {
		return nil, refuse("PayInvoice: AsMember must be \"allow\" or \"refuse\".")
	}
	if err := c.requireInvoiceQuorum("PayInvoice"); err != nil {
		return nil, err
	}
	expire := c.expire()
	if opt.FixedExpireAt != 0 {
		expire = opt.FixedExpireAt
	}
	reads, err := c.invoiceRead(ctx, []string{invoiceID, c.Identity})
	if err != nil {
		return nil, err
	}
	read := reads[invoiceID]
	if read.doc == nil {
		if absentOnAgreedNodes(read.why) {
			return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf("invoice %s is not on the ledger (%s).", invoiceID, read.why)}
		}
		return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: fmt.Sprintf("invoice %s could not be read from the ledger nodes (%s). "+
			"Nothing was signed. Try again.", invoiceID, orNoAnswer(read.why))}
	}
	now := invoiceNowMs()
	problem, fields := PayInvoiceDocProblemTenancy(invoiceID, c.Identity, read.doc, now)
	if problem != nil {
		return nil, &Error{Code: problem.Code, Message: problem.Message}
	}
	payerDoc := reads[c.Identity].doc
	// The wallet's index must list this invoice, unreserved: otherwise the ledger refuses.
	walletRead, err := c.invoiceRead(ctx, []string{fields.Wallet})
	if err != nil {
		return nil, err
	}
	walletDoc := walletRead[fields.Wallet].doc
	if problem := PayInvoiceFundsProblem(invoiceID, *fields, walletDoc, payerDoc); problem != nil {
		return nil, &Error{Code: problem.Code, Message: problem.Message}
	}

	// The payer's tenancy (Q1, Q2): a member always pays tagged. at is the
	// latest the payment can reach the ledger.
	at := now
	if expire > at {
		at = expire
	}
	if opt.AsMember == "refuse" {
		if here := PayInvoiceMemberHereProblem(payerDoc, at); here != nil {
			return nil, &Error{Code: here.Code, Message: here.Message}
		}
	}
	who := PayInvoicePayerTenancy(read.doc, c.Identity, payerDoc, at, opt.Tenant, nil)
	if who.Lookup != "" {
		r, err := c.invoiceRead(ctx, []string{who.Lookup})
		if err != nil {
			return nil, err
		}
		if r[who.Lookup].doc == nil && !absentOnAgreedNodes(r[who.Lookup].why) {
			return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: fmt.Sprintf("The tenancy %s this identity's membership record names could not be read from the ledger nodes (%s). "+
				"Nothing was signed. Try again.", who.Lookup, orNoAnswer(r[who.Lookup].why))}
		}
		who = PayInvoicePayerTenancy(read.doc, c.Identity, payerDoc, at, opt.Tenant, &RecordMaster{Master: r[who.Lookup].doc})
	}
	if who.Err != nil {
		return nil, &Error{Code: who.Err.Code, Message: who.Err.Message}
	}
	var member *MemberPayInvoiceArgs
	if who.TenantID != "" {
		master, err := c.tenancyMaster(ctx, who.TenantID)
		if err != nil {
			return nil, err
		}
		tm, _ := payerDoc["tm"].(map[string]any)
		revokedBefore := 0.0
		if isSafeInteger(master["revokedBefore"]) {
			revokedBefore = master["revokedBefore"].(float64)
		}
		// A member of the invoice's own tenancy whose record that tenancy has revoked is no member: it pays untagged.
		// A named tenancy is checked in full when the payment is built (TENANT_NOT_MEMBER; there is no membership lease, so no expiry error).
		if who.Named || (tm != nil && isSafeInteger(tm["issued"]) && tm["issued"].(float64) > revokedBefore) {
			if jsTruthy(master["suspended"]) {
				return nil, &Error{Code: ErrContractRejected, Message: payerTenancySuspendedMessage(who.TenantID)}
			}
			mode, err := signingMode(master)
			if err != nil {
				return nil, refuse(err.Error() + ". Nothing was signed.")
			}
			if mode != "membership" {
				return nil, &Error{Code: ErrTenantNeedsGateway, Message: fmt.Sprintf("This identity belongs to tenancy %s, which signs every transfer itself (signing live): "+
					"a tagged invoice payment needs that tenancy's own signature, and its gateway cannot pay invoices, so this invoice cannot be paid from the balance. "+
					"Pay its address on L1. Nothing was signed.", who.TenantID)}
			}
			member = &MemberPayInvoiceArgs{TenantID: who.TenantID, Master: master}
			if parentID, isSub := master["parentId"].(string); isSub {
				if member.Parent, err = c.tenancyMaster(ctx, parentID); err != nil {
					return nil, err
				}
			}
		}
	}

	// The invoice's tenancy: the creator's shard, and whether the ledger can price the payment now.
	invoiceTenant, invoiceFamily := "", ""
	if fields.Kind == PayInvoiceTenancy {
		shardID, shardState, err := c.invoiceShard(ctx, fields.TenantID, fields.Creator)
		if err != nil {
			return nil, err
		}
		if why := InvoiceUnpriceable(shardState, fields.TenantID, at); why != "" {
			return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: fmt.Sprintf("The invoice's tenancy cannot price this payment now (%s): the ledger would refuse it, "+
				"and a ledger payment cannot wait. Retry after the tenancy's next sync, or pay the invoice's address on L1. Nothing was signed.", why)}
		}
		invoiceTenant = shardID
		// A tenancy's family root enters it: a sub-tenancy's copy names its parent.
		invoiceFamily = fields.TenantID
		if copy, ok := shardState["copy"].(map[string]any); ok {
			if parentID, ok := copy["parentId"].(string); ok && reInvoiceStreamID.MatchString(parentID) {
				invoiceFamily = parentID
			}
		}
	}

	// Q4: a payment that names a tenancy is never raised for approval.
	if member != nil || fields.Kind == PayInvoiceTenancy {
		key, err := c.payInvoiceSigningKey(ctx)
		if err != nil {
			return nil, err
		}
		give := AssetAmount{Network: fields.Network, Token: fields.Token, Amount: fields.Amount}
		o := PayInvoiceApprovalOptions{Tagged: member != nil, TenancyInvoice: fields.Kind == PayInvoiceTenancy}
		approval := PayInvoiceApprovalProblemWith(payerDoc, key, give, o)
		// M-B: a member's tagged payment the switch-off rule refuses is checked
		// again once the switch reads on (fresh, just before signing; any failure
		// reads off and keeps the refusal). The owner key's direct payment is
		// never refused here, so it never reads the switch.
		if approval != nil && member != nil && key != nil && c.ReadTagFreeFeesOn(ctx, true) {
			o.TagFreeOn = true
			approval = PayInvoiceApprovalProblemWith(payerDoc, key, give, o)
		}
		if approval != nil {
			return nil, &Error{Code: approval.Code, Retryable: approval.Code == ErrNodeUnreachable, Message: approval.Message}
		}
	}

	var tx *al.Object
	payerFee, payerShard, entryLabel := "0", "", invoiceFamily
	if member != nil {
		member.Contract, member.Namespace = contract, c.Namespace
		member.Payer, member.Invoice, member.Wallet, member.Creator = c.Identity, invoiceID, fields.Wallet, fields.Creator
		member.Network, member.Token, member.Amount = fields.Network, fields.Token, fields.Amount
		member.InvoiceTenant, member.PayerState, member.Expire, member.Now = invoiceTenant, payerDoc, expire, now
		built, err := BuildMemberPayInvoice(*member)
		if err != nil {
			return nil, err
		}
		tx, payerFee, payerShard = built.Tx, built.Quote.Fee, built.ShardID
		// Routed by the payer's tenancy family: the tag writes its shard (the invoice's shard may be another family's).
		entryLabel = built.EntryLabel
		if problem := PayInvoiceFundsProblemWithFee(invoiceID, *fields, walletDoc, payerDoc, payerFee); problem != nil {
			return nil, &Error{Code: problem.Code, Message: problem.Message}
		}
	} else {
		tx = PayInvoiceTx(PayInvoiceArgs{
			Contract: contract, Payer: c.Identity, Invoice: invoiceID, Wallet: fields.Wallet, Creator: fields.Creator,
			Network: fields.Network, Token: fields.Token, Amount: fields.Amount, Namespace: c.Namespace, Expire: expire,
			InvoiceTenant: invoiceTenant,
		})
	}
	serviceFee := "0"
	if fields.Kind == PayInvoiceTenancy && fields.Fees != nil {
		serviceFee = InvoiceServiceFee(fields.Fees, fields.Amount)
	}

	res, serr := c.submitPayInvoice(ctx, tx, entryLabel)
	if serr != nil {
		var verr *Error
		if errors.As(serr, &verr) && verr.Code == ErrOutcomeUnknown && verr.CommittedUmid == "" && verr.Cause == nil {
			return nil, &Error{Code: ErrOutcomeUnknown, Message: "The ledger accepted the payment but returned no transaction id to track it by."}
		}
		if !errors.As(serr, &verr) || !verr.AfterTransportFailure {
			return nil, serr
		}
		again, err := c.invoiceRead(ctx, []string{invoiceID})
		if err != nil {
			return nil, err
		}
		if fresh := again[invoiceID].doc; fresh != nil && fresh["state"] == "paid" && fresh["paidBy"] == c.Identity {
			return nil, &Error{Code: ErrAlreadySettled, Cause: serr, Message: "this invoice was paid by this identity."}
		}
		return nil, &Error{Code: ErrOutcomeUnknown, Cause: serr, Message: "A payment may have committed: a node did not answer and the next refused it. " +
			"Read the invoice before paying again. The ledger said: " + verr.Message}
	}
	return &PaidInvoice{InvoiceID: invoiceID, UMID: res.UMID, Responses: res.Responses, ServiceFee: serviceFee, PayerFee: payerFee,
		Shards: PaidInvoiceShards{Invoice: invoiceTenant, Payer: payerShard}}, nil
}

// submitPayInvoice signs and sends the payment. One that names a tenancy
// enters at its family's node (entrynode.go), as the tenant gateway and the
// minigates send every tenant write, so it does not race their writes; a hub
// one as any write.
func (c *Client) submitPayInvoice(ctx context.Context, tx *al.Object, entryLabel string) (*SubmitResult, error) {
	if entryLabel == "" {
		return c.submitSigned(ctx, tx)
	}
	signature, err := c.sign(tx)
	if err != nil {
		return nil, err
	}
	res, err := c.Transport.SubmitToStreamNode(ctx, c.LedgerNodes, TenantEntryLabel(entryLabel), Envelope(tx, c.Identity, signature))
	if err != nil {
		return nil, err
	}
	if res.UMID == "" {
		return nil, &Error{Code: ErrOutcomeUnknown, Message: "the ledger accepted the transaction but returned no transaction id to track it by"}
	}
	return res, nil
}

// tenancyMaster is a tenancy master read with the agreed invoice read; nothing
// is signed when it fails.
func (c *Client) tenancyMaster(ctx context.Context, tenantID string) (map[string]any, error) {
	reads, err := c.invoiceRead(ctx, []string{tenantID})
	if err != nil {
		return nil, err
	}
	read := reads[tenantID]
	if read.doc == nil {
		if absentOnAgreedNodes(read.why) {
			return nil, &Error{Code: ErrTenantReadFailed, Message: fmt.Sprintf("The tenancy %s is not on the ledger nodes (%s). Nothing was signed.", tenantID, read.why)}
		}
		return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: fmt.Sprintf("The tenancy %s could not be read from the ledger nodes (%s). Nothing was signed. Try again.",
			tenantID, orNoAnswer(read.why))}
	}
	if read.doc["kind"] != "varnir.tenant" || read.doc["tenantId"] != tenantID {
		return nil, &Error{Code: ErrTenantReadFailed, Message: tenantID + " is not a tenancy stream. Nothing was signed."}
	}
	return read.doc, nil
}

// invoiceShard is the invoice creator's shard of tenantID (InvoiceCreatorShard
// over agreed reads). A stream no agreeing nodes could read, or shard copies
// that do not settle on one shard (a reshard in flight), is the retryable
// ErrNodeUnreachable.
func (c *Client) invoiceShard(ctx context.Context, tenantID, creator string) (string, map[string]any, error) {
	unreadable := ""
	var readErr error
	read := func(id string) map[string]any {
		reads, err := c.invoiceRead(ctx, []string{id})
		if err != nil {
			readErr = err
			return nil
		}
		r := reads[id]
		if r.doc == nil && !absentOnAgreedNodes(r.why) {
			unreadable = orNoAnswer(r.why)
		}
		return r.doc
	}
	id, st, err := InvoiceCreatorShard(tenantID, creator, read)
	if err == nil {
		return id, st, nil
	}
	if readErr != nil {
		return "", nil, readErr
	}
	why := err.Error()
	if unreadable != "" {
		why = "a stream could not be read from the ledger nodes: " + unreadable
	}
	return "", nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Cause: err, Message: fmt.Sprintf("The invoice's tenancy shard for its creator could not be worked out (%s), "+
		"so the payment cannot name it. Nothing was signed. Retry later, or pay the invoice's address on L1.", why)}
}

// confirmInvoiceTenant is the $o.invoiceTenant a confirm of a `payinvoice`
// proposal must name (Varnir.CryptoTransfer re-runs every invoice check at the
// confirm): the invoice creator's shard of its tenancy, worked out now from the
// agreed read, as PayInvoice works it out; "" for a hub invoice, and for a
// malformed tenancy one. The proposal does not record it: a reshard since the
// raise moves it. Nothing is signed; a read that fails is the retryable
// ErrNodeUnreachable.
func (c *Client) confirmInvoiceTenant(ctx context.Context, invoiceID string) (string, error) {
	if !reInvoiceStreamID.MatchString(invoiceID) {
		return "", refuse("confirmTransfer: the proposal records no valid invoice id.")
	}
	if err := c.requireInvoiceQuorum("confirmTransfer"); err != nil {
		return "", err
	}
	reads, err := c.invoiceRead(ctx, []string{invoiceID})
	if err != nil {
		return "", err
	}
	read := reads[invoiceID]
	if read.doc == nil {
		if absentOnAgreedNodes(read.why) {
			return "", &Error{Code: ErrNotFound, Message: fmt.Sprintf("invoice %s is not on the ledger (%s). Nothing was signed.", invoiceID, read.why)}
		}
		return "", &Error{Code: ErrNodeUnreachable, Retryable: true, Message: fmt.Sprintf("invoice %s could not be read from the ledger nodes (%s). "+
			"Nothing was signed. Try again.", invoiceID, orNoAnswer(read.why))}
	}
	if InvoiceTenancyOf(read.doc) != PayInvoiceTenancy {
		return "", nil
	}
	creator, _ := read.doc["creator"].(string)
	if !reInvoiceStreamID.MatchString(creator) {
		return "", refuse("the invoice names no creator. Nothing was signed.")
	}
	shardID, _, err := c.invoiceShard(ctx, read.doc["tenantId"].(string), creator)
	return shardID, err
}

// payInvoiceSigningKey is this client's key on the identity: its stake, hash
// and listed policy, or nil when it is not among the identity's keys. Read
// through the gateway's key listing (node reads return no :stream authorities).
func (c *Client) payInvoiceSigningKey(ctx context.Context) (*PayInvoiceKey, error) {
	_, ownWire, err := OnWirePublicKey(c.PublicKey)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	keys, _, err := c.listLedgerKeysAndState(ctx)
	if err != nil {
		return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Cause: err, Message: "This key's authority on the identity could not be read, " +
			"so whether the payment needs approval is unknown. Nothing was signed. Try again."}
	}
	own := findOwnKey(keys, ownWire)
	if own == nil {
		return nil, nil
	}
	return &PayInvoiceKey{Stake: own.Stake, Hash: keyHash("", ownWire), Policy: own.Policy}, nil
}
