package varnir

import (
	"fmt"
	"regexp"
	"strings"
)

// ErrorCode is Varnir's stable error vocabulary. The string values cross a
// process boundary and are matched on by callers in every language, so they
// are the contract - not the Go identifiers.
type ErrorCode string

const (
	ErrInsufficientBalance ErrorCode = "INSUFFICIENT_BALANCE"
	ErrNotOwner            ErrorCode = "NOT_OWNER"
	ErrAlreadySettled      ErrorCode = "ALREADY_SETTLED"
	ErrExpired             ErrorCode = "EXPIRED"
	ErrTreasuryGated       ErrorCode = "TREASURY_GATED"
	ErrContractRejected    ErrorCode = "CONTRACT_REJECTED"
	ErrNotFound            ErrorCode = "NOT_FOUND"
	ErrValidation          ErrorCode = "VALIDATION"
	ErrNodeUnreachable     ErrorCode = "NODE_UNREACHABLE"

	ErrPolicyPerTxExceeded     ErrorCode = "POLICY_PER_TX_EXCEEDED"
	ErrPolicyAssetDenied       ErrorCode = "POLICY_ASSET_DENIED"
	ErrPolicyRecipientDenied   ErrorCode = "POLICY_RECIPIENT_DENIED"
	ErrPolicyPeriodCapExceeded ErrorCode = "POLICY_PERIOD_CAP_EXCEEDED"
	ErrPolicyCosignRequired    ErrorCode = "POLICY_COSIGN_REQUIRED"
	ErrScopeDenied             ErrorCode = "SCOPE_DENIED"

	// ErrRepeatPayment is the repeat-payment guard's own refusal: an
	// identical payment (same sender, asset, amount, recipient and ref) was
	// already sent within the last 10 minutes. Carries PriorUmid/PriorAt.
	ErrRepeatPayment ErrorCode = "REPEAT_PAYMENT"
	// ErrOutcomeUnknown: the transaction COMMITTED (CommittedUmid) but what
	// it created could not be read back in time, so whether it moved money
	// or is held for co-sign is not known yet. Never resend: confirm first.
	ErrOutcomeUnknown ErrorCode = "OUTCOME_UNKNOWN"
	// The four TENANT_* codes are raised client-side, before anything is
	// signed, by a tenant-tagged TransferOnLedger (LedgerTransferOptions.
	// Tenant). They never come from the ledger's own rejection text.
	//
	// ErrTenantNotMember: no usable membership record (tm) for that tenant,
	// or one the tenant revoked. Join (or join again) first.
	ErrTenantNotMember ErrorCode = "TENANT_NOT_MEMBER"
	// ErrTenantMembershipExpired: no longer returned; there is no membership
	// lease (2026-11-30). Kept for code that matches on it.
	ErrTenantMembershipExpired ErrorCode = "TENANT_MEMBERSHIP_EXPIRED"
	// ErrTenantNeedsGateway: the tenant signs every transfer itself (signing
	// "live", or no signing mode), so only its own gateway can prepare one.
	ErrTenantNeedsGateway ErrorCode = "TENANT_NEEDS_GATEWAY"
	// ErrTenantReadFailed: the tenant master, a sub-tenant's parent or this
	// identity's own stream could not be read from the ledger nodes with
	// enough of them agreeing. NEVER "not a member" - it is a read that did
	// not complete. Retryable.
	ErrTenantReadFailed ErrorCode = "TENANT_READ_FAILED"
	// ErrPlanLimit: an off-ledger plan cap refused a create (the gateway's
	// "plan_limit" body). Not retryable as-is: free up room or change plan.
	ErrPlanLimit ErrorCode = "PLAN_LIMIT"

	// The new-recipient withdrawal hold (the new-recipient hold design).
	//
	// ErrWithdrawalHeld: the payment is held for 24 hours (the first to that
	// recipient); nothing has gone out. Carries HoldID and HoldUntil.
	ErrWithdrawalHeld ErrorCode = "WITHDRAWAL_HELD"
	// ErrHoldCodeInvalid: the speed-up code is not a code at all (wrong
	// shape). A wrong but well-formed code is NOT an error.
	ErrHoldCodeInvalid ErrorCode = "HOLD_CODE_INVALID"
	// ErrHoldSpeedupLocked: five wrong codes; the hold runs its 24 hours.
	ErrHoldSpeedupLocked ErrorCode = "HOLD_SPEEDUP_LOCKED"
	// ErrHoldOwnerKeyRequired: speeding up, or turning the protection off,
	// needs the identity's owner key (stake 100).
	ErrHoldOwnerKeyRequired ErrorCode = "HOLD_OWNER_KEY_REQUIRED"
	// ErrHoldNotActive: the hold was already released or cancelled.
	ErrHoldNotActive ErrorCode = "HOLD_NOT_ACTIVE"

	// The wallet-check codes (WalletCheckError carries them, with its retry
	// guidance).
	ErrCheckNotEnabled     ErrorCode = "CHECK_NOT_ENABLED"
	ErrInsufficientCredits ErrorCode = "INSUFFICIENT_CREDITS"
	ErrQuoteExpired        ErrorCode = "QUOTE_EXPIRED"
	ErrHoldRejected        ErrorCode = "HOLD_REJECTED"
	ErrPriceTooHigh        ErrorCode = "PRICE_TOO_HIGH"
	ErrUploadRejected      ErrorCode = "UPLOAD_REJECTED"
	ErrRateLimited         ErrorCode = "RATE_LIMITED"
	ErrChargePending       ErrorCode = "CHARGE_PENDING"
	ErrCheckUnavailable    ErrorCode = "CHECK_UNAVAILABLE"
)

// Error is a Varnir failure carrying a stable code.
type Error struct {
	Code ErrorCode
	// Message is the underlying text, kept verbatim. A classifier that
	// discarded it would leave a caller unable to see what the ledger said.
	Message string
	// Policy marks a spend-policy refusal - the caller's key was bounded, not
	// broken. Worth distinguishing: a policy refusal is the system working.
	Policy bool
	// Retryable marks a failure where the same call may later succeed.
	Retryable bool
	// PriorUmid and PriorAt are set only when Code is ErrRepeatPayment: the
	// prior payment's umid and ISO time, parsed from the refusal message.
	// Empty otherwise.
	PriorUmid string
	PriorAt   string
	// CommittedUmid is set only when Code is ErrOutcomeUnknown: the
	// transaction that committed but whose result was not yet readable.
	CommittedUmid string
	// HoldUntil and HoldID are set only when Code is ErrWithdrawalHeld: when
	// the hold ends by itself (ISO), and the hold's id when known - what
	// SpeedUpTransfer and CancelHeldTransfer take.
	HoldUntil string
	HoldID    string
	// PlanLimit is set only when Code is ErrPlanLimit and the refusal could
	// be read: which cap refused, the plan, and the count against the cap.
	PlanLimit *PlanLimitRefusal
	// Cause is what stopped the read-back, when it was not simply the retry
	// schedule running out - a cancelled or expired context. errors.Is(err,
	// context.DeadlineExceeded) still holds through Unwrap, but the Code stays
	// ErrOutcomeUnknown: the transaction committed, so it is not a timeout to
	// retry. On ErrNodeUnreachable from the recovery session methods it is
	// the read of the recovery record that failed.
	Cause error
	// AfterTransportFailure is true when an earlier node in the same
	// SubmitDetailed call failed at the transport level (a connect error,
	// timeout, or an unreadable/non-JSON reply) before this rejection was
	// received. That earlier node may have COMMITTED the transaction and
	// only lost the reply, in which case this rejection may be the next
	// node refusing a duplicate or a now-stale stream position - the money
	// may already have moved. A caller must then treat the outcome as
	// unknown, not as a clean refusal it can edit and retry.
	AfterTransportFailure bool
	// NextFreeAmount is set only by CreateInvoice, when the ledger refused an
	// amount as taken: the next free amount (raw units) the SDK computed
	// itself from an agreed read of the wallet. NEVER parsed from a node's
	// message (one unauthenticated node). Empty otherwise.
	NextFreeAmount string
	// WalletID is set by CreateInvoice when the failing call had claimed a
	// wallet: its id, so the caller can look at it and pass it as
	// CreateInvoiceOptions.WalletID on a retry.
	WalletID string
	// InvoiceID is set by CreateInvoice on ErrAlreadySettled when a retry's
	// identical create was refused as Transaction Exists: the invoice the
	// first call made, now paid, cancelled or expired.
	InvoiceID string
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// Unwrap exposes Cause, so errors.Is/As see a wrapped context error.
func (e *Error) Unwrap() error { return e.Cause }

// IsPolicy reports whether a code is a spend-policy refusal.
func IsPolicy(code ErrorCode) bool {
	switch code {
	case ErrPolicyPerTxExceeded, ErrPolicyAssetDenied, ErrPolicyRecipientDenied,
		ErrPolicyPeriodCapExceeded, ErrPolicyCosignRequired, ErrScopeDenied:
		return true
	}
	return false
}

var (
	rePermission   = regexp.MustCompile(`does not have the '.*' permission`)
	reAlready      = regexp.MustCompile(`already\s+(filled|settled|cancel)`)
	reUnknownToken = regexp.MustCompile(`unknown token|token .* not found`)

	// reRepeatPayment is Varnir.CryptoTransfer's repeat-guard refusal;
	// captures the prior umid and its ISO time. Matches the TypeScript
	// reference's REPEAT_PAYMENT_PATTERN exactly - same groups, same
	// case-insensitivity, unanchored.
	reRepeatPayment = regexp.MustCompile(`(?i)repeat payment: identical to (\S+) at (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)`)
)

// ParseRepeatRefusal extracts (priorUmid, priorAt, ok) from a REPEAT_PAYMENT
// refusal message, else ok is false.
func ParseRepeatRefusal(message string) (priorUmid, priorAt string, ok bool) {
	m := reRepeatPayment.FindStringSubmatch(message)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// ClassifyRejection maps a ledger rejection string to a stable code.
//
// THE ORDER OF THESE CHECKS IS LOAD-BEARING, and each ordering constraint below
// was paid for. Anything unrecognised becomes CONTRACT_REJECTED - the honest
// answer, rather than a guess that sends a caller to fix the wrong thing.
//
// Kept semantically aligned with the other four ports. A code that means one
// thing in Go and another in Python is worse than no code.
func ClassifyRejection(message string) ErrorCode {
	m := strings.ToLower(message)

	// REPEAT_PAYMENT: the repeat-payment guard. This port has no
	// IDENTITY_RECOVERED classification (checked separately, by substring,
	// against the raw error - see isRecoveredIdentityRefusal in
	// transfers.go), so this check runs FIRST, matching the Python, .NET and
	// Kotlin ports' ordering for a port in that shape.
	if reRepeatPayment.MatchString(message) {
		return ErrRepeatPayment
	}

	// The new-recipient hold. Before ALREADY_SETTLED ("hold already
	// cancelled" would otherwise land in its `already cancel` match) and
	// before NOT_OWNER (the owner-key refusal is more specific than "stake
	// permission"). NOT PINNED: core.json's classification cases carry no
	// hold refusal; transcribed from the reference's classifyHoldMessage.
	if code, ok := classifyHoldMessage(m); ok {
		return code
	}

	// TREASURY_GATED before ALREADY_SETTLED: "approval mismatched" would
	// otherwise read as a settled state when it is an authority problem.
	if (strings.Contains(m, "treasury") && strings.Contains(m, "gated")) ||
		strings.Contains(m, "approval mismatched") ||
		strings.Contains(m, "cannot verify your own proposal") ||
		strings.Contains(m, "verifier key cannot raise") {
		return ErrTreasuryGated
	}

	if strings.Contains(m, "already filled") ||
		strings.Contains(m, "already fully filled") ||
		strings.Contains(m, "order already") ||
		strings.Contains(m, "approved already") ||
		// The void lifecycle: a second void, and a confirm of a voided
		// proposal. Terminal in the same way "approved already" is.
		strings.Contains(m, "voided already") ||
		strings.Contains(m, "proposal voided") ||
		strings.Contains(m, "already signed") ||
		strings.Contains(m, "already settled") ||
		reAlready.MatchString(m) ||
		// onboard is idempotent: an existing stream name is a success, not a
		// failure, so it buckets as already-settled rather than rejected.
		strings.Contains(m, "stream name exists") {
		return ErrAlreadySettled
	}

	// Note the contract's own "to low" typo - matched as written, not as meant.
	if strings.Contains(m, "part-balance") ||
		strings.Contains(m, "balance to low") ||
		strings.Contains(m, "balance too low") {
		return ErrInsufficientBalance
	}

	// Spend-policy rejections carry the code verbatim as the reject string, so
	// they are checked before the generic authority and fallback buckets.
	for code, needle := range map[ErrorCode]string{
		ErrPolicyPerTxExceeded:     "policy_per_tx_exceeded",
		ErrPolicyAssetDenied:       "policy_asset_denied",
		ErrPolicyRecipientDenied:   "policy_recipient_denied",
		ErrPolicyPeriodCapExceeded: "policy_period_cap_exceeded",
		ErrPolicyCosignRequired:    "policy_cosign_required",
	} {
		if strings.Contains(m, needle) {
			return code
		}
	}

	if strings.Contains(m, "off-ledger key") {
		return ErrNotOwner
	}

	if strings.Contains(m, "scope_denied") || rePermission.MatchString(m) {
		return ErrScopeDenied
	}

	// BEFORE the NOT_OWNER block, and that placement is the point.
	// Activeledger 4.8.0 rejects a lapsed AUTHORITY with 1235 "Signature
	// Expired", distinct from the 1220 "Signature Incorrect" it raises for a
	// key that is not yours. Bucketing them together would tell a caller "that
	// is not your key" about a key that IS theirs and worked yesterday -
	// sending them to re-provision when they need to re-date.
	if strings.Contains(m, "signature expired") {
		return ErrExpired
	}

	if strings.Contains(m, "stake permission") ||
		strings.Contains(m, "incorrect signing key") ||
		strings.Contains(m, "afx missing") ||
		strings.Contains(m, "read-only and cannot") ||
		strings.Contains(m, "no owner found") ||
		strings.Contains(m, "no contract authority") ||
		strings.Contains(m, "no authority to void") ||
		// The repeat-payment guard's override: only the stake-100 owner key
		// may set repeat:true.
		strings.Contains(m, "repeat override needs the owner key") {
		return ErrNotOwner
	}

	if strings.Contains(m, "has expired") ||
		strings.Contains(m, "order expired") ||
		strings.Contains(m, "proposal expired") ||
		// scanner-web's REST refusal for an authority whose `expire` is
		// present but unparseable. It is ABOUT expiry, so the generic bucket
		// would tell a caller nothing about why a key they believe is live was
		// refused.
		strings.Contains(m, "expiry could not be read") {
		return ErrExpired
	}

	if strings.Contains(m, "is not a treasury proposal") ||
		strings.Contains(m, "not a proposal") ||
		strings.Contains(m, "proposal mismatched") ||
		reUnknownToken.MatchString(m) {
		return ErrNotFound
	}

	if strings.Contains(m, "is not in the token registry") ||
		strings.Contains(m, "is missing $stream") ||
		strings.Contains(m, "must be a decimal integer") ||
		strings.Contains(m, "decimal integer string") ||
		strings.Contains(m, "missing proposal to void") ||
		// The repeat-payment guard's own malformed-input checks.
		strings.Contains(m, "invalid repeat flag") ||
		strings.Contains(m, "invalid payment ref") {
		return ErrValidation
	}

	return ErrContractRejected
}

var (
	reHoldOwnerKey    = regexp.MustCompile(`(speed-?up|holdrelease|release|turn\w* (?:it )?off|disabl\w*|holdconfig)[^.]{0,60}needs? the owner key`)
	reHoldLocked      = regexp.MustCompile(`speed-?up (?:is )?locked`)
	reHoldCodeInvalid = regexp.MustCompile(`invalid (?:hold|speed-?up) code|(?:hold|speed-?up) code (?:is )?invalid`)
	reHoldNotActive   = regexp.MustCompile(`hold (?:is )?not active|hold (?:already|was already) (?:released|cancel)`)
	// reHeldUntil is a WITHDRAWAL_HELD refusal's release time.
	reHeldUntil = regexp.MustCompile(`(?i)(?:withdrawal|transfer|payment)\s+held\s+until\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)`)
	reHeldIs    = regexp.MustCompile(`withdrawal (?:is )?held`)
)

// classifyHoldMessage names the hold code a lower-cased rejection carries.
// Varnir.CryptoTransfer prefixes each hold refusal with its code; the
// wording patterns stay for older or hand-written messages.
func classifyHoldMessage(m string) (ErrorCode, bool) {
	switch {
	case strings.Contains(m, "hold_owner_key_required") || reHoldOwnerKey.MatchString(m):
		return ErrHoldOwnerKeyRequired, true
	case strings.Contains(m, "hold_speedup_locked") || reHoldLocked.MatchString(m):
		return ErrHoldSpeedupLocked, true
	case strings.Contains(m, "hold_code_invalid") || reHoldCodeInvalid.MatchString(m):
		return ErrHoldCodeInvalid, true
	case strings.Contains(m, "hold_not_active") || reHoldNotActive.MatchString(m):
		return ErrHoldNotActive, true
	case strings.Contains(m, "withdrawal_held") || reHeldUntil.MatchString(m) || reHeldIs.MatchString(m):
		return ErrWithdrawalHeld, true
	}
	return "", false
}

// ParseHeldUntil is the ISO release time a WITHDRAWAL_HELD refusal names,
// or "".
func ParseHeldUntil(message string) string {
	if m := reHeldUntil.FindStringSubmatch(message); m != nil {
		return m[1]
	}
	return ""
}

// newRejection builds an Error from a ledger rejection string.
func newRejection(message string) *Error {
	code := ClassifyRejection(message)
	e := &Error{
		Code:    code,
		Message: message,
		Policy:  IsPolicy(code),
		// Only transport failures are worth retrying unchanged; a contract
		// that refused will refuse the same transaction again.
		Retryable: code == ErrNodeUnreachable,
	}
	if code == ErrRepeatPayment {
		e.PriorUmid, e.PriorAt, _ = ParseRepeatRefusal(message)
	}
	if code == ErrWithdrawalHeld {
		e.HoldUntil = ParseHeldUntil(message)
	}
	return e
}
