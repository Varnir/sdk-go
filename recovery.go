package varnir

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Social recovery with guardian identities (Varnir.Recovery, scheme
// identity-v1). The contract, Varnir.Recovery, is
// the source of truth for every entry, field and refusal; this file is a port
// of the TypeScript SDK's src/recovery.ts and the VarnirClient recovery
// methods, held to the same bytes by tests/vectors/recovery-guardian.json.
//
// The owner names 3 to 10 guardian identities and a threshold
// (SetupRecovery); each guardian acknowledges (AcknowledgeGuardian). Someone
// who lost the key has a payer identity hold the bond (BondRecovery), then
// starts a recovery with a brand-new key (StartRecovery). Guardians approve
// with their own keys (ApproveRecovery) after checking the new key's
// fingerprint with the person. Once the threshold is met a 48-hour wait
// starts, during which the owner can cancel (CancelRecovery); after it,
// FinalizeRecovery moves the account to the new key.
//
// Every request goes straight to the ledger nodes (Options.LedgerNodes) and
// every read comes from them, never from a gateway, so recovery keeps working
// without Varnir's gateways. A read needs 2 agreeing nodes; one that cannot
// get them fails NODE_UNREACHABLE, never "no recovery".

// RecoveryScheme is the only configuration scheme the contract accepts:
// guardians are Varnir identity ids.
const RecoveryScheme = "identity-v1"

// The domain tags of the signed statements, as the contract's DOMAIN_*
// constants: one entry's statement never reads as another's.
const (
	RecoveryDomainApprove     = "varnir.recovery.approve.v1"
	RecoveryDomainWithdraw    = "varnir.recovery.withdraw.v1"
	RecoveryDomainAcknowledge = "varnir.recovery.acknowledge.v1"
	RecoveryDomainBond        = "varnir.recovery.bond.v1"
)

const (
	// RecoveryMinGuardians, RecoveryMaxGuardians, RecoveryMinThreshold: at
	// least 3 guardians, at most 10, threshold from 2 to the count minus 1.
	RecoveryMinGuardians = 3
	RecoveryMaxGuardians = 10
	RecoveryMinThreshold = 2
	// RecoveryStatementWindowMs: a signed approve or withdraw statement's
	// expiresAt must be at most this far ahead of the ledger's clock.
	RecoveryStatementWindowMs = 60 * 60 * 1000
	// RecoveryStatementTTLMs is what this client signs: 50 minutes,
	// comfortably inside the window so node clock skew does not refuse it.
	RecoveryStatementTTLMs = 50 * 60 * 1000
	// RecoveryBondHoldMs: a bond hold lasts this long; StartRecovery must
	// take it before then.
	RecoveryBondHoldMs = 60 * 60 * 1000
	// RecoveryWaitMs: from the threshold being met to finalAt, the owner's
	// window to cancel.
	RecoveryWaitMs = 48 * 60 * 60 * 1000
	// RecoveryBondRefundPercent: on a completed recovery this share of the
	// bond is added to the recovered account; the rest is burnt.
	RecoveryBondRefundPercent = 90
	// RecoveryBondMinCredits and RecoveryBondMaxCredits bound the bond
	// (credits; 1 credit = US$0.01). The amount in force is contract data.
	RecoveryBondMinCredits = 10_000
	RecoveryBondMaxCredits = 100_000
)

// recoveryRecordStreamName is what Varnir.Recovery names a record stream
// after (newActivityStream("recovery", publicKey)).
const recoveryRecordStreamName = "recovery"

// recoveryNowMs is the clock the recovery statements read (ms since the
// epoch). A variable so a test can fix it.
var recoveryNowMs = func() int64 { return time.Now().UnixMilli() }

var recoveryIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RecoverySha256 is sha256 hex of a UTF-8 string, as the contract's
// this.sha256.
func RecoverySha256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// recoveryJSON is JSON.stringify of a list of strings and whole numbers.
func recoveryJSON(items []any) string {
	s, err := CanonicalJSONSorted(items)
	if err != nil {
		panic(err) // strings and ints only: cannot fail
	}
	return s
}

// RecoveryCarryKeysHash is what a guardian signs for the carried keys:
// sha256 of the JSON of the list, sorted.
func RecoveryCarryKeysHash(carryKeys []string) string {
	sorted := append([]string{}, carryKeys...)
	sort.Strings(sorted)
	items := make([]any, len(sorted))
	for i, k := range sorted {
		items[i] = k
	}
	return RecoverySha256(recoveryJSON(items))
}

func recoveryRefuse(message string) *Error {
	return &Error{Code: ErrValidation, Message: message}
}

func requireRecoveryID(value, what string) error {
	if !recoveryIDPattern.MatchString(value) {
		return recoveryRefuse(what + " must be a Varnir identity or stream id (64 lower-case hex).")
	}
	return nil
}

// RecoveryGuardianSet is a guardian configuration: 3 to 10 distinct guardian
// identity ids (none the owner's own) and a threshold from 2 to the count
// minus 1. Nothing else: a recovery setup is public on the ledger and
// permanent, so it never carries an email.
type RecoveryGuardianSet struct {
	Guardians []string
	Threshold int
}

// guardianSet checks a guardian set before anything is signed. The contract
// checks all of it again, and also that each guardian is an existing,
// eligible identity.
func guardianSet(method, owner string, set RecoveryGuardianSet) ([]string, error) {
	g := set.Guardians
	if len(g) < RecoveryMinGuardians || len(g) > RecoveryMaxGuardians {
		return nil, recoveryRefuse(fmt.Sprintf("%s needs %d to %d guardians.", method, RecoveryMinGuardians, RecoveryMaxGuardians))
	}
	for i, id := range g {
		if err := requireRecoveryID(id, method+": each guardian"); err != nil {
			return nil, err
		}
		for _, earlier := range g[:i] {
			if earlier == id {
				return nil, recoveryRefuse(fmt.Sprintf("%s: guardian %s is listed twice.", method, id))
			}
		}
		if id == owner {
			return nil, recoveryRefuse(method + ": an identity cannot be its own guardian.")
		}
	}
	if set.Threshold < RecoveryMinThreshold || set.Threshold > len(g)-1 {
		return nil, recoveryRefuse(fmt.Sprintf("%s: the threshold must be a whole number from %d to %d (the guardian count minus 1).",
			method, RecoveryMinThreshold, len(g)-1))
	}
	return append([]string{}, g...), nil
}

// requirePayerAndTarget: both identity ids, and never the same one (the
// contract refuses it too).
func requirePayerAndTarget(method, payer, target string) error {
	if err := requireRecoveryID(target, method+": the identity being recovered"); err != nil {
		return err
	}
	if err := requireRecoveryID(payer, method+": the payer"); err != nil {
		return err
	}
	if payer == target {
		return recoveryRefuse(method + ": the payer must be a different identity from the one being recovered.")
	}
	return nil
}

func streamRef(id string) *al.Object { return al.NewObject().Set("$stream", id) }

func recoveryISO(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

// RecoveryIO is one entry's input ($i) and output ($o).
type RecoveryIO struct {
	I *al.Object
	O *al.Object
}

// ── inputs, one per entry ──────────────────────────────────────────────────

// RecoverySetupInput is `setup`'s $i, signed by the owner's single stake-100
// key.
func RecoverySetupInput(owner string, set RecoveryGuardianSet) (*al.Object, error) {
	guardians, err := guardianSet("setupRecovery", owner, set)
	if err != nil {
		return nil, err
	}
	return al.NewObject().Set("owner", streamRef(owner).
		Set("scheme", RecoveryScheme).
		Set("guardians", stringValues(guardians)).
		Set("threshold", set.Threshold)), nil
}

// RecoveryUpdate is UpdateRecovery's argument: a new guardian set (applied
// after 48 hours), or Revert alone to drop a staged change.
type RecoveryUpdate struct {
	Guardians []string
	Threshold int
	Revert    bool
}

// RecoveryUpdateInput is `update`'s $i, signed by the owner.
func RecoveryUpdateInput(owner string, update RecoveryUpdate) (*al.Object, error) {
	if update.Revert {
		if update.Guardians != nil || update.Threshold != 0 {
			return nil, recoveryRefuse("updateRecovery: a revert carries only {revert: true}.")
		}
		return al.NewObject().Set("owner", streamRef(owner).Set("revert", true)), nil
	}
	guardians, err := guardianSet("updateRecovery", owner, RecoveryGuardianSet{Guardians: update.Guardians, Threshold: update.Threshold})
	if err != nil {
		return nil, err
	}
	return al.NewObject().Set("owner", streamRef(owner).
		Set("scheme", RecoveryScheme).
		Set("guardians", stringValues(guardians)).
		Set("threshold", update.Threshold)), nil
}

// RecoveryDisableInput is `disable`'s $i, signed by the owner: turns
// recovery off after 48 hours.
func RecoveryDisableInput(owner string) *al.Object {
	return al.NewObject().Set("owner", streamRef(owner))
}

// RecoveryAcknowledgeInput is `acknowledge`, signed by the guardian: bound
// to the owner's config version and the umid of the setup or update that
// made it.
func RecoveryAcknowledgeInput(guardian, owner string, configVersion int, setupUmid string) RecoveryIO {
	return RecoveryIO{
		I: al.NewObject().Set("guardian", streamRef(guardian).
			Set("domain", RecoveryDomainAcknowledge).
			Set("owner", owner).
			Set("configVersion", configVersion).
			Set("setupUmid", setupUmid)),
		O: al.NewObject().Set("owner", streamRef(owner)),
	}
}

// RecoveryBondInput is `bond`'s $i, signed by the payer: holds credits (the
// bond in force) for a recovery of target by the key whose on-wire public key
// is newPublicKey (the hold is bound to its sha256). notAfter is 55 minutes
// from now, inside the contract's 1-hour limit.
func RecoveryBondInput(payer, newPublicKey, target string, credits int64, now int64) (*al.Object, error) {
	if err := requirePayerAndTarget("bondRecovery", payer, target); err != nil {
		return nil, err
	}
	if credits < RecoveryBondMinCredits || credits > RecoveryBondMaxCredits {
		return nil, recoveryRefuse(fmt.Sprintf("bondRecovery: the bond must be a whole number of credits from %d to %d; got %d.",
			RecoveryBondMinCredits, RecoveryBondMaxCredits, credits))
	}
	if newPublicKey == "" {
		return nil, recoveryRefuse("bondRecovery: give the recovery's new public key.")
	}
	return al.NewObject().Set("payer", streamRef(payer).
		Set("domain", RecoveryDomainBond).
		Set("keyHash", RecoverySha256(newPublicKey)).
		Set("target", target).
		Set("credits", credits).
		Set("notAfter", now+RecoveryBondHoldMs-5*60*1000)), nil
}

// RecoveryReleaseBondInput is `releaseBond`'s $i, signed by the payer: gives
// an untaken bond hold back.
func RecoveryReleaseBondInput(payer string) *al.Object {
	return al.NewObject().Set("payer", streamRef(payer))
}

// RecoveryStartInput is `start`, self-signed by the new key ($selfsign,
// signature under "otk"), naming the payer whose hold it takes. A nil
// carryKeys is sent as [].
func RecoveryStartInput(newPublicKey, keyType, target, payer string, carryKeys []string) (RecoveryIO, error) {
	if err := requirePayerAndTarget("startRecovery", payer, target); err != nil {
		return RecoveryIO{}, err
	}
	return RecoveryIO{
		I: al.NewObject().Set("otk", al.NewObject().
			Set("publicKey", newPublicKey).
			Set("type", keyType).
			Set("target", target).
			Set("carryKeys", stringValues(carryKeys))),
		O: al.NewObject().Set("target", streamRef(target)).Set("payer", streamRef(payer)),
	}, nil
}

// RecoveryApproveArgs is what a guardian's approval names.
type RecoveryApproveArgs struct {
	Guardian string
	Record   string
	// NewPublicKey is the record's new public key, as stored on the record
	// (newKey.public).
	NewPublicKey string
	Target       string
	// CarryKeys is the record's carryKeys.
	CarryKeys []string
	// Epoch is the guardian's withdraw count on the record (RecoveryEpochOf).
	Epoch int
	// Now is ms since the epoch; the statement expires
	// RecoveryStatementTTLMs later.
	Now int64
}

// RecoveryApproveStatement is `approve`'s input and output, and Body: the
// hash the contract stores for this approval and a later withdraw must name.
type RecoveryApproveStatement struct {
	RecoveryIO
	Body string
}

// RecoveryApproveInput is `approve`, signed by the guardian.
func RecoveryApproveInput(a RecoveryApproveArgs) RecoveryApproveStatement {
	newKey := RecoverySha256(a.NewPublicKey)
	carry := RecoveryCarryKeysHash(a.CarryKeys)
	expiresAt := recoveryISO(a.Now + RecoveryStatementTTLMs)
	statement := streamRef(a.Guardian).
		Set("domain", RecoveryDomainApprove).
		Set("record", a.Record).
		Set("newKey", newKey).
		Set("target", a.Target).
		Set("carryKeys", carry).
		Set("epoch", a.Epoch).
		Set("expiresAt", expiresAt)
	body := RecoverySha256(recoveryJSON([]any{a.Guardian, RecoveryDomainApprove, a.Record, newKey, a.Target, carry, a.Epoch, expiresAt}))
	return RecoveryApproveStatement{
		RecoveryIO: RecoveryIO{
			I: al.NewObject().Set("guardian", statement),
			O: al.NewObject().Set("record", streamRef(a.Record)).Set("target", streamRef(a.Target)),
		},
		Body: body,
	}
}

// RecoveryCancelInput is `cancel` (the owner's veto), signed by the target's
// single stake-100 key.
func RecoveryCancelInput(owner, record string) RecoveryIO {
	return RecoveryIO{I: al.NewObject().Set("owner", streamRef(owner)), O: al.NewObject().Set("record", streamRef(record))}
}

// RecoveryFinalizeInput is `finalize`, signed by the new key on the record
// stream, once finalAt has passed.
func RecoveryFinalizeInput(record, target string) RecoveryIO {
	return RecoveryIO{I: al.NewObject().Set("record", streamRef(record)), O: al.NewObject().Set("target", streamRef(target))}
}

// RecoveryExpireInput is `expire`, signed by the new key on the record
// stream, once a record still awaiting approvals is past expiresAt.
func RecoveryExpireInput(record, target string) RecoveryIO {
	return RecoveryIO{I: al.NewObject().Set("record", streamRef(record)), O: al.NewObject().Set("target", streamRef(target))}
}

// RecoveryTxBody is one unsigned Varnir.Recovery transaction body, fields in
// the order the reference signs them. contract is "<id>@<version>"; a nil o
// leaves $o out.
func RecoveryTxBody(contract, namespace, entry string, i, o *al.Object, expire int64) *al.Object {
	tx := al.NewObject().
		Set("$namespace", namespace).
		Set("$contract", contract).
		Set("$entry", entry).
		Set("$expire", expire).
		Set("$i", i)
	if o != nil {
		tx.Set("$o", o)
	}
	return tx
}

// ── what the ledger stores ──────────────────────────────────────────────────

// RecoveryConfig is the `recovery` block on an identity's state.
type RecoveryConfig struct {
	// Scheme is identity-v1 for a configuration of the current contract;
	// empty for an old emailed-code one or a disabled one.
	Scheme string `json:"scheme,omitempty"`
	// Guardians are guardian identity ids.
	Guardians     []string `json:"guardians,omitempty"`
	Threshold     int      `json:"threshold,omitempty"`
	GuardianCount int      `json:"guardianCount,omitempty"`
	Version       int      `json:"version"`
	// versionAbsent is set when the ledger document had no version: acks
	// then never count (the reference needs an integer version).
	versionAbsent bool
	// SetupUmid is the umid of the setup or update that made this version:
	// an acknowledgement names it.
	SetupUmid string `json:"setupUmid,omitempty"`
	// Acks maps a guardian id to the config version it acknowledged.
	Acks map[string]int `json:"acks,omitempty"`
	// Pending is a change staged by UpdateRecovery or DisableRecovery,
	// applied once EffectiveAt passes (frozen while a recovery is active).
	Pending *RecoveryPending `json:"pending,omitempty"`
	// Active is the open recovery record's id.
	Active string `json:"active,omitempty"`
	// Frozen is true while a recovery has met its threshold and is in its
	// 48-hour wait.
	Frozen       bool   `json:"frozen,omitempty"`
	LastClosedAt string `json:"lastClosedAt,omitempty"`
	// Enabled is set only on an old emailed-code configuration, which the
	// contract no longer accepts.
	Enabled bool `json:"enabled,omitempty"`
}

// UnmarshalJSON notes a missing version, which Go would read as 0.
func (c *RecoveryConfig) UnmarshalJSON(data []byte) error {
	type plain RecoveryConfig
	var raw struct {
		plain
		Version *int `json:"version"`
	}
	err := json.Unmarshal(data, &raw)
	*c = RecoveryConfig(raw.plain)
	c.versionAbsent = raw.Version == nil
	if raw.Version != nil {
		c.Version = *raw.Version
	}
	return err
}

// RecoveryPending is a configuration change staged behind the 48-hour delay.
type RecoveryPending struct {
	Guardians     []string `json:"guardians,omitempty"`
	Threshold     *int     `json:"threshold,omitempty"`
	GuardianCount int      `json:"guardianCount,omitempty"`
	Disable       bool     `json:"disable,omitempty"`
	EffectiveAt   string   `json:"effectiveAt"`
	Umid          string   `json:"umid,omitempty"`
}

// UnmarshalJSON reads a pending change off the ledger. A threshold that is
// not a whole number is no threshold, so EffectiveRecoveryConfig drops the
// change as the reference does (Go would otherwise keep a zero).
func (p *RecoveryPending) UnmarshalJSON(data []byte) error {
	type plain RecoveryPending
	var raw struct {
		plain
		Threshold json.RawMessage `json:"threshold,omitempty"`
	}
	err := json.Unmarshal(data, &raw)
	*p = RecoveryPending(raw.plain)
	p.Threshold = nil
	var n int
	if len(raw.Threshold) > 0 && json.Unmarshal(raw.Threshold, &n) == nil {
		p.Threshold = &n
	}
	return err
}

// RecoveryApproval is one guardian's approval on a record.
type RecoveryApproval struct {
	At   string `json:"at"`
	Umid string `json:"umid"`
	// Key is the hash of the key that signed it.
	Key string `json:"key"`
	// Body is what a withdraw must name.
	Body      string `json:"body"`
	ExpiresAt string `json:"expiresAt"`
}

// RecoveryNewKey is a record's new key.
type RecoveryNewKey struct {
	Public string `json:"public"`
	Type   string `json:"type"`
}

// RecoveryBond is the bond a record took.
type RecoveryBond struct {
	Payer    string `json:"payer"`
	Credits  int64  `json:"credits"`
	KeyHash  string `json:"keyHash"`
	HoldUmid string `json:"holdUmid"`
	TakenAt  string `json:"takenAt"`
	// Outcome is "burnt" or "refunded" once the record closes.
	Outcome  string `json:"outcome,omitempty"`
	Burnt    *int64 `json:"burnt,omitempty"`
	Refunded *int64 `json:"refunded,omitempty"`
}

// RecoveryRecord is a recovery record: the stream StartRecovery creates,
// owned by the new key.
type RecoveryRecord struct {
	ID          string         `json:"id"`
	Scheme      string         `json:"scheme"`
	Target      string         `json:"target"`
	NewKey      RecoveryNewKey `json:"newKey"`
	NewIdentity string         `json:"newIdentity"`
	CarryKeys   []string       `json:"carryKeys"`
	// Status is awaiting-approvals, waiting, completed, cancelled or expired.
	Status         string                      `json:"status"`
	StartedAt      string                      `json:"startedAt"`
	ExpiresAt      string                      `json:"expiresAt"`
	ThresholdMetAt string                      `json:"thresholdMetAt,omitempty"`
	FinalAt        string                      `json:"finalAt,omitempty"`
	Guardians      []string                    `json:"guardians"`
	Threshold      int                         `json:"threshold"`
	GuardianCount  int                         `json:"guardianCount"`
	ConfigVersion  int                         `json:"configVersion"`
	Approvals      map[string]RecoveryApproval `json:"approvals"`
	// Withdrawals maps a guardian id to its withdraw count, as stored (read
	// it with RecoveryEpochOf).
	Withdrawals  map[string]any `json:"withdrawals"`
	Bond         *RecoveryBond  `json:"bond,omitempty"`
	ClosedAt     string         `json:"closedAt,omitempty"`
	ClosedReason string         `json:"closedReason,omitempty"`
}

// IsRecoveryConfigured reports whether config is a guardian configuration
// the current contract accepts.
func IsRecoveryConfigured(config *RecoveryConfig) bool {
	return config != nil && config.Scheme == RecoveryScheme && config.Guardians != nil
}

// EffectiveRecoveryConfig is the configuration in force at now (ms), as the
// contract's effective() reads it: a staged change whose effectiveAt has
// passed is applied (unless a recovery is active), starting a new version
// with no acknowledgements. An acknowledgement must name this version and
// its SetupUmid, even before the next owner transaction writes it. config is
// not changed.
func EffectiveRecoveryConfig(config *RecoveryConfig, now int64) *RecoveryConfig {
	if config == nil {
		return nil
	}
	if !IsRecoveryConfigured(config) || config.Pending == nil || config.Active != "" {
		return config
	}
	// An effectiveAt that does not parse never holds a change back (the
	// reference's NaN comparison).
	if at, err := time.Parse(time.RFC3339Nano, config.Pending.EffectiveAt); err == nil && now < at.UnixMilli() {
		return config
	}
	pending := config.Pending
	base := &RecoveryConfig{Version: config.Version + 1, LastClosedAt: config.LastClosedAt}
	if pending.Disable {
		return base
	}
	if pending.Guardians == nil || pending.Threshold == nil {
		kept := *config
		kept.Pending = nil
		return &kept
	}
	base.Scheme = RecoveryScheme
	base.Guardians = append([]string{}, pending.Guardians...)
	base.Threshold = *pending.Threshold
	base.GuardianCount = len(pending.Guardians)
	base.SetupUmid = pending.Umid
	base.Acks = map[string]int{}
	return base
}

// AcknowledgedGuardians are the guardians that acknowledged the
// configuration's current version. A wallet shows the identity as protected
// only once at least the threshold of them have: acknowledging is not
// required for approvals to count, but it shows the guardian's key works and
// that it agreed.
func AcknowledgedGuardians(config *RecoveryConfig) []string {
	out := []string{}
	if !IsRecoveryConfigured(config) || config.versionAbsent {
		return out
	}
	for _, g := range config.Guardians {
		if v, ok := config.Acks[g]; ok && v == config.Version {
			out = append(out, g)
		}
	}
	return out
}

// IsRecoveryProtected reports whether at least the threshold of guardians
// acknowledged the current version (see AcknowledgedGuardians).
func IsRecoveryProtected(config *RecoveryConfig) bool {
	return IsRecoveryConfigured(config) && len(AcknowledgedGuardians(config)) >= config.Threshold
}

// RecoveryEpochOf is the epoch a guardian's next approval must name: its
// withdraw count on the record; absent or malformed is 0.
func RecoveryEpochOf(record *RecoveryRecord, guardian string) int {
	if record == nil {
		return 0
	}
	var f float64
	switch n := record.Withdrawals[guardian].(type) {
	case float64:
		f = n
	case json.Number:
		parsed, err := n.Float64()
		if err != nil {
			return 0
		}
		f = parsed
	case int:
		f = float64(n)
	case int64:
		f = float64(n)
	default:
		return 0
	}
	if f != math.Trunc(f) || f <= 0 || f > math.MaxInt32 {
		return 0
	}
	return int(f)
}

// RecoveryBondSplit is how a bond of credits is split when the recovery
// completes: refund is added to the recovered account, burnt is destroyed.
func RecoveryBondSplit(credits int64) (refund, burnt int64) {
	refund = credits * RecoveryBondRefundPercent / 100
	return refund, credits - refund
}

// ── the contract's refusals, in plain words ─────────────────────────────────

// RecoveryRefusalKind is one kind of Varnir.Recovery refusal: the contract
// texts that identify it (each a substring of the refusal) and the reason to
// show a person.
type RecoveryRefusalKind struct {
	Kind   string
	Match  []string
	Reason string
}

// RecoveryRefusals is every kind, in the order RecoveryRefusal tries them.
var RecoveryRefusals = []RecoveryRefusalKind{
	{"alreadySetUp", []string{"Recovery setup - already set up"}, "Recovery is already set up on this identity. Change the guardians with an update instead."},
	{"notSetUp", []string{"recovery is not set up"}, "Recovery is not set up on this identity."},
	{"emailedCodeConfig", []string{"emailed-code guardians are no longer supported"}, "This identity still has the old email guardians, which no longer work. The owner must set up guardian identities."},
	{"emailRefused", []string{"email fields are refused"}, "Guardians are Varnir identities. An email address is never accepted."},
	{"invalidGuardianSet", []string{"Recovery setup - between", "Recovery setup - each guardian", "Recovery setup - duplicate guardian", "Recovery setup - the owner cannot guard itself", "Recovery setup - threshold must be", "Recovery setup - scheme must be", "Recovery setup - unknown field"},
		fmt.Sprintf("Choose %d to %d different guardian identities, not your own, and a threshold from %d to the number of guardians minus 1.", RecoveryMinGuardians, RecoveryMaxGuardians, RecoveryMinThreshold)},
	{"guardianNotEligible", []string{"Recovery - guardian "}, "One of the guardians cannot act as a guardian (not an ordinary identity with one owner key, recovered, frozen or a Varnir service). Choose another."},
	{"guardianKey", []string{"a guardian signs with its single stake-100 owner key alone"}, "A guardian must sign with its own owner key. Agent, scoped and co-sign keys can't."},
	{"ownerKey", []string{"Recovery cancel - requires the identity's single live stake-100 owner key", "Recovery - requires the identity's stake-100 owner key"}, "Only the identity's owner key can do this."},
	{"recoveryActive", []string{"a recovery is already active on this identity", "refused while a recovery is active"}, "A recovery is already in progress on this identity."},
	{"cooldown", []string{"cooldown: wait 24h"}, "A recovery closed less than 24 hours ago. Try again after the 24-hour cooldown."},
	{"frozen", []string{"Identity frozen - a social recovery is in its 48h waiting period"}, "This identity is frozen while a recovery is in its 48-hour wait."},
	{"configChanged", []string{"Recovery acknowledge - the configuration is now version", "Recovery acknowledge - setupUmid does not name"}, "The owner's guardian list has changed. Read it again and acknowledge the current version."},
	{"alreadyAcknowledged", []string{"already acknowledged at this version"}, "You have already acknowledged this guardian list."},
	{"notGuardian", []string{"Recovery approve - not a guardian of this recovery", "Recovery acknowledge - not a guardian of this identity"}, "This identity is not one of the guardians."},
	{"noBondConfigured", []string{"Recovery bond - no bond amount is configured", "Recovery start - recovery is not configured (no bond amount)"}, "Recovery is not open on this network yet: no bond amount is set."},
	{"bondAmountChanged", []string{"Recovery bond - the bond in force is", "Recovery start - the payer's bond is not the"}, "The bond amount has changed. Read it again; release the old hold if there is one, then bond again."},
	{"bondRequestExpired", []string{"Recovery bond - the signed request has expired", "Recovery bond - notAfter is too far ahead"}, "The bond request expired before it reached the ledger. Sign it again."},
	{"bondHoldOpen", []string{"a bond hold is already open"}, "The payer already holds a bond. Release it before holding another."},
	{"bondKeyUsed", []string{"a recovery already took a bond for that key"}, "A recovery already used a bond for this key. Make a fresh key."},
	{"noBondHold", []string{"the payer holds no recovery bond", "Recovery releaseBond - no bond hold is open"}, "The payer holds no bond. The payer must hold the bond before the recovery starts."},
	{"bondMismatch", []string{"the payer's bond is bound to another key", "the payer's bond is bound to another target"}, "The payer's bond is for another key or another identity. Release it and bond again."},
	{"bondHoldExpired", []string{"the payer's bond hold has expired"}, "The payer's bond hold has expired (it lasts one hour). Release it and bond again."},
	{"payerIsTarget", []string{"the payer cannot be the identity being recovered"}, "The payer must be a different identity from the one being recovered."},
	{"memberPayer", []string{"the payer belongs to a tenancy; only a hub identity can pay a recovery bond"}, "The payer belongs to a tenancy. Only a Varnir identity outside a tenancy can pay a recovery bond."},
	{"notEnoughCredits", []string{"Credits - not enough credits"}, "The payer does not have enough credits for the bond."},
	{"keyHasIdentity", []string{"that key already has an identity"}, "This key already has an identity. Make a fresh key for the recovery and never onboard it."},
	{"carryKeys", []string{"Recovery start - carryKeys"}, "The keys to carry over are not valid: name only the identity's own non-owner keys, including every co-sign key and the treasury key."},
	{"statementExpired", []string{"the signed statement has expired", "expiresAt is more than 1 hour ahead", "expiresAt must be an ISO time"}, "The signed statement expired before it reached the ledger. Sign it again."},
	{"alreadyApproved", []string{"Recovery approve - this guardian already approved"}, "This guardian has already approved this recovery."},
	{"sameSigningKey", []string{"that signing key already approved for another guardian"}, "The same key already approved as another guardian. Each guardian must use its own key."},
	{"oldEpoch", []string{"Recovery approve - the statement names epoch"}, "This approval was signed before the guardian withdrew. Sign a new approval."},
	{"statementMismatch", []string{"the statement names another record", "the statement or $o.target names another target", "the statement names another new key", "the statement names other carried keys", "the statement names another approval", "$o.owner is not the identity named in the statement"},
		"The signed statement does not match the recovery on the ledger. Read the recovery again and sign afresh."},
	{"notAwaiting", []string{"the threshold is met; only the owner's cancel can stop this recovery now"}, "Enough guardians have approved. Only the owner can stop this recovery now."},
	{"noApproval", []string{"this guardian has no approval to withdraw"}, "This guardian has no approval to withdraw."},
	{"sessionExpired", []string{"session expired; submit an expire transaction"}, "This recovery has passed its 7 days and can only be closed as expired."},
	{"notExpired", []string{"Recovery expire - not expired"}, "This recovery has not expired yet."},
	{"notWaiting", []string{"Recovery finalize - record is not waiting"}, "This recovery is not in its waiting period, so it cannot be completed."},
	{"finalAtNotReached", []string{"Recovery finalize - finalAt has not been reached"}, "The 48-hour wait has not ended yet."},
	{"recordNotOpen", []string{"record is not open", "is not a guardian-key recovery record", "Recovery - not this identity's active recovery"}, "This recovery is closed or is not the active recovery of that identity."},
	{"removedEntry", []string{"was removed with the emailed codes"}, "Emailed recovery codes are gone. Guardians approve with their own Varnir keys."},
}

// RecoveryRefusalReason is a recognised Varnir.Recovery refusal.
type RecoveryRefusalReason struct {
	Kind    string `json:"kind"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// RecoveryRefusal is the plain reason for a Varnir.Recovery refusal message,
// or nil when it is not one. The first matching kind wins, in
// RecoveryRefusals order.
func RecoveryRefusal(message string) *RecoveryRefusalReason {
	if message == "" {
		return nil
	}
	for _, r := range RecoveryRefusals {
		for _, m := range r.Match {
			if strings.Contains(message, m) {
				return &RecoveryRefusalReason{Kind: r.Kind, Reason: r.Reason, Message: message}
			}
		}
	}
	return nil
}

// RecoveryRefusalOf is RecoveryRefusal of an error a recovery method
// returned (a ledger rejection carries the contract's text in its message).
func RecoveryRefusalOf(err error) *RecoveryRefusalReason {
	if err == nil {
		return nil
	}
	var verr *Error
	if e, ok := err.(*Error); ok {
		verr = e
	}
	if verr != nil {
		return RecoveryRefusal(verr.Message)
	}
	return RecoveryRefusal(err.Error())
}

// RecoveryIDs computes, locally, the recovery record id and the new
// identity id a public key would get: sha256(publicKey + "recovery") and
// sha256(publicKey + "identity") over the untagged on-wire key, exactly as
// Varnir.Recovery's start names them.
func RecoveryIDs(publicKey string) (recordID, newIdentity string, err error) {
	_, onWire, err := OnWirePublicKey(publicKey)
	if err != nil {
		return "", "", &Error{Code: ErrValidation, Message: err.Error()}
	}
	identity, err := ComputeIdentity(onWire)
	if err != nil {
		return "", "", &Error{Code: ErrValidation, Message: err.Error()}
	}
	return RecoverySha256(onWire + recoveryRecordStreamName), identity, nil
}

// ── the client ─────────────────────────────────────────────────────────────

// requireRecovery is the Varnir.Recovery reference, or the error naming what
// to set.
func (c *Client) requireRecovery(action string) (string, error) {
	return c.requireContract(action, c.RecoveryContract, "RecoveryContract")
}

func requireRecoveryNodes(action string, nodes []string) error {
	if len(nodes) == 0 {
		return &Error{Code: ErrValidation, Message: action + " sends to and reads from the ledger nodes themselves: pass Options.LedgerNodes (the public node URLs, in node order)."}
	}
	return nil
}

// recoveryExpire is the $expire a recovery transaction carries: the recovery
// clock (the one its statements read) plus ExpireAfter, as the reference
// stamps both from one clock.
func (c *Client) recoveryExpire() Expire {
	return recoveryNowMs() + c.ExpireAfter.Milliseconds()
}

// recoveryEnvelope is the envelope in the reference's recovery order:
// {$tx, $sigs}, and {$selfsign, $tx, $sigs} for start. The signature covers
// $tx alone, so the order is for byte-identical requests, not validity.
func recoveryEnvelope(selfSign bool, tx *al.Object, sigKey, signature string) *al.Object {
	env := al.NewObject()
	if selfSign {
		env.Set("$selfsign", true)
	}
	return env.Set("$tx", tx).Set("$sigs", al.NewObject().Set(sigKey, signature))
}

// sendRecoveryTx signs a Varnir.Recovery transaction with this client's key,
// keyed by this identity, and sends it to the ledger nodes. $expire is
// stamped before signing, in the field order the reference sends.
func (c *Client) sendRecoveryTx(ctx context.Context, action, entry string, i, o *al.Object) (string, error) {
	contract, err := c.requireRecovery(action)
	if err != nil {
		return "", err
	}
	if err := requireRecoveryNodes(action, c.LedgerNodes); err != nil {
		return "", err
	}
	tx := RecoveryTxBody(contract, c.Namespace, entry, i, o, c.recoveryExpire())
	signature, err := c.sign(tx)
	if err != nil {
		return "", err
	}
	res, err := c.Transport.submitVia(ctx, c.LedgerNodes, recoveryEnvelope(false, tx, c.Identity, signature))
	if err != nil {
		return "", err
	}
	if res.UMID == "" {
		return "", &Error{Code: ErrOutcomeUnknown, Message: fmt.Sprintf("The ledger accepted the %s but returned no transaction id to track it by.", action)}
	}
	return res.UMID, nil
}

// recoveryQuorum is the number of agreeing ledger nodes a recovery read
// needs: at least 2 (no testnet exception, and never the gateway fallback).
// Only Options.AllowSingleNodeRecoveryReads lowers it to NodeReadQuorum.
//
// It covers the epoch a guardian signs, the record fields it signs, the
// owner's config version and setupUmid, the acknowledgements behind
// IsRecoveryProtected, the active recovery and the bond in force: one lying
// node cannot set any of them alone.
func (c *Client) recoveryQuorum() int {
	q := c.NodeReadQuorum
	if q < 1 {
		q = DefaultNodeReadQuorum
	}
	if c.AllowSingleNodeRecoveryReads || q >= 2 {
		return q
	}
	return 2
}

// readRecoveryStream is one stream's state from recoveryQuorum agreeing
// ledger nodes, or nil when they agree it does not exist. A read that failed
// or on which the nodes disagree is a retryable NODE_UNREACHABLE (nothing has
// been signed or sent); fewer nodes than the agreement needs is VALIDATION.
func (c *Client) readRecoveryStream(ctx context.Context, action, id string) (map[string]any, error) {
	need := c.recoveryQuorum()
	if have := len(c.LedgerNodes); have < need {
		return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf(
			"%s: give at least %d ledger nodes (recovery reads need %d agreeing nodes; Options.AllowSingleNodeRecoveryReads is only for a private dev/test ledger). Got %d.",
			action, need, need, have)}
	}
	reads, err := readStreamsFromNodes(ctx, c.Transport.HTTP, c.LedgerNodes, []string{id}, need, c.NodeReadTimeout)
	if err != nil {
		return nil, err
	}
	r := reads[id]
	if r.OK {
		return r.Doc, nil
	}
	return nil, &Error{Code: ErrNodeUnreachable, Retryable: true,
		Message: fmt.Sprintf("%s could not read %s from %d agreeing ledger nodes, so nothing was sent: %s", action, id, need, r.Reason)}
}

// decodeInto fills out from a node-read value. A field of the wrong type is
// left at its zero value, the rest is still read: a malformed field must not
// hide the others.
func decodeInto(value any, out any) {
	raw, err := json.Marshal(value)
	if err != nil {
		return
	}
	_ = json.Unmarshal(raw, out)
}

// asRecoveryRecord is a record of the current contract, or nil for anything
// else (a missing stream, an emailed-code record, no target).
func asRecoveryRecord(id string, doc map[string]any) *RecoveryRecord {
	if doc == nil || doc["scheme"] != RecoveryScheme {
		return nil
	}
	if target, ok := doc["target"].(string); !ok || target == "" {
		return nil
	}
	if _, ok := doc["guardians"].([]any); !ok {
		return nil
	}
	record := &RecoveryRecord{}
	decodeInto(doc, record)
	record.ID = id
	return record
}

// requireRecoveryRecord is the record action acts on: NOT_FOUND when it is
// not one, NODE_UNREACHABLE when the read failed.
func (c *Client) requireRecoveryRecord(ctx context.Context, action, recordID string) (*RecoveryRecord, error) {
	doc, err := c.readRecoveryStream(ctx, action, recordID)
	if err != nil {
		return nil, err
	}
	record := asRecoveryRecord(recordID, doc)
	if record == nil {
		return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf("%s: %s is not a guardian-key recovery record on the ledger.", action, recordID)}
	}
	return record, nil
}

// SetupRecovery turns social recovery on for this identity, at once: 3 to 10
// guardian identity ids and a threshold from 2 to the guardian count minus 1.
// Signed with this identity's owner key. The contract refuses it when
// recovery is already set up (use UpdateRecovery) or a recovery is active.
// Each guardian should then acknowledge (AcknowledgeGuardian); a wallet shows
// the identity as protected only once threshold of them have
// (IsRecoveryProtected).
func (c *Client) SetupRecovery(ctx context.Context, set RecoveryGuardianSet) (string, error) {
	input, err := RecoverySetupInput(c.Identity, set)
	if err != nil {
		return "", err
	}
	return c.sendRecoveryTx(ctx, "setupRecovery", "setup", input, nil)
}

// UpdateRecovery stages a new guardian set, applied 48 hours later
// (RecoveryConfig.Pending), or drops a staged change with Revert. The new
// version needs fresh acknowledgements. Refused while a recovery is active;
// a recovery already started keeps the guardians it started with.
func (c *Client) UpdateRecovery(ctx context.Context, update RecoveryUpdate) (string, error) {
	input, err := RecoveryUpdateInput(c.Identity, update)
	if err != nil {
		return "", err
	}
	return c.sendRecoveryTx(ctx, "updateRecovery", "update", input, nil)
}

// DisableRecovery stages turning recovery off, applied 48 hours later.
// Refused while a recovery is active.
func (c *Client) DisableRecovery(ctx context.Context) (string, error) {
	return c.sendRecoveryTx(ctx, "disableRecovery", "disable", RecoveryDisableInput(c.Identity), nil)
}

// CancelRecovery is the owner's veto: cancels this identity's active
// recovery at any point while it is open, during the 48-hour wait too. The
// bond is burnt. Needs this identity's single live owner key.
func (c *Client) CancelRecovery(ctx context.Context, recordID string) (string, error) {
	io := RecoveryCancelInput(c.Identity, recordID)
	return c.sendRecoveryTx(ctx, "cancelRecovery", "cancel", io.I, io.O)
}

// RecoveryAckExpectation is the guardian list version a person was shown.
type RecoveryAckExpectation struct {
	Version   int
	SetupUmid string
}

// AcknowledgeGuardian, as a guardian of owner: "I agree to guard this
// identity at its current guardian list". Reads the owner's configuration in
// force from the ledger nodes and signs its version and the umid of the setup
// or update that made it. Needs this identity's single owner key. NOT_FOUND
// when owner has no guardian configuration, VALIDATION when this identity is
// not one of its guardians. expected (optional) is the version a person was
// shown: a list that changed since is refused rather than acknowledged
// unseen.
func (c *Client) AcknowledgeGuardian(ctx context.Context, owner string, expected *RecoveryAckExpectation) (string, error) {
	doc, err := c.readRecoveryStream(ctx, "acknowledgeGuardian", owner)
	if err != nil {
		return "", err
	}
	config := EffectiveRecoveryConfig(configOf(doc), recoveryNowMs())
	if !IsRecoveryConfigured(config) || config.SetupUmid == "" {
		return "", &Error{Code: ErrNotFound, Message: fmt.Sprintf("acknowledgeGuardian: %s has no guardian configuration on the ledger.", owner)}
	}
	if !containsString(config.Guardians, c.Identity) {
		return "", &Error{Code: ErrValidation, Message: fmt.Sprintf("acknowledgeGuardian: %s is not a guardian of %s.", c.Identity, owner)}
	}
	if expected != nil && (expected.Version != config.Version || expected.SetupUmid != config.SetupUmid) {
		return "", &Error{Code: ErrValidation, Message: fmt.Sprintf(
			"acknowledgeGuardian: %s's guardian list changed since it was shown (now version %d); nothing was sent. Review it again.", owner, config.Version)}
	}
	io := RecoveryAcknowledgeInput(c.Identity, owner, config.Version, config.SetupUmid)
	return c.sendRecoveryTx(ctx, "acknowledgeGuardian", "acknowledge", io.I, io.O)
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// configOf is the recovery block of an identity's state, or nil.
func configOf(doc map[string]any) *RecoveryConfig {
	block, ok := doc["recovery"].(map[string]any)
	if !ok {
		return nil
	}
	config := &RecoveryConfig{}
	decodeInto(block, config)
	return config
}

// GetRecoveryBond is the bond in force (credits) from Varnir.Recovery's
// contract data, read from every configured ledger node: the answer MORE
// THAN HALF of them give (an amount, or "none set"). nil means more than half
// agree no amount is set (recovery is not open on this network). When no
// answer has that majority (nodes unreachable or disagreeing) it is a
// retryable NODE_UNREACHABLE: one node's answer is never enough on its own.
func (c *Client) GetRecoveryBond(ctx context.Context) (*int64, error) {
	contract, err := c.requireRecovery("getRecoveryBond")
	if err != nil {
		return nil, err
	}
	if err := requireRecoveryNodes("getRecoveryBond", c.LedgerNodes); err != nil {
		return nil, err
	}
	dataID := strings.SplitN(contract, "@", 2)[0] + ":data"
	body, _ := json.Marshal(map[string]any{"$streams": []string{dataID}})
	timeout := c.NodeReadTimeout
	if timeout <= 0 {
		timeout = DefaultNodeReadTimeout
	}
	nodes := c.LedgerNodes
	answers := make([]*int64, len(nodes))
	answered := make([]bool, len(nodes))
	var wg sync.WaitGroup
	for i, node := range nodes {
		wg.Add(1)
		go func(i int, node string) {
			defer wg.Done()
			reply, why := askNode(ctx, c.Transport.HTTP, node, body, timeout)
			if why != "" {
				return
			}
			answered[i] = true
			answers[i] = bondCreditsIn(reply, dataID)
		}(i, node)
	}
	wg.Wait()
	type vote struct {
		answer *int64
		count  int
	}
	votes := []*vote{}
	for i := range nodes {
		if !answered[i] {
			continue
		}
		var found *vote
		for _, v := range votes {
			if (v.answer == nil && answers[i] == nil) || (v.answer != nil && answers[i] != nil && *v.answer == *answers[i]) {
				found = v
			}
		}
		if found == nil {
			found = &vote{answer: answers[i]}
			votes = append(votes, found)
		}
		found.count++
	}
	seen := []string{}
	for _, v := range votes {
		if v.count*2 > len(nodes) {
			return v.answer, nil
		}
		label := "null"
		if v.answer != nil {
			label = fmt.Sprint(*v.answer)
		}
		seen = append(seen, fmt.Sprintf("[%s,%d]", label, v.count))
	}
	return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: fmt.Sprintf(
		"getRecoveryBond: no answer from more than half of the %d ledger nodes ([%s]).", len(nodes), strings.Join(seen, ","))}
}

// bondCreditsIn is data.bondCredits of the dataID document in a node's
// reply when it is a whole number, else nil.
func bondCreditsIn(reply []any, dataID string) *int64 {
	for _, d := range reply {
		m, ok := d.(map[string]any)
		if !ok || m["_id"] != dataID {
			continue
		}
		data, _ := m["data"].(map[string]any)
		var f float64
		switch n := data["bondCredits"].(type) {
		case json.Number:
			parsed, err := n.Float64()
			if err != nil {
				return nil
			}
			f = parsed
		case float64:
			f = n
		default:
			return nil
		}
		if f != math.Trunc(f) || math.Abs(f) > 1<<53 {
			return nil
		}
		v := int64(f)
		return &v
	}
	return nil
}

// RecoveryBondOptions is BondRecovery's argument.
type RecoveryBondOptions struct {
	// NewPublicKey is the recovery's new public key; the hold is bound to its
	// hash.
	NewPublicKey string
	// Target is the identity being recovered.
	Target string
	// Credits is the bond to hold; zero means the bond in force
	// (GetRecoveryBond).
	Credits int64
}

// BondRecovery, as the PAYER (this identity, a hub identity holding the
// credits): holds the bond for a recovery of Target by the key NewPublicKey.
// The hold lasts one hour; StartRecovery naming this payer takes it. The
// whole bond is lost if the owner cancels or the recovery expires; 90% comes
// back to the recovered account if it completes. Needs this identity's
// single owner key.
func (c *Client) BondRecovery(ctx context.Context, opts RecoveryBondOptions) (string, error) {
	credits := opts.Credits
	if credits == 0 {
		inForce, err := c.GetRecoveryBond(ctx)
		if err != nil {
			return "", err
		}
		if inForce == nil {
			return "", &Error{Code: ErrNotFound, Message: "bondRecovery: no recovery bond amount is set on this network, so nothing was sent."}
		}
		credits = *inForce
	}
	_, publicKey, err := OnWirePublicKey(opts.NewPublicKey)
	if err != nil {
		return "", &Error{Code: ErrValidation, Message: err.Error()}
	}
	input, err := RecoveryBondInput(c.Identity, publicKey, opts.Target, credits, recoveryNowMs())
	if err != nil {
		return "", err
	}
	return c.sendRecoveryTx(ctx, "bondRecovery", "bond", input, nil)
}

// ReleaseRecoveryBond, as the payer: gives an untaken bond hold back to this
// identity's credits.
func (c *Client) ReleaseRecoveryBond(ctx context.Context) (string, error) {
	return c.sendRecoveryTx(ctx, "releaseRecoveryBond", "releaseBond", RecoveryReleaseBondInput(c.Identity), nil)
}

// GetRecoveryConfig is the `recovery` block on an identity's state, as
// stored (EffectiveRecoveryConfig applies a due staged change), read from
// recoveryQuorum agreeing ledger nodes: this client's own identity when
// identity is empty. nil means the nodes agree there is none (or no such
// identity). A read that failed, or on which the nodes disagree, is a
// retryable NODE_UNREACHABLE: "could not read" is never reported as "no
// recovery", so an owner cannot miss an active recovery.
func (c *Client) GetRecoveryConfig(ctx context.Context, identity string) (*RecoveryConfig, error) {
	if identity == "" {
		identity = c.Identity
	}
	doc, err := c.readRecoveryStream(ctx, "getRecoveryConfig", identity)
	if err != nil {
		return nil, err
	}
	return configOf(doc), nil
}

// StartRecoveryOptions starts a recovery.
type StartRecoveryOptions struct {
	// Base is the client configuration for the network: LedgerNodes (the
	// start is sent to them), RecoveryContract and the rest. Its Identity
	// must be empty (the new client's identity is the record) and its
	// PrivateKey is replaced by PrivateKey below.
	Base Options
	// PrivateKey is the brand-new key the recovered identity will be owned
	// by. Never onboard it: the contract refuses a key that already has an
	// identity. It must not be Falcon-512 (this SDK cannot sign with one).
	PrivateKey string
	// Target is the identity being recovered.
	Target string
	// Payer is the identity whose bond hold (BondRecovery, first) the start
	// takes. Never Target.
	Payer string
	// CarryKeys names non-owner keys of Target (their hash, from
	// ListLedgerKeys) to keep on the recovered identity; every co-sign
	// (stake-80) key and the treasury key must be included. Nil sends [].
	CarryKeys []string
}

// RecoveryStart is what StartRecovery returns: a client whose identity IS
// the record (the one FinalizeRecovery and ExpireRecovery are called on), the
// record id, the identity the recovery will create, and the start's umid.
type RecoveryStart struct {
	Client      *Client
	RecordID    string
	NewIdentity string
	UMID        string
}

// StartRecovery starts a recovery of Target with a brand-new key, self-signed
// ($selfsign, signature under "otk"), taking the bond the Payer identity
// holds for this key. Sent straight to the ledger nodes.
func StartRecovery(ctx context.Context, opts StartRecoveryOptions) (*RecoveryStart, error) {
	if opts.Base.Identity != "" {
		return nil, &Error{Code: ErrValidation, Message: "StartRecovery: leave Base.Identity empty - the new client's identity is the recovery record"}
	}
	public, err := PublicKeyFor(opts.PrivateKey)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	keyType, onWire, err := OnWirePublicKey(public)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	recordID, newIdentity, err := RecoveryIDs(onWire)
	if err != nil {
		return nil, err
	}
	base := opts.Base
	base.Identity = recordID
	base.PrivateKey = opts.PrivateKey
	client, err := New(base)
	if err != nil {
		return nil, err
	}
	contract, err := client.requireRecovery("startRecovery")
	if err != nil {
		return nil, err
	}
	io, err := RecoveryStartInput(onWire, keyType, opts.Target, opts.Payer, opts.CarryKeys)
	if err != nil {
		return nil, err
	}
	if err := requireRecoveryNodes("startRecovery", client.LedgerNodes); err != nil {
		return nil, err
	}
	tx := RecoveryTxBody(contract, client.Namespace, "start", io.I, io.O, client.recoveryExpire())
	signature, err := client.sign(tx)
	if err != nil {
		return nil, err
	}
	// Nothing on the ledger vouches for this key yet: the transaction carries
	// the key inline and signs for itself, keyed "otk", as onboarding does.
	res, err := client.Transport.submitVia(ctx, client.LedgerNodes, recoveryEnvelope(true, tx, "otk", signature))
	if err != nil {
		return nil, err
	}
	if res.UMID == "" {
		return nil, &Error{Code: ErrOutcomeUnknown, Message: "The ledger accepted the recovery start but returned no transaction id to track it by."}
	}
	return &RecoveryStart{Client: client, RecordID: recordID, NewIdentity: newIdentity, UMID: res.UMID}, nil
}

// ApproveRecovery, as a guardian (this identity): approves recovery
// recordID. Reads the record from the ledger nodes and signs a statement
// naming the record, the hash of its new key, the target, the carried keys
// and this guardian's epoch (its withdraw count on the record); the statement
// expires 50 minutes after signing. Only approve after checking the new key's
// fingerprint with the person by phone or in person. Needs this identity's
// single owner key.
func (c *Client) ApproveRecovery(ctx context.Context, recordID string) (string, error) {
	record, err := c.requireRecoveryRecord(ctx, "approveRecovery", recordID)
	if err != nil {
		return "", err
	}
	if !containsString(record.Guardians, c.Identity) {
		return "", &Error{Code: ErrValidation, Message: fmt.Sprintf("approveRecovery: %s is not a guardian of recovery %s.", c.Identity, recordID)}
	}
	a := RecoveryApproveInput(RecoveryApproveArgs{
		Guardian:     c.Identity,
		Record:       recordID,
		NewPublicKey: record.NewKey.Public,
		Target:       record.Target,
		CarryKeys:    record.CarryKeys,
		Epoch:        RecoveryEpochOf(record, c.Identity),
		Now:          recoveryNowMs(),
	})
	return c.sendRecoveryTx(ctx, "approveRecovery", "approve", a.I, a.O)
}

// requireOwnRecovery is the record this session client acts on (finalize,
// expire): NOT_FOUND when missing, NODE_UNREACHABLE when the read failed.
func (c *Client) requireOwnRecovery(ctx context.Context, action string) (*RecoveryRecord, error) {
	doc, err := c.readRecoveryStream(ctx, action, c.Identity)
	if err != nil {
		return nil, err
	}
	record := asRecoveryRecord(c.Identity, doc)
	if record == nil {
		return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf("No recovery record found for %s - was this client built from startRecovery?", c.Identity)}
	}
	return record, nil
}

// FinalizeRecovery completes the recovery once the 48-hour wait
// (RecoveryRecord.FinalAt) has passed: the account moves to the new identity
// derived from the new key, which also gets 90% of the bond, and the old
// identity is tombstoned. Called on the client StartRecovery returned (or one
// built with Identity set to the record id and the same key). Work then
// continues from the new identity, not from this client.
func (c *Client) FinalizeRecovery(ctx context.Context) (string, error) {
	record, err := c.requireOwnRecovery(ctx, "finalizeRecovery")
	if err != nil {
		return "", err
	}
	io := RecoveryFinalizeInput(c.Identity, record.Target)
	return c.sendRecoveryTx(ctx, "finalizeRecovery", "finalize", io.I, io.O)
}

// ExpireRecovery closes this recovery as expired once its 7-day session has
// passed without enough approvals. The bond is burnt. Called on the session
// client.
func (c *Client) ExpireRecovery(ctx context.Context) (string, error) {
	record, err := c.requireOwnRecovery(ctx, "expireRecovery")
	if err != nil {
		return "", err
	}
	io := RecoveryExpireInput(c.Identity, record.Target)
	return c.sendRecoveryTx(ctx, "expireRecovery", "expire", io.I, io.O)
}

// GetRecovery is a recovery record from recoveryQuorum agreeing ledger
// nodes: this client's own identity when recordID is empty (the record, for
// a client StartRecovery returned). nil means the nodes agree recordID is not
// a guardian-key recovery record. A read that failed, or on which the nodes
// disagree, is a retryable NODE_UNREACHABLE, never nil.
func (c *Client) GetRecovery(ctx context.Context, recordID string) (*RecoveryRecord, error) {
	if recordID == "" {
		recordID = c.Identity
	}
	doc, err := c.readRecoveryStream(ctx, "getRecovery", recordID)
	if err != nil {
		return nil, err
	}
	return asRecoveryRecord(recordID, doc), nil
}
