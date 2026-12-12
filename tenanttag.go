package varnir

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Tenant-tagged transfers in `membership` signing - the port of chain-client's
// tenant-tag.ts. Spec: the tenant-tag and node-reads port spec.
//
// The shard and fee functions below mirror the `tenant-fee` block every
// fee-taking contract carries. The ledger recomputes every one of them, so
// they exist to build the exact transaction it expects and to refuse early
// with a clear reason.
//
// Documents (the tenant master, a parent, the sender's own stream) are what
// ReadStreamsFromNodes returns: map[string]any as encoding/json decodes them,
// so a number is a float64 and a missing field is a missing key.

var (
	reHex64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reDigits = regexp.MustCompile(`^[0-9]{1,40}$`)
	reBigInt = regexp.MustCompile(`^-?[0-9]+$`)
)

var (
	bigTenThousand = big.NewInt(10000)
	bigZero        = big.NewInt(0)
)

const (
	// reservedBase is where reserved (priority) shards start, past every
	// hashed range (RESERVED_BASE in Varnir.Tenants).
	reservedBase = 256
	// priorityShardsMax is the most reserved shards a tenant may have.
	priorityShardsMax = 8
	// copyEpoch is the shard-copy epoch Varnir.Tenants writes and trusts.
	copyEpoch = 1
	// copyLeaseMarginMs is how long before a copy's lease ends a builder goes
	// back to the master read: a prepared transfer lives 10 minutes, plus skew.
	copyLeaseMarginMs = 15 * 60_000
)

// TenantQuote is the fee a tagged transfer carries as its maxFee, in the
// transfer's own asset. Total is amount + fee. Base and Overlay are set only
// for a sub-tenant (the parent's adjusted rate and the sub's own).
type TenantQuote struct {
	Fee     string
	Total   string
	Base    string
	Overlay string
}

// MembershipTransferInput is everything BuildMembershipTransfer needs.
type MembershipTransferInput struct {
	// CryptoTransferID is Varnir.CryptoTransfer's contract id.
	CryptoTransferID string
	Namespace        string
	// From is the sender identity (the member); To the recipient identity.
	From, To string
	// Network is the ledger network code ("SEP"), as $i.owner.network.
	Network string
	// Token is the L2 partition key ("#native" or the normalised contract).
	Token string
	// Amount is the raw smallest-unit amount, a whole-number string.
	Amount string
	// TenantID is the id the tag names: the tenant (or sub-tenant) joined.
	TenantID string
	// Master is that tenant's master stream state, read off the ledger.
	Master map[string]any
	// Parent is the parent's master state, when Master is a sub-tenant (has a
	// parentId). nil otherwise.
	Parent map[string]any
	// SenderState is the sender's own stream state (its tm record).
	SenderState map[string]any
	// Expire is $expire in ms since the epoch, signed with the rest.
	Expire int64
	// Now is the clock for the shard-copy and membership checks, ms since the
	// epoch. Zero means the current time.
	Now int64
	// OwnerExtra is extra $i.owner fields (toAddress, ref, repeat), written
	// after the tag. ToExtra is extra $o.to fields (wallet), written after
	// $stream. Both optional.
	OwnerExtra, ToExtra *al.Object
}

// MembershipTransfer is a built, unsigned tagged transfer.
type MembershipTransfer struct {
	// Tx is the unsigned $tx.
	Tx      *al.Object
	ShardID string
	Quote   TenantQuote
	// EntryLabel is the entry-node label: the tenant family root (the parent's
	// id for a sub-tenant), as the tenant gateway routes.
	EntryLabel string
}

func nowMillis() int64 { return time.Now().UnixMilli() }

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func refuse(message string) *Error { return &Error{Code: ErrValidation, Message: message} }

// --- JavaScript-shaped helpers over decoded JSON -----------------------------

// field returns m[key] for a map, else nil: the `?.` chain.
func field(v any, key string) any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return m[key]
}

// jsTruthy is JavaScript truthiness for a decoded JSON value.
func jsTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0 && !math.IsNaN(x)
	case string:
		return x != ""
	}
	return true
}

// isInteger is Number.isInteger for a decoded JSON value.
func isInteger(v any) bool {
	f, ok := v.(float64)
	return ok && !math.IsInf(f, 0) && !math.IsNaN(f) && f == math.Trunc(f)
}

// isSafeInteger is Number.isSafeInteger for a decoded JSON value.
func isSafeInteger(v any) bool {
	return isInteger(v) && math.Abs(v.(float64)) <= 9007199254740991
}

// toBigInt is BigInt(v) for a decoded JSON number or decimal string.
func toBigInt(v any) (*big.Int, error) {
	switch x := v.(type) {
	case float64:
		if !isInteger(x) {
			return nil, fmt.Errorf("%v cannot be converted to a BigInt because it is not an integer", x)
		}
		i, _ := new(big.Float).SetFloat64(x).Int(nil)
		return i, nil
	case string:
		if reBigInt.MatchString(x) {
			i, _ := new(big.Int).SetString(x, 10)
			return i, nil
		}
	}
	return nil, fmt.Errorf("cannot convert %v to a BigInt", v)
}

// --- shard and fee functions (mirror the contract's tenant-fee block) -------

// shardIndex is which shard a sender uses: the first 8 hex chars of
// sha256(sender stream id), mod the shard count. Mirrors tenantShardIndex.
func shardIndex(senderStreamID string, shards int) (int, error) {
	if shards < 1 {
		return 0, fmt.Errorf("shards must be a positive whole number")
	}
	sum := sha256.Sum256([]byte(senderStreamID))
	return int(uint64(binary.BigEndian.Uint32(sum[:4])) % uint64(shards)), nil
}

// shardStreamID is the id of a tenant's shard stream:
// sha256(tenantId + "tenant.shard." + index). Mirrors tenantShardStreamId.
func shardStreamID(tenantID string, index int) string {
	return sha256Hex(tenantID + "tenant.shard." + strconv.Itoa(index))
}

// shardIndexFor is which shard a sender uses under feeConfig: its reserved
// shard when feeConfig.priority names it, otherwise shardIndex. Mirrors
// tenantShardFor, including the refusal of a malformed map.
func shardIndexFor(sender string, feeConfig any) (int, error) {
	if p, ok := field(feeConfig, "priority").(map[string]any); ok {
		if v, named := p[sender]; named {
			if !isInteger(v) || v.(float64) < reservedBase || v.(float64) >= reservedBase+priorityShardsMax {
				return 0, fmt.Errorf("the tenant's priority shard map is malformed")
			}
			return int(v.(float64)), nil
		}
	}
	shards := field(feeConfig, "shards")
	if !isInteger(shards) {
		return 0, fmt.Errorf("shards must be a positive whole number")
	}
	return shardIndex(sender, int(shards.(float64)))
}

// shardsSynced reports whether the master records that EVERY shard holds its
// current copy of the fee config, so a transfer can leave out $r.tenant: a
// copySeq, and copySynced listing every shard index (hashed, then reserved),
// of the current epoch, with a lease that does not end within 15 minutes.
func shardsSynced(master map[string]any, now int64) bool {
	if master == nil || !isSafeInteger(master["copySeq"]) || master["copySeq"].(float64) < 1 {
		return false
	}
	synced, ok := master["copySynced"].([]any)
	if !ok {
		return false
	}
	if master["copyEpoch"] != float64(copyEpoch) {
		return false
	}
	if !isSafeInteger(master["copyValidUntil"]) || master["copyValidUntil"].(float64) <= float64(now+copyLeaseMarginMs) {
		return false
	}
	has := map[float64]bool{}
	for _, v := range synced {
		if f, ok := v.(float64); ok {
			has[f] = true
		}
	}
	count := func(key string) int {
		if isInteger(master[key]) && master[key].(float64) > 0 {
			return int(master[key].(float64))
		}
		return 0
	}
	n, r := count("shardsCreated"), count("reservedCreated")
	if n+r == 0 {
		return false
	}
	for i := 0; i < n; i++ {
		if !has[float64(i)] {
			return false
		}
	}
	for k := 0; k < r; k++ {
		if !has[float64(reservedBase+k)] {
			return false
		}
	}
	return true
}

// feeOf is floor(amount * bps / 10000) + flat.
func feeOf(amount, bps, flat *big.Int) *big.Int {
	fee := new(big.Int).Mul(amount, bps)
	fee.Quo(fee, bigTenThousand)
	return fee.Add(fee, flat)
}

// quoteFee is the fee for amount under op: bps of the amount rounded down,
// plus the flat part (0 with no rate). Mirrors tenantComputeFee.
func quoteFee(feeConfig any, op, amount string) (*big.Int, error) {
	if !reDigits.MatchString(amount) {
		return nil, fmt.Errorf("amount must be a whole-number string")
	}
	rate := field(field(feeConfig, "rates"), op)
	if !jsTruthy(rate) {
		return big.NewInt(0), nil
	}
	bps, err := toBigInt(field(rate, "bps"))
	if err != nil {
		return nil, err
	}
	flat, err := toBigInt(field(rate, "flat"))
	if err != nil {
		return nil, err
	}
	amt, _ := new(big.Int).SetString(amount, 10)
	return feeOf(amt, bps, flat), nil
}

// adjustedBaseFee is the fee of a parent's rates for op adjusted for one
// partner: bps and flat each scaled by (10000 + adjust) / 10000, rounded down,
// the factor never below 0 and bps never above 10000. Mirrors
// tenantAdjustedBase followed by tenantComputeFee.
func adjustedBaseFee(rates any, op string, adjust any, amount string) (*big.Int, error) {
	if !isInteger(adjust) || adjust.(float64) < -10000 || adjust.(float64) > 10000 {
		return nil, fmt.Errorf("the partner's baseAdjustBps is malformed")
	}
	rate := field(rates, op)
	if !jsTruthy(rate) {
		return big.NewInt(0), nil
	}
	bps, err := toBigInt(field(rate, "bps"))
	if err != nil {
		return nil, err
	}
	flat, err := toBigInt(field(rate, "flat"))
	if err != nil {
		return nil, err
	}
	factor := big.NewInt(int64(math.Max(0, 10000+adjust.(float64))))
	bps = new(big.Int).Quo(new(big.Int).Mul(bps, factor), bigTenThousand)
	if bps.Cmp(bigTenThousand) > 0 {
		bps = bigTenThousand
	}
	flat = new(big.Int).Quo(new(big.Int).Mul(flat, factor), bigTenThousand)
	if !reDigits.MatchString(amount) {
		return nil, fmt.Errorf("amount must be a whole-number string")
	}
	amt, _ := new(big.Int).SetString(amount, 10)
	return feeOf(amt, bps, flat), nil
}

// --- tenant deposit fee (the tenant deposit-fee decision) ---

// DepositFeeBpsMax is the hard maximum of a deposit fee's percentage part, 3%
// (DEPOSIT_FEE_BPS_MAX in Varnir.Tenants).
const DepositFeeBpsMax = 300

// depositFeeCeilingDefault is Varnir's ceiling on a tenant it has set none
// for: 1%, no asset caps.
var depositFeeCeilingDefault = map[string]any{"bps": float64(100), "assets": map[string]any{}}

var (
	reRowDigits = regexp.MustCompile(`^[0-9]{1,30}$`)
	reHexToken  = regexp.MustCompile(`^(0x)?[0-9A-Fa-f]+$`)
)

// depositFeeKey is the key a rule row is looked up under (Varnir.Deposit
// tdAssetKey): "<network>:<token>", a hex token in lower case, no token
// "#native".
func depositFeeKey(assetKey string) string {
	i := strings.IndexByte(assetKey, ':')
	if i < 0 {
		return assetKey
	}
	token := assetKey[i+1:]
	if token == "" {
		token = "#native"
	}
	if reHexToken.MatchString(token) {
		token = strings.ToLower(token)
	}
	return assetKey[:i] + ":" + token
}

// depositFeeRow is a rule's row for key as (min, activation), or ok false for
// none or a malformed one (Varnir.Deposit tdRow).
func depositFeeRow(assets any, key string) (mn, act *big.Int, ok bool) {
	row, isMap := field(assets, key).(map[string]any)
	if !isMap {
		return nil, nil, false
	}
	m, ok1 := row["min"].(string)
	a, ok2 := row["activation"].(string)
	if !ok1 || !ok2 || !reRowDigits.MatchString(m) || !reRowDigits.MatchString(a) {
		return nil, nil, false
	}
	mn, _ = new(big.Int).SetString(m, 10)
	act, _ = new(big.Int).SetString(a, 10)
	return mn, act, true
}

// depositFeeOn is the fee on a under bps and a row (Varnir.Deposit tdFee).
func depositFeeOn(bps int64, mn, act *big.Int, a *big.Int, first bool) *big.Int {
	if a.Sign() <= 0 {
		return big.NewInt(0)
	}
	fee := new(big.Int).Quo(new(big.Int).Mul(a, big.NewInt(bps)), bigTenThousand)
	if fee.Cmp(mn) < 0 {
		fee.Set(mn)
	}
	if first {
		fee.Add(fee, act)
	}
	half := new(big.Int).Quo(new(big.Int).Mul(a, big.NewInt(5000)), bigTenThousand)
	if fee.Cmp(half) > 0 {
		return half
	}
	return fee
}

// wholeBps is Number.isInteger(v) && v >= 0.
func wholeBps(v any) bool { return isInteger(v) && v.(float64) >= 0 }

// bpsAtMost is the lowest of DepositFeeBpsMax and the given whole-number bps
// values, as an int64.
func bpsAtMost(vals ...any) int64 {
	b := float64(DepositFeeBpsMax)
	for _, v := range vals {
		b = math.Min(b, v.(float64))
	}
	return int64(b)
}

func lowerBig(a, b *big.Int) *big.Int {
	if a.Cmp(b) < 0 {
		return a
	}
	return b
}

// QuoteDepositFee is the tenant deposit fee on one credited amount under one
// rule (a fee config's depositFee or a wallet's depositFeeRule, as decoded
// JSON), in the asset's smallest unit: max(floor(amount * min(bps, 300) /
// 10000), min) plus the activation when first, never more than half the
// amount. A hex token in assetKey ("<network>:<token>") is looked up in lower
// case. No rule, a bps that is not a whole number >= 0, no row (or a malformed
// row) for the asset, or a zero amount is "0". Mirrors Varnir.Deposit tdFee;
// for what a deposit to a wallet is actually charged, use DepositFeeCharged.
func QuoteDepositFee(rule any, assetKey, amount string, first bool) (string, error) {
	if !reDigits.MatchString(amount) {
		return "", fmt.Errorf("amount must be a whole-number string")
	}
	r, ok := rule.(map[string]any)
	if !ok || !wholeBps(r["bps"]) {
		return "0", nil
	}
	mn, act, ok := depositFeeRow(r["assets"], depositFeeKey(assetKey))
	if !ok {
		return "0", nil
	}
	a, _ := new(big.Int).SetString(amount, 10)
	return depositFeeOn(bpsAtMost(r["bps"]), mn, act, a, first).String(), nil
}

// DepositFeeCharged is what the ledger charges on one deposit of amount in
// assetKey to a tenant deposit wallet, from the wallet's stream state (tenant,
// depositFeeRule, depositFeeActivated), the tenant's current rule
// (feeConfig.depositFee) and Varnir's ceiling (the master's depositFeeCeiling;
// not an object is the 1% default, no asset caps). Mirrors Varnir.Deposit
// tdRuleOf, tdAssetKey, tdRow, tdFee and tdTake: the snapshot counts only on a
// wallet whose tenant is the snapshot's tenantId; the activation only when the
// snapshot row has one and the wallet has no depositFeeActivated; the fee is
// the lower of the snapshot's and the current rule's clamped to the ceiling (a
// malformed current row is no row). A second deposit to a new wallet in the
// same ledger transaction pays no activation: pass the wallet with
// depositFeeActivated set for it.
func DepositFeeCharged(walletState, current, ceiling any, assetKey, amount string) (string, error) {
	if !reDigits.MatchString(amount) {
		return "", fmt.Errorf("amount must be a whole-number string")
	}
	a, _ := new(big.Int).SetString(amount, 10)
	w, ok := walletState.(map[string]any)
	if !ok {
		return "0", nil
	}
	tenant, ok := w["tenant"].(string)
	if !ok || !reHex64.MatchString(tenant) {
		return "0", nil
	}
	r, ok := w["depositFeeRule"].(map[string]any)
	if !ok {
		return "0", nil
	}
	if tid, ok := r["tenantId"].(string); !ok || tid != tenant {
		return "0", nil
	}
	if !wholeBps(r["bps"]) || r["bps"].(float64) > DepositFeeBpsMax {
		return "0", nil
	}
	if _, ok := r["assets"].(map[string]any); !ok {
		return "0", nil
	}
	key := depositFeeKey(assetKey)
	snapMin, snapAct, ok := depositFeeRow(r["assets"], key)
	if !ok || a.Sign() <= 0 {
		return "0", nil
	}
	first := snapAct.Sign() > 0 && !jsTruthy(w["depositFeeActivated"])
	c, ok := ceiling.(map[string]any)
	if !ok {
		c = depositFeeCeilingDefault
	}
	curFee := big.NewInt(0)
	if cur, ok := current.(map[string]any); ok && wholeBps(cur["bps"]) && wholeBps(c["bps"]) {
		if curMin, curAct, ok := depositFeeRow(cur["assets"], key); ok {
			capMin, capAct, ok := depositFeeRow(c["assets"], key)
			if !ok {
				capMin, capAct = big.NewInt(0), big.NewInt(0)
			}
			curFee = depositFeeOn(bpsAtMost(cur["bps"], c["bps"]), lowerBig(curMin, capMin), lowerBig(curAct, capAct), a, first)
		}
	}
	return lowerBig(depositFeeOn(bpsAtMost(r["bps"]), snapMin, snapAct, a, first), curFee).String(), nil
}

// ParseDepositFeeRule reads the depositFeeRule snapshot a tenant deposit
// wallet carries from its stream state, as {tenantId, version, bps, assets}
// (version and bps float64, as encoding/json decodes numbers), or nil when it
// is absent, not for the wallet's tenant (the wallet's tenant not a tenant id
// or not the rule's tenantId: the ledger charges nothing then) or malformed:
// version not a whole number >= 0, bps not a whole number 0..300, assets not an
// object, or a row's min or activation not a whole-number string.
func ParseDepositFeeRule(walletState any) map[string]any {
	r, ok := field(walletState, "depositFeeRule").(map[string]any)
	if !ok {
		return nil
	}
	tenant, ok := field(walletState, "tenant").(string)
	if !ok || !reHex64.MatchString(tenant) {
		return nil
	}
	tenantID, ok := r["tenantId"].(string)
	if !ok || tenantID != tenant || !isSafeInteger(r["version"]) || r["version"].(float64) < 0 {
		return nil
	}
	if !isInteger(r["bps"]) || r["bps"].(float64) < 0 || r["bps"].(float64) > DepositFeeBpsMax {
		return nil
	}
	raw, ok := r["assets"].(map[string]any)
	if !ok {
		return nil
	}
	assets := map[string]any{}
	for key, v := range raw {
		row, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		mn, ok1 := row["min"].(string)
		act, ok2 := row["activation"].(string)
		if !ok1 || !ok2 || !reRowDigits.MatchString(mn) || !reRowDigits.MatchString(act) {
			return nil
		}
		assets[key] = map[string]any{"min": mn, "activation": act}
	}
	return map[string]any{"tenantId": tenantID, "version": r["version"], "bps": r["bps"], "assets": assets}
}

// quoteSplit is what a sender under a sub-tenant pays for amount: base from
// the parent's current rates adjusted by the sub's terms, overlay from the
// sub's own rates, each rounded down on its own; fee is the two together, the
// most the sender signs. Mirrors the sub-tenant branch of tenantPrepare.
func quoteSplit(sub, parent map[string]any, op, amount string) (base, overlay, fee *big.Int, err error) {
	terms := field(field(sub, "feeConfig"), "terms")
	adjust := field(terms, "baseAdjustBps")
	if adjust == nil {
		adjust = float64(0)
	}
	base, err = adjustedBaseFee(field(field(parent, "feeConfig"), "rates"), op, adjust, amount)
	if err != nil {
		return nil, nil, nil, err
	}
	overlay, err = quoteFee(field(sub, "feeConfig"), op, amount)
	if err != nil {
		return nil, nil, nil, err
	}
	return base, overlay, new(big.Int).Add(base, overlay), nil
}

// signingMode is how a tenant (or sub-tenant) proves a sender belongs to it:
// absent is "live", as on the ledger (tenantSigningOf).
func signingMode(master map[string]any) (string, error) {
	s := master["signing"]
	if s == nil {
		return "live", nil
	}
	mode, _ := field(s, "mode").(string)
	if _, isMap := s.(map[string]any); !isMap || (mode != "live" && mode != "membership") {
		return "", fmt.Errorf("the tenant's signing mode is malformed")
	}
	return mode, nil
}

// tenantMemberHash is the membership record's hash `join` writes for senderID
// under master: sha256(tenantId|subId|senderId|"varnir.tenant.member"), where
// a sub names its parent and itself and a tenant with no parent names itself
// and "". Mirrors tenantMemberHashFor.
func tenantMemberHash(master map[string]any, senderID string) string {
	tenantID, _ := master["tenantId"].(string)
	subID := ""
	if parent, isSub := master["parentId"].(string); isSub {
		tenantID, subID = parent, master["tenantId"].(string)
	}
	return sha256Hex(tenantID + "|" + subID + "|" + senderID + "|varnir.tenant.member")
}

// membershipProblem says why senderState (the sender's own stream state)
// holds no usable membership of master, or returns nil. The same checks as
// tenantAssertMember, in its order: the record (its hash), then the tenant's
// revokedBefore. There is no membership lease (2026-11-30): tm.expires is not
// read. at is kept for callers.
func membershipProblem(master map[string]any, senderID string, senderState map[string]any, at int64) *Error {
	tenantID, _ := master["tenantId"].(string)
	tm, isMap := senderState["tm"].(map[string]any)
	if !isMap || tm["h"] != tenantMemberHash(master, senderID) {
		return &Error{Code: ErrTenantNotMember, Message: fmt.Sprintf(
			"This identity is not a member of tenant %s: join it first (through the tenant's own app or gateway).", tenantID)}
	}
	before := 0.0
	if isSafeInteger(master["revokedBefore"]) {
		before = master["revokedBefore"].(float64)
	}
	if !isSafeInteger(tm["issued"]) || !(tm["issued"].(float64) > before) {
		return &Error{Code: ErrTenantNotMember, Message: fmt.Sprintf(
			"This identity's membership of tenant %s was revoked: join again.", tenantID)}
	}
	return nil
}

// BuildMembershipTransfer builds the unsigned tagged transfer a member signs
// in `membership` signing, shaped exactly as the tenant gateway's /v1/prepare
// builds it: the tag $i.owner.tenant = {id, version, [parentVersion,] maxFee}
// with maxFee the fee quoted now, the sender's shard as an unsigned
// $o.tenant, $r.tenant (the master) unless every shard holds a current copy,
// and $r.parent for a sub-tenant. Key order is part of the signed bytes.
//
// Errors are *Error: ErrTenantNeedsGateway for a `live` tenant,
// ErrTenantNotMember when the sender's tm record would be refused (no record,
// another hash, or revoked; no lease, expires is not read), ErrNotFound / ErrContractRejected for a master
// that is not one or is suspended, ErrValidation for anything else. The first
// failure in the reference's check order wins.
func BuildMembershipTransfer(in MembershipTransferInput) (*MembershipTransfer, error) {
	now := in.Now
	if now == 0 {
		now = nowMillis()
	}
	master, parent, tenantID := in.Master, in.Parent, in.TenantID
	if !reHex64.MatchString(tenantID) {
		return nil, refuse("tenant.id must be the 64-character hex id of a tenant master")
	}
	if !reHex64.MatchString(in.From) || !reHex64.MatchString(in.To) {
		return nil, refuse("from and to must be 64-character hex identity ids")
	}
	if !reDigits.MatchString(in.Amount) || in.Amount == "" || isAllZero(in.Amount) {
		return nil, refuse("amount must be a positive whole-number string")
	}
	if master == nil || master["kind"] != "varnir.tenant" || master["tenantId"] != tenantID {
		return nil, &Error{Code: ErrNotFound, Message: tenantID + " is not a tenant stream"}
	}
	if jsTruthy(master["suspended"]) {
		return nil, &Error{Code: ErrContractRejected, Message: "This tenant is suspended: its tagged transfers are refused."}
	}
	cfg := master["feeConfig"]
	if !jsTruthy(cfg) || !isInteger(field(cfg, "version")) || !isInteger(field(cfg, "shards")) {
		return nil, refuse("The tenant has no usable fee config.")
	}
	mode, err := signingMode(master)
	if err != nil {
		return nil, refuse(err.Error())
	}
	if mode != "membership" {
		return nil, &Error{Code: ErrTenantNeedsGateway, Message: "This tenant signs every transfer (signing live): its tenant key must sign the shard, so send through the tenant gateway (/v1/prepare and /v1/submit)."}
	}

	parentID, isSub := master["parentId"].(string)
	if p := master["parentId"]; p != nil && !isSub {
		return nil, refuse("the tenant's parentId is malformed")
	}
	if isSub {
		if parent == nil || parent["kind"] != "varnir.tenant" || parent["tenantId"] != parentID || !jsTruthy(parent["feeConfig"]) {
			return nil, &Error{Code: ErrNotFound, Message: "The sub-tenant's parent master could not be read."}
		}
		if parent["parentId"] != nil {
			return nil, refuse("A sub-tenant's parent cannot itself be a sub-tenant.")
		}
		if parent["suspended"] != false {
			return nil, &Error{Code: ErrContractRejected, Message: "This sub-tenant's parent is suspended: its tagged transfers are refused."}
		}
		if !isInteger(field(parent["feeConfig"], "version")) {
			return nil, refuse("The parent has no usable fee config.")
		}
	}

	// The ledger checks the lease at its own clock, at most at $expire: refuse
	// a lease that ends before then.
	at := now
	if in.Expire > at {
		at = in.Expire
	}
	if problem := membershipProblem(master, in.From, in.SenderState, at); problem != nil {
		return nil, problem
	}

	var fee *big.Int
	var split [2]*big.Int
	if isSub {
		base, overlay, total, err := quoteSplit(master, parent, "transfer", in.Amount)
		if err != nil {
			return nil, refuse(err.Error())
		}
		fee, split = total, [2]*big.Int{base, overlay}
	} else {
		fee, err = quoteFee(cfg, "transfer", in.Amount)
		if err != nil {
			return nil, refuse(err.Error())
		}
	}
	index, err := shardIndexFor(in.From, cfg)
	if err != nil {
		return nil, refuse(err.Error())
	}
	shardID := shardStreamID(tenantID, index)

	tag := al.NewObject().
		Set("id", tenantID).
		Set("version", int64(field(cfg, "version").(float64)))
	if isSub {
		tag.Set("parentVersion", int64(field(parent["feeConfig"], "version").(float64)))
	}
	tag.Set("maxFee", fee.String())

	owner := al.NewObject().
		Set("$stream", in.From).
		Set("network", in.Network).
		Set("token", in.Token).
		Set("amount", in.Amount).
		Set("tenant", tag)
	for _, k := range keysOf(in.OwnerExtra) {
		v, _ := in.OwnerExtra.Get(k)
		owner.Set(k, v)
	}
	to := al.NewObject().Set("$stream", in.To)
	for _, k := range keysOf(in.ToExtra) {
		v, _ := in.ToExtra.Get(k)
		to.Set(k, v)
	}

	// Built in the gateway's key order, including where $r lands when it is
	// dropped and re-added for a synced sub-tenant (after $expire), so the
	// JSON the sender signs is the same bytes.
	tx := al.NewObject().
		Set("$contract", contractRef(in.CryptoTransferID)).
		Set("$namespace", in.Namespace).
		Set("$entry", "transfer").
		Set("$i", al.NewObject().Set("owner", owner)).
		Set("$o", al.NewObject().Set("to", to).Set("tenant", al.NewObject().Set("$stream", shardID)))
	synced := shardsSynced(master, now)
	if !synced {
		tx.Set("$r", al.NewObject().Set("tenant", tenantID))
	}
	tx.Set("$expire", in.Expire)
	if isSub {
		r := al.NewObject()
		if !synced {
			r.Set("tenant", tenantID)
		}
		tx.Set("$r", r.Set("parent", parentID))
	}

	amount, _ := new(big.Int).SetString(in.Amount, 10)
	quote := TenantQuote{Fee: fee.String(), Total: new(big.Int).Add(amount, fee).String()}
	entryLabel := tenantID
	if isSub {
		quote.Base, quote.Overlay = split[0].String(), split[1].String()
		entryLabel = parentID
	}
	return &MembershipTransfer{Tx: tx, ShardID: shardID, Quote: quote, EntryLabel: entryLabel}, nil
}

func keysOf(o *al.Object) []string {
	if o == nil {
		return nil
	}
	return o.Keys()
}

func isAllZero(digits string) bool {
	for _, c := range digits {
		if c != '0' {
			return false
		}
	}
	return true
}

// MemberFee is the tenancy fee one operation carries: Fee, plus Base (the
// parent's adjusted rate) and Overlay (the sub's own) for a sub-tenancy, both
// "" otherwise. Raw, in the smallest unit of the asset sent.
type MemberFee struct {
	Fee     string
	Base    string
	Overlay string
}

// QuoteMemberFee is the fee op ("transfer" or "withdrawal") carries for amount
// under master (and parent, for a sub-tenancy: master has a string
// parentId): quoteSplit for a sub, else quoteFee of master's feeConfig.
// Mirrors chain-client quoteMemberFee. The error is the fee functions' own.
func QuoteMemberFee(master, parent map[string]any, op, amount string) (MemberFee, error) {
	if _, isSub := master["parentId"].(string); isSub {
		base, overlay, fee, err := quoteSplit(master, parent, op, amount)
		if err != nil {
			return MemberFee{}, err
		}
		return MemberFee{Fee: fee.String(), Base: base.String(), Overlay: overlay.String()}, nil
	}
	fee, err := quoteFee(master["feeConfig"], op, amount)
	if err != nil {
		return MemberFee{}, err
	}
	return MemberFee{Fee: fee.String()}, nil
}

// MemberWithdrawalInput is everything BuildMemberWithdrawal needs.
type MemberWithdrawalInput struct {
	// Tx is the plain withdrawal $tx ($entry "sign"), as Send builds it. It is
	// not changed.
	Tx *al.Object
	// From is the sender identity (the member).
	From string
	// Amount is the raw smallest-unit amount, a whole-number string.
	Amount string
	// TenantID is the tenancy the sender's own record names (tm.m).
	TenantID string
	// Master is that tenancy's master stream state; Parent the parent's, for
	// a sub-tenancy (nil otherwise); SenderState the sender's own stream
	// state (its tm record).
	Master, Parent, SenderState map[string]any
	// MaxFee is the caller's cap on the withdrawal fee, smallest unit; ""
	// means none. Signed as $i.owner.tenant.maxFee.
	MaxFee string
}

// MemberWithdrawal is a built, unsigned member-paid L1 withdrawal.
type MemberWithdrawal struct {
	// Tx is the unsigned $tx.
	Tx      *al.Object
	ShardID string
	// Quote is the withdrawal fee, amount + fee as Total, and the split for a
	// sub-tenancy.
	Quote TenantQuote
	// EntryLabel is the tenant family root (the parent's id for a sub).
	EntryLabel string
}

// BuildMemberWithdrawal is W2, the member-paid L1 withdrawal (chain-client
// buildMemberWithdrawal; B6 of
// the tenancy-leave and tag-free-fees design). On a
// copy of the plain withdrawal it names the member's shard UNSIGNED as
// $o.tenant and the fee bound $i.owner.tenant = {version, [parentVersion,]
// [maxFee]}: never an id (that is the tenant-paid kind) and never $r.tenant.
// A sub-tenancy adds parentVersion and $r.parent. The top-level key order is
// $contract, $namespace, $entry, $i, $r, $o, $expire: key order is part of
// the signed bytes. Priced from rates.withdrawal.
//
// Errors are *Error, the first failure in the reference's check order:
// ErrValidation (a bad id or amount, an unusable fee config, a MaxFee that is
// not a whole-number string or is below the fee quoted now: nothing signed),
// ErrNotFound (not a tenant master, or a sub's parent unreadable),
// ErrTenantNeedsGateway (`live` signing), ErrTenantNotMember.
func BuildMemberWithdrawal(in MemberWithdrawalInput) (*MemberWithdrawal, error) {
	master, parent, tenantID := in.Master, in.Parent, in.TenantID
	if !reHex64.MatchString(tenantID) {
		return nil, refuse("the tenancy id must be the 64-character hex id of a tenant master")
	}
	if !reDigits.MatchString(in.Amount) || isAllZero(in.Amount) {
		return nil, refuse("amount must be a positive whole-number string")
	}
	if master == nil || master["kind"] != "varnir.tenant" || master["tenantId"] != tenantID {
		return nil, &Error{Code: ErrNotFound, Message: tenantID + " is not a tenant stream"}
	}
	cfg := master["feeConfig"]
	if !isInteger(field(cfg, "version")) || !isInteger(field(cfg, "shards")) {
		return nil, refuse("The tenant has no usable fee config.")
	}
	mode, err := signingMode(master)
	if err != nil {
		return nil, refuse(err.Error())
	}
	if mode != "membership" {
		return nil, &Error{Code: ErrTenantNeedsGateway, Message: "This tenant signs every operation (signing live): withdraw through the tenant gateway."}
	}
	parentID, isSub := master["parentId"].(string)
	if isSub && (parent == nil || parent["kind"] != "varnir.tenant" || parent["tenantId"] != parentID ||
		!jsTruthy(parent["feeConfig"]) || !isInteger(field(parent["feeConfig"], "version"))) {
		return nil, &Error{Code: ErrNotFound, Message: "The sub-tenant's parent master could not be read."}
	}
	if problem := membershipProblem(master, in.From, in.SenderState, nowMillis()); problem != nil {
		return nil, problem
	}
	fee, err := QuoteMemberFee(master, parent, "withdrawal", in.Amount)
	if err != nil {
		return nil, refuse(err.Error())
	}
	index, err := shardIndexFor(in.From, cfg)
	if err != nil {
		return nil, refuse(err.Error())
	}
	if in.MaxFee != "" {
		if !reDigits.MatchString(in.MaxFee) {
			return nil, refuse("MaxTenantFee must be a whole-number string in the asset's smallest unit")
		}
		f, _ := new(big.Int).SetString(fee.Fee, 10)
		m, _ := new(big.Int).SetString(in.MaxFee, 10)
		if f.Cmp(m) > 0 {
			return nil, refuse(fmt.Sprintf("This identity's tenancy now charges a fee of %s on this withdrawal, above the %s agreed. Nothing was signed; review the fee and send again.", fee.Fee, in.MaxFee))
		}
	}
	shardID := shardStreamID(tenantID, index)

	tag := al.NewObject().Set("version", int64(field(cfg, "version").(float64)))
	if isSub {
		tag.Set("parentVersion", int64(field(parent["feeConfig"], "version").(float64)))
	}
	if in.MaxFee != "" {
		tag.Set("maxFee", in.MaxFee)
	}
	shard := al.NewObject().Set("$stream", shardID)
	// Rebuilt in the reference's key order: $r keeps its place, $o follows
	// it (or keeps its own place when the plain tx had one), $expire last.
	tx := al.NewObject()
	hasO := false
	for _, k := range in.Tx.Keys() {
		v, _ := in.Tx.Get(k)
		switch k {
		case "$expire":
			continue
		case "$i":
			i := deepCopyObject(v.(*al.Object))
			ownerV, _ := i.Get("owner")
			ownerV.(*al.Object).Set("tenant", tag)
			tx.Set(k, i)
		case "$r":
			r := copyWithout(deepCopyObject(v.(*al.Object)), "tenant")
			if isSub {
				r.Set("parent", parentID)
			}
			tx.Set(k, r)
		case "$o":
			hasO = true
			tx.Set(k, deepCopyObject(v.(*al.Object)).Set("tenant", shard))
		default:
			tx.Set(k, deepCopyValue(v))
		}
	}
	if !hasO {
		tx.Set("$o", al.NewObject().Set("tenant", shard))
	}
	if _, hasR := in.Tx.Get("$r"); !hasR && isSub {
		tx.Set("$r", al.NewObject().Set("parent", parentID))
	}
	if expire, ok := in.Tx.Get("$expire"); ok {
		tx.Set("$expire", expire)
	}

	amount, _ := new(big.Int).SetString(in.Amount, 10)
	feeInt, _ := new(big.Int).SetString(fee.Fee, 10)
	quote := TenantQuote{Fee: fee.Fee, Total: new(big.Int).Add(amount, feeInt).String(), Base: fee.Base, Overlay: fee.Overlay}
	entryLabel := tenantID
	if isSub {
		entryLabel = parentID
	}
	return &MemberWithdrawal{Tx: tx, ShardID: shardID, Quote: quote, EntryLabel: entryLabel}, nil
}

// deepCopyObject is a copy of o, in its key order, with every nested object
// copied too.
func deepCopyObject(o *al.Object) *al.Object {
	out := al.NewObject()
	for _, k := range o.Keys() {
		v, _ := o.Get(k)
		out.Set(k, deepCopyValue(v))
	}
	return out
}

func deepCopyValue(v any) any {
	switch x := v.(type) {
	case *al.Object:
		return deepCopyObject(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = deepCopyValue(e)
		}
		return out
	}
	return v
}
