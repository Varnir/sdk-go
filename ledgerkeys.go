package varnir

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Key roles, derived from an authority's stake and label.
const (
	RoleOwner     = "owner"
	RoleOffledger = "offledger"
	RoleDual      = "dual"
	RoleVerifier  = "verifier"
	RoleReadonly  = "readonly"
	RoleProposer  = "proposer"
)

// LedgerKey is one authority attached to this identity, as the ledger stores
// it.
type LedgerKey struct {
	// PublicKey is the UNTAGGED on-wire value the ledger holds.
	PublicKey string
	Type      string
	// Stake is consensus weight. A treasury key is typically 80, the
	// owner/onboarding key exactly 100, and a legacy read-only key 9000.
	Stake int
	Label string
	// UMID is the transaction that attached this key, when known.
	UMID string
	// Role is derived - see deriveKeyRole.
	Role string
	// IsOwner is true only for the stake-100 onboarding key. Surfaced, not
	// hidden.
	IsOwner bool
	// Scopes are off-ledger REST permissions.
	Scopes []string
	// Policy is the on-ledger spend policy, verbatim, or nil.
	Policy map[string]any
	// Expire is the authority's own lifetime (Activeledger 4.8.0+), or empty
	// for one that never expires.
	Expire string
	// IsExpired FAILS OPEN - see authorityExpired.
	IsExpired bool
}

// authorityExpired reports whether a ledger authority has passed its own
// `expire`.
//
// FAILS OPEN: an absent expire means NEVER EXPIRES, and an unparseable one
// leaves the key usable. That is a transcription of the engine's own rule,
// which is what actually decides whether the key can sign - so this must not
// diverge from it. It is the OPPOSITE of proposalExpired, which fails closed.
// Almost every key on the network today carries no expire, so getting this
// backwards would report every identity as fully locked out.
func authorityExpired(expire string) bool {
	if expire == "" {
		return false
	}
	at, err := time.Parse(time.RFC3339, expire)
	if err != nil {
		return false
	}
	return !time.Now().Before(at)
}

// deriveKeyRole reads a key's role from its label, with stake bands
// underneath as a fail-safe.
//
// Owner first, on an EXACT stake of 100 and never >=, matching Varnir.Keys'
// own test: the contract writes the customer-service read role at stake 9000,
// so a >= comparison would call every read-only key the owner.
//
// The stake fail-safes exist because authorities attached before the label
// scheme carry no label at all, and a purely label-driven derivation would
// report a legacy treasury key as a plain proposer - understating what it can
// still do.
func deriveKeyRole(stake int, label string) string {
	if stake == 100 {
		return RoleOwner
	}
	switch label {
	case "offledger":
		return RoleOffledger
	case "treasury":
		return RoleDual
	case "verifier":
		return RoleVerifier
	case "read":
		return RoleReadonly
	}
	if stake >= 9000 {
		return RoleReadonly
	}
	if stake >= 80 {
		return RoleDual
	}
	return RoleProposer
}

// hasTreasuryAuthority reports whether a key could CONFIRM a treasury
// proposal: stake >= 80, and not read-only or off-ledger.
//
// Keyed off role rather than a bare stake comparison. A legacy read-only key
// carries stake 9000, which passes >= 80 while the contract refuses it
// unconditionally - so a stake-only check would promise a confirmation the
// ledger will not perform.
func hasTreasuryAuthority(key *LedgerKey) bool {
	return key != nil && key.Stake >= 80 && key.Role != RoleReadonly && key.Role != RoleOffledger
}

// AddKey attaches an authority to this identity. Owner-key only: Varnir.Keys
// rejects a key change signed by anything else, so no key can widen its own
// authority or mint a peer.
//
// keyType may be empty, in which case it is inferred from the key itself.
// Supplying one that disagrees is a refusal rather than a silent override.
func (c *Client) AddKey(ctx context.Context, publicKey, keyType string) (string, error) {
	contract, err := c.requireContract("AddKey", c.KeysContract, "KeysContract")
	if err != nil {
		return "", err
	}
	inferred, onWire, err := OnWirePublicKey(publicKey)
	if err != nil {
		return "", &Error{Code: ErrValidation, Message: err.Error()}
	}
	if keyType != "" && keyType != inferred {
		return "", &Error{
			Code:    ErrValidation,
			Message: fmt.Sprintf("AddKey: type %q does not match the key's actual type %q", keyType, inferred),
		}
	}
	if inferred == Falcon512 {
		// Adding one is fine on the ledger, but this SDK could never then sign
		// with it - so say that now rather than let the caller discover it.
		return "", ErrFalconUnsupported("AddKey")
	}

	tx := AddKey(c.Identity, onWire, inferred, contract, c.Namespace, c.expire())
	return c.submit(ctx, tx, c.Identity)
}

// RemoveKey detaches an authority and its restrictions.
//
// The owner's own key cannot be removed, and the contract says so by doing
// NOTHING rather than by rejecting: its remove branch only matches
// authorities with stake != 100, so passing the owner key deletes nothing and
// the transaction still resolves. Without the guard below, RemoveKey hands
// back a real umid for a transaction that changed no state and the caller
// believes the key is gone.
//
// An identity IS sha256(publicKey + "identity") of exactly that owner key, so
// recomputing the identity from the argument is the precise test - and it
// works whether the caller passes a type-tagged key or the untagged value
// read back from ListLedgerKeys.
func (c *Client) RemoveKey(ctx context.Context, publicKey string) (string, error) {
	contract, err := c.requireContract("RemoveKey", c.KeysContract, "KeysContract")
	if err != nil {
		return "", err
	}
	_, onWire, err := OnWirePublicKey(publicKey)
	if err != nil {
		return "", &Error{Code: ErrValidation, Message: err.Error()}
	}
	identity, err := ComputeIdentity(onWire)
	if err != nil {
		return "", &Error{Code: ErrValidation, Message: err.Error()}
	}
	if identity == c.Identity {
		return "", &Error{
			Code: ErrValidation,
			Message: "RemoveKey: that is this identity's own stake-100 owner key, which Varnir.Keys will not " +
				"remove - the transaction would resolve without changing anything. An identity cannot remove " +
				"the key that owns it",
		}
	}

	tx := RemoveKeyTx(c.Identity, onWire, contract, c.Namespace, c.expire())
	return c.submit(ctx, tx, c.Identity)
}

// SetApprovalThreshold changes when a co-signature is required, leaving the
// treasury key itself alone.
//
// "-1" suspends approval without removing the key, so it can be armed again
// with one call rather than re-provisioned.
func (c *Client) SetApprovalThreshold(ctx context.Context, threshold string) (string, error) {
	contract, err := c.requireContract("SetApprovalThreshold", c.KeysContract, "KeysContract")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(threshold) == "" {
		return "", &Error{
			Code:    ErrValidation,
			Message: `SetApprovalThreshold: the threshold is a string of smallest units, e.g. "1000000", or "-1" to suspend approval`,
		}
	}
	tx := SetApprovalThresholdTx(c.Identity, threshold, contract, c.Namespace, c.expire())
	return c.submit(ctx, tx, c.Identity)
}

// AssetThreshold is one asset's own co-sign threshold.
//
// A SLICE OF THESE, NOT A MAP. The threshold object is part of the signed
// message, so its field order has to be the caller's and has to be stable -
// and Go randomises map iteration deliberately, which would sign the same
// policy differently on every call.
type AssetThreshold struct {
	// Asset keys the rule the way the contract stores it: a ledger network
	// code ("TRX-NILE"), or "<network>:<token contract address>".
	Asset string
	// Threshold is a raw smallest-unit amount, or "-1" to disarm this asset.
	Threshold string
}

// SetApprovalThresholdPerAsset arms a DIFFERENT co-sign threshold per asset.
//
// The per-asset form exists because the single-value form compares one number
// against every asset's raw smallest units, and those scales differ: a
// threshold meant as 1 TRX (1_000_000) reads as 0.000001 USDT against a
// 6-decimal token on the same identity. Per-asset rules are the fix.
//
// THIS DOES NOT FAIL CLOSED ON AN OLDER CONTRACT. A deployment whose
// Varnir.Keys predates per-asset rules ignores them and reads the top-level
// value that is no longer there - which does not refuse the write, it
// silently disarms the threshold altogether and leaves every send
// unapproved. Check what the target deployment runs before moving an armed
// identity onto this.
func (c *Client) SetApprovalThresholdPerAsset(ctx context.Context, rules []AssetThreshold) (string, error) {
	contract, err := c.requireContract("SetApprovalThresholdPerAsset", c.KeysContract, "KeysContract")
	if err != nil {
		return "", err
	}
	if len(rules) == 0 {
		return "", &Error{
			Code: ErrValidation,
			Message: "SetApprovalThresholdPerAsset: no rules given. An empty policy is not " +
				"'approve nothing' - it writes a threshold object the contract reads as unset",
		}
	}
	for _, rule := range rules {
		if strings.TrimSpace(rule.Asset) == "" || strings.TrimSpace(rule.Threshold) == "" {
			return "", &Error{
				Code:    ErrValidation,
				Message: "SetApprovalThresholdPerAsset: every rule needs both an asset and a threshold",
			}
		}
	}
	tx := SetApprovalThresholdObjectTx(c.Identity, thresholdObject(rules), contract, c.Namespace, c.expire())
	return c.submit(ctx, tx, c.Identity)
}

// thresholdObject turns the rules into the ordered object that goes into the
// signed message, in the order the caller wrote them.
func thresholdObject(rules []AssetThreshold) *al.Object {
	threshold := al.NewObject()
	for _, rule := range rules {
		threshold.Set(rule.Asset, rule.Threshold)
	}
	return threshold
}

// ListLedgerKeys reads every authority on this identity, the owner key
// included.
//
// TWO READS, and they are two because the answer lives in two documents: the
// authorities on the identity's `:stream` meta doc, the scopes and policy in
// its state `restrictions`, joined on the key hash.
//
// READ CONSISTENCY. Those two reads can be served by different nodes, and a
// node's local view is not necessarily consensus-confirmed yet. Straight
// after an AddKey commits, that means a key can come back present but with no
// scopes and no policy - a stale read, not a key attached without its policy.
// Poll until the expected shape appears rather than treating one read as
// proof that nothing is attached.
func (c *Client) ListLedgerKeys(ctx context.Context) ([]LedgerKey, error) {
	keys, _, err := c.listLedgerKeysAndState(ctx)
	return keys, err
}

// listLedgerKeysAndState is ListLedgerKeys, plus the identity's state
// document it read for the restrictions - so a caller that needs both (the
// order-approval check) reads it once.
func (c *Client) listLedgerKeysAndState(ctx context.Context) ([]LedgerKey, map[string]any, error) {
	var meta struct {
		Authorities []struct {
			Public string `json:"public"`
			Type   string `json:"type"`
			Stake  int    `json:"stake"`
			Label  string `json:"label"`
			UMID   string `json:"umid"`
			Hash   string `json:"hash"`
			Expire string `json:"expire"`
		} `json:"authorities"`
		NotFound bool   `json:"notFound"`
		Error    string `json:"error"`
	}
	if err := c.readStream(ctx, c.Identity+":stream", &meta); err != nil {
		return nil, nil, err
	}
	if meta.NotFound || meta.Error != "" {
		// A gateway's not-found reply would otherwise read as an identity
		// with no keys at all, which is the same shape as a locked-out one.
		return nil, nil, &Error{
			Code:    ErrNotFound,
			Message: fmt.Sprintf("ListLedgerKeys: the authorities for %q could not be read", c.Identity),
		}
	}

	var state struct {
		Restrictions map[string]struct {
			Scopes []string       `json:"scopes"`
			Policy map[string]any `json:"policy"`
		} `json:"restrictions"`
		NotFound bool   `json:"notFound"`
		Error    string `json:"error"`
	}
	var stateDoc map[string]any
	if err := c.readStream(ctx, c.Identity, &stateDoc); err != nil {
		return nil, nil, err
	}
	if reencoded, err := json.Marshal(stateDoc); err == nil {
		_ = json.Unmarshal(reencoded, &state)
	}
	if state.NotFound || state.Error != "" {
		return nil, nil, &Error{
			Code:    ErrNotFound,
			Message: fmt.Sprintf("ListLedgerKeys: the stream state for %q could not be read", c.Identity),
		}
	}

	keys := []LedgerKey{}
	for _, a := range meta.Authorities {
		if a.Public == "" {
			continue
		}
		key := LedgerKey{
			PublicKey: a.Public,
			Type:      a.Type,
			Stake:     a.Stake,
			Label:     a.Label,
			Role:      deriveKeyRole(a.Stake, a.Label),
			IsOwner:   a.Stake == 100,
			Scopes:    []string{},
			Expire:    a.Expire,
			IsExpired: authorityExpired(a.Expire),
		}
		if key.Type == "" {
			key.Type = "unknown"
		}
		// An authority whose umid is its own public key is a placeholder from
		// before key-change eventing, not a transaction to look up.
		if a.UMID != "" && a.UMID != a.Public {
			key.UMID = a.UMID
		}
		if r, ok := state.Restrictions[keyHash(a.Hash, a.Public)]; ok {
			if r.Scopes != nil {
				key.Scopes = r.Scopes
			}
			key.Policy = r.Policy
		}
		keys = append(keys, key)
	}
	return keys, stateDoc, nil
}

// keyHash prefers the authority's own hash and falls back to sha256 of the
// public key - the key Varnir.Keys writes restrictions under. Both are
// sha256(utf8(public)) hex in practice, live-verified against a real testnet
// authority, so the fallback resolves to the same slot.
func keyHash(hash, public string) string {
	if hash != "" {
		return hash
	}
	sum := sha256.Sum256([]byte(public))
	return hex.EncodeToString(sum[:])
}

// ownKeyHash is this client's own signing key, hashed the way the ledger
// keys restrictions and `proposedBy`.
//
// MUST use the untagged on-wire key. For a post-quantum key, Client.PublicKey
// carries the SDK's own "<type>:<base64>" tag, but the ledger stores and
// hashes the untagged value - so hashing the tagged form silently never
// matches anything.
func (c *Client) ownKeyHash() (string, error) {
	_, onWire, err := OnWirePublicKey(c.PublicKey)
	if err != nil {
		return "", &Error{Code: ErrValidation, Message: err.Error()}
	}
	return keyHash("", onWire), nil
}

// requireTreasuryAuthority refuses before submitting when this client's key
// could not act on a proposal - see ConfirmTransfer for the silent-success
// bug this exists to stop.
func (c *Client) requireTreasuryAuthority(ctx context.Context, proposalID, action string) error {
	_, onWire, err := OnWirePublicKey(c.PublicKey)
	if err != nil {
		return &Error{Code: ErrValidation, Message: err.Error()}
	}
	keys, err := c.ListLedgerKeys(ctx)
	if err != nil {
		return err
	}
	var own *LedgerKey
	for i := range keys {
		if strings.EqualFold(keys[i].PublicKey, onWire) {
			own = &keys[i]
			break
		}
	}
	if hasTreasuryAuthority(own) {
		return nil
	}
	reason := "is not attached to this identity at all"
	if own != nil {
		if own.Role == RoleReadonly || own.Role == RoleOffledger {
			reason = fmt.Sprintf("has role %q, which can never act on a treasury proposal regardless of stake", own.Role)
		} else {
			reason = fmt.Sprintf("only has stake %d", own.Stake)
		}
	}
	return &Error{
		Code: ErrNotOwner,
		Message: fmt.Sprintf(
			"this key cannot %s proposal %s: that needs stake >= 80 and not a read-only or off-ledger role, and this key %s",
			action, proposalID, reason),
	}
}
