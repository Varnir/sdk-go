package varnir

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// AddKeyOptions describes a key to attach, with its role, scopes and spend
// policy - the reference's addKey(options).
type AddKeyOptions struct {
	// PublicKey is the new key's public half: 0x-hex for secp256k1,
	// "<type>:<base64>" for a post-quantum key.
	PublicKey string
	// Role is RoleOffledger, RoleProposer, RoleVerifier, RoleDual or
	// RoleReadonly.
	Role string
	// Type, when set, must equal the key's own type, else VALIDATION.
	Type string
	// Scopes are off-ledger REST permissions, written into
	// restrictions.scopes. Nil means none given (an offledger key then
	// carries an empty list).
	Scopes []string
	// Policy is the on-ledger spend policy, written into
	// restrictions.policy. Stored but inert on an offledger key: the money
	// contracts refuse offledger keys any fund movement regardless.
	Policy *SpendPolicy
	// ApprovalThreshold, verifier and dual only: when approval becomes
	// required. "0" (the default) for every send, "-1" never, any other raw
	// amount above that. ApprovalThresholdPerAsset sets it per asset instead
	// ("<network>.<token>" keys, in the order given); set one or neither.
	// Adding a confirming key is what arms approval for the identity.
	ApprovalThreshold         string
	ApprovalThresholdPerAsset []AssetThreshold
	// Expire is the key's lifetime: the ABSOLUTE ISO 8601 instant it stops
	// signing, with an explicit zone ("2030-01-01T00:00:00Z"). Empty means
	// the key never expires. The owner key, and the only key without an
	// expiry, are refused one.
	Expire string
}

// SpendPolicy is an on-ledger spend policy. Field order is the signed
// message, so it is emitted in the reference's declared order: version,
// coSignOver, rules, recipients, assetsAllowlisted.
type SpendPolicy struct {
	// CoSignOver is the DEPRECATED, scale-ambiguous global threshold (raw
	// units; "-1" never). Prefer AssetRule.CoSignOver. Empty is absent.
	CoSignOver string
	// Rules are per-asset caps, keyed "<network>:<token>", in the order
	// given. Nil is absent.
	Rules []AssetRule
	// Recipients is the recipient allowlist. Nil is absent.
	Recipients []string
	// AssetsAllowlisted: only assets present in Rules may move. Nil is absent.
	AssetsAllowlisted *bool
}

// AssetRule is one asset's caps. Empty strings and a nil WindowMs are
// absent.
type AssetRule struct {
	Asset    string
	PerTxMax string
	// PeriodCap is raw units spendable per rolling window; WindowMs is that
	// window and is REQUIRED with it.
	PeriodCap string
	WindowMs  *int64
	// CoSignOver is where a co-sign threshold belongs: raw units of THIS
	// asset; "-1" exempts it from an otherwise-armed policy.
	CoSignOver string
}

func (p *SpendPolicy) object() *al.Object {
	o := al.NewObject().Set("version", 1)
	if p.CoSignOver != "" {
		o.Set("coSignOver", p.CoSignOver)
	}
	if p.Rules != nil {
		rules := al.NewObject()
		for _, r := range p.Rules {
			rule := al.NewObject()
			if r.PerTxMax != "" {
				rule.Set("perTxMax", r.PerTxMax)
			}
			if r.PeriodCap != "" {
				rule.Set("periodCap", r.PeriodCap)
			}
			if r.WindowMs != nil {
				rule.Set("windowMs", *r.WindowMs)
			}
			if r.CoSignOver != "" {
				rule.Set("coSignOver", r.CoSignOver)
			}
			rules.Set(r.Asset, rule)
		}
		o.Set("rules", rules)
	}
	if p.Recipients != nil {
		o.Set("recipients", stringValues(p.Recipients))
	}
	if p.AssetsAllowlisted != nil {
		o.Set("assetsAllowlisted", *p.AssetsAllowlisted)
	}
	return o
}

func stringValues(items []string) []al.Value {
	out := make([]al.Value, 0, len(items))
	for _, s := range items {
		out = append(out, s)
	}
	return out
}

// authorityExpireISO is an absolute ISO 8601 instant with an explicit zone.
var authorityExpireISO = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$`)

// AddKeyWithOptions registers another key against this identity with a role
// - the setup step the propose/confirm flow rests on, and how a process is
// given spending powers without being given the identity. Owner-key only:
// Varnir.Keys rejects a key change signed by anything else.
//
// Read the result back with ListLedgerKeys. Client-side refusals
// (VALIDATION, before anything is signed): a Type that does not match the
// key, an approval threshold on an offledger or proposer key, a policy rule
// with PeriodCap but no WindowMs, and a bad Expire (see AddKeyOptions).
// Varnir.Keys re-checks every one of them.
//
// A Falcon-512 key is refused, as by AddKey: this SDK could never sign with
// it.
func (c *Client) AddKeyWithOptions(ctx context.Context, opts AddKeyOptions) (string, error) {
	contract, err := c.requireContract("AddKey", c.KeysContract, "KeysContract")
	if err != nil {
		return "", err
	}
	keyType, onWire, err := OnWirePublicKey(opts.PublicKey)
	if err != nil {
		return "", &Error{Code: ErrValidation, Message: err.Error()}
	}
	if opts.Type != "" && opts.Type != keyType {
		return "", &Error{Code: ErrValidation, Message: fmt.Sprintf("addKey: options.type '%s' does not match the key's actual type '%s'.", opts.Type, keyType)}
	}
	if keyType == Falcon512 {
		return "", ErrFalconUnsupported("AddKey")
	}
	add := al.NewObject().Set("public", onWire).Set("type", keyType)
	if opts.Expire != "" {
		if err := c.checkKeyExpire(ctx, opts.Expire, onWire); err != nil {
			return "", err
		}
		add.Set("expire", opts.Expire)
	}
	if opts.Policy != nil {
		for _, rule := range opts.Policy.Rules {
			if rule.PeriodCap != "" && rule.WindowMs == nil {
				return "", &Error{Code: ErrValidation, Message: fmt.Sprintf(
					"addKey: policy rule '%s' sets periodCap without windowMs. A rolling-window cap needs its window length, "+
						"or the rule is stored on-ledger and never limits anything.", rule.Asset)}
			}
		}
	}
	var restrictions *al.Object
	if opts.Scopes != nil || opts.Policy != nil {
		restrictions = al.NewObject().Set("version", 1)
		if opts.Scopes != nil {
			restrictions.Set("scopes", stringValues(opts.Scopes))
		}
		if opts.Policy != nil {
			restrictions.Set("policy", opts.Policy.object())
		}
	}
	hasThreshold := opts.ApprovalThreshold != "" || opts.ApprovalThresholdPerAsset != nil
	if opts.ApprovalThreshold != "" && opts.ApprovalThresholdPerAsset != nil {
		return "", &Error{Code: ErrValidation, Message: "addKey: set ApprovalThreshold or ApprovalThresholdPerAsset, not both."}
	}

	owner := al.NewObject().Set("$stream", c.Identity)
	switch opts.Role {
	case RoleOffledger:
		if hasThreshold {
			return "", &Error{Code: ErrValidation, Message: "approvalThreshold applies to a confirming key (verifier or dual), not an offledger key."}
		}
		scopes := opts.Scopes
		if scopes == nil {
			scopes = []string{}
		}
		owner.Set("add", add).Set("offledger", true).Set("scopes", stringValues(scopes))
	case RoleDual, RoleVerifier:
		// Always a string (or an object of strings): Varnir.Keys gates on
		// the value's truthiness, so a numeric 0 would leave it ungated.
		var treasury al.Value = "0"
		if opts.ApprovalThreshold != "" {
			treasury = opts.ApprovalThreshold
		} else if opts.ApprovalThresholdPerAsset != nil {
			treasury = thresholdObject(opts.ApprovalThresholdPerAsset)
		}
		owner.Set("treasury", treasury)
		if opts.Role == RoleVerifier {
			owner.Set("verifyOnly", true)
		}
		owner.Set("add", add)
	case RoleReadonly:
		owner.Set("read", true).Set("add", add)
	case RoleProposer:
		if hasThreshold {
			return "", &Error{Code: ErrValidation, Message: "approvalThreshold applies to a key that can confirm (verifier or dual), not a proposer. " +
				"The threshold is a property of the identity, set when a confirming key is added."}
		}
		owner.Set("add", add)
	default:
		return "", &Error{Code: ErrValidation, Message: fmt.Sprintf("Unknown key role '%s'.", opts.Role)}
	}
	if restrictions != nil {
		owner.Set("restrictions", restrictions)
	}
	tx := al.NewObject().
		Set("$contract", contract).
		Set("$namespace", c.Namespace).
		// No $entry: Varnir.Keys' vote() reads $i.owner and requires a
		// stake-100 signature on it.
		Set("$i", al.NewObject().Set("owner", owner)).
		Set("$expire", c.expire())
	return c.submit(ctx, tx, c.Identity)
}

// checkKeyExpire is the client-side fail-fast for AddKeyOptions.Expire,
// mirroring Varnir.Keys' own checkKeyExpire. A convenience, not the
// enforcement: the contract re-checks all four refusals against its
// consensus clock. NOT PINNED: the recorder normalises every expire away.
func (c *Client) checkKeyExpire(ctx context.Context, expire, publicKey string) error {
	if !authorityExpireISO.MatchString(expire) {
		quoted, _ := json.Marshal(expire)
		return &Error{Code: ErrValidation, Message: fmt.Sprintf(
			"addKey: expire must be an absolute ISO 8601 instant with an explicit zone, e.g. '2030-01-01T00:00:00Z' - got %s. "+
				"It is a deadline, not a TTL, and a zone-less value would be read as each node's own local time.", quoted)}
	}
	at, ok := parseJSDate(expire)
	if !ok {
		return &Error{Code: ErrValidation, Message: fmt.Sprintf("addKey: expire '%s' is ISO-shaped but not a real date.", expire)}
	}
	if !at.After(time.Now()) {
		return &Error{Code: ErrValidation, Message: fmt.Sprintf(
			"addKey: expire '%s' is already in the past. A key that expires on arrival can never sign anything.", expire)}
	}
	if identity, err := ComputeIdentity(publicKey); err == nil && identity == c.Identity {
		return &Error{Code: ErrValidation, Message: "addKey: that is this identity's own stake-100 owner key, which cannot be given an expiry. " +
			"Re-keying is owner-signed, so once the owner key lapsed nothing could ever re-key the identity."}
	}
	// The lockout invariant: at least one surviving authority keeps NO
	// expire at all. A failed or empty read tells nothing, so the contract's
	// own check is left to decide.
	keys, err := c.ListLedgerKeys(ctx)
	if err != nil || len(keys) == 0 {
		return nil
	}
	for _, k := range keys {
		if !strings.EqualFold(k.PublicKey, publicKey) && k.Expire == "" {
			return nil
		}
	}
	return &Error{Code: ErrValidation, Message: fmt.Sprintf(
		"addKey: this is the only key on '%s' with no expiry, so giving it one would leave every authority expiring and "+
			"lock the identity out on a timer. At least one key must have no expiry at all - a far-future date does not count.", c.Identity)}
}
