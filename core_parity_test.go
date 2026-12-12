package varnir

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

// The core.json sections added for SDK parity wave 1: the deterministic
// helpers (G6) and the withdrawal-hold parsers (G2), each checked against
// the values the TypeScript reference computed.

func loadCoreSections(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile("testdata/core.json")
	if err != nil {
		t.Fatalf("core vectors missing - run ./copy-vectors.sh: %v", err)
	}
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sections); err != nil {
		t.Fatalf("core vectors unreadable: %v", err)
	}
	return sections
}

func decodeSection(t *testing.T, sections map[string]json.RawMessage, key string, out any) {
	t.Helper()
	raw, ok := sections[key]
	if !ok {
		t.Fatalf("core.json has no %q section", key)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("core.json %q unreadable: %v", key, err)
	}
	if v := reflect.ValueOf(out).Elem(); v.Kind() == reflect.Slice && v.Len() == 0 {
		t.Fatalf("core.json %q has no cases - a suite checking zero cases is worse than none", key)
	}
}

// sameJSON compares a Go value with an expected JSON value by meaning.
func sameJSON(t *testing.T, got any, want json.RawMessage) bool {
	t.Helper()
	gotRaw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var a, b any
	if err := json.Unmarshal(gotRaw, &a); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := json.Unmarshal(want, &b); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return reflect.DeepEqual(a, b)
}

func TestSignedMessagesMatchTheReference(t *testing.T) {
	var v struct {
		Prefix     string `json:"prefix"`
		MaxBytes   int    `json:"maxBytes"`
		PrivateKey string `json:"privateKey"`
		PublicKey  string `json:"publicKey"`
		Sign       []struct {
			Message   string `json:"message"`
			Text      string `json:"text"`
			Signature string `json:"signature"`
		} `json:"sign"`
		Refuse []struct {
			Message string `json:"message"`
			Problem string `json:"problem"`
		} `json:"refuse"`
		Verify []struct {
			Message   string `json:"message"`
			Signature string `json:"signature"`
			PublicKey string `json:"publicKey"`
			Expected  bool   `json:"expected"`
		} `json:"verify"`
	}
	sections := loadCoreSections(t)
	if err := json.Unmarshal(sections["signedMessages"], &v); err != nil {
		t.Fatal(err)
	}
	if v.Prefix != SignedMessagePrefix || v.MaxBytes != MaxSignedMessageBytes {
		t.Fatalf("prefix/max = %q/%d, the reference has %q/%d", SignedMessagePrefix, MaxSignedMessageBytes, v.Prefix, v.MaxBytes)
	}
	if len(v.Sign) == 0 || len(v.Refuse) == 0 || len(v.Verify) == 0 {
		t.Fatal("signedMessages has an empty list")
	}
	if pub, err := PublicKeyFor(v.PrivateKey); err != nil || pub != v.PublicKey {
		t.Fatalf("public key %q (%v), want %q", pub, err, v.PublicKey)
	}
	for _, c := range v.Sign {
		if got := SignedMessageText(c.Message); got != c.Text {
			t.Errorf("SignedMessageText(%q) = %q, want %q", c.Message, got, c.Text)
		}
		// secp256k1 signing is deterministic (RFC 6979), so the bytes compare.
		sig, err := SignMessage(c.Message, v.PrivateKey)
		if err != nil || sig != c.Signature {
			t.Errorf("SignMessage(%q) = %q (%v), want %q", c.Message, sig, err, c.Signature)
		}
		if !VerifyMessage(c.Message, c.Signature, v.PublicKey) {
			t.Errorf("VerifyMessage(%q) refused the reference's own signature", c.Message)
		}
	}
	for _, c := range v.Refuse {
		if got := SignedMessageProblem(c.Message); got != c.Problem {
			t.Errorf("SignedMessageProblem(%d bytes) = %q, want %q", len(c.Message), got, c.Problem)
		}
		if _, err := SignMessage(c.Message, v.PrivateKey); err == nil {
			t.Errorf("SignMessage(%d bytes) signed a message the reference refuses", len(c.Message))
		}
	}
	for _, c := range v.Verify {
		if got := VerifyMessage(c.Message, c.Signature, c.PublicKey); got != c.Expected {
			t.Errorf("VerifyMessage(%q, %q, %q) = %v, want %v", c.Message, c.Signature, c.PublicKey, got, c.Expected)
		}
	}
}

func TestPostQuantumSignedMessageRoundTrips(t *testing.T) {
	// ML-DSA-65 is not byte-compared across languages (sdk-maintenance.md);
	// sign-then-verify is the check, plus a tampered message failing.
	pair, err := GenerateKey(MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignMessage("I control this key.", pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyMessage("I control this key.", sig, pair.PublicKey) {
		t.Fatal("an ML-DSA-65 signed message did not verify")
	}
	if VerifyMessage("I control this key!", sig, pair.PublicKey) {
		t.Fatal("a tampered message verified")
	}
}

func TestFindLookalikeMatchesTheReference(t *testing.T) {
	var cases []struct {
		Name      string          `json:"name"`
		Network   string          `json:"network"`
		Candidate string          `json:"candidate"`
		Trusted   []string        `json:"trusted"`
		Expected  json.RawMessage `json:"expected"`
	}
	decodeSection(t, loadCoreSections(t), "findLookalike", &cases)
	for _, c := range cases {
		if got := FindLookalike(c.Network, c.Candidate, c.Trusted); !sameJSON(t, got, c.Expected) {
			raw, _ := json.Marshal(got)
			t.Errorf("%s: FindLookalike = %s, want %s", c.Name, raw, c.Expected)
		}
	}
}

func TestPayoutStatusMatchesTheReference(t *testing.T) {
	var cases []struct {
		Input struct {
			Status   string `json:"status"`
			Outcome  string `json:"outcome"`
			Kind     string `json:"kind"`
			Hold     string `json:"hold"`
			RefundAt string `json:"refundAt"`
		} `json:"input"`
		Expected json.RawMessage `json:"expected"`
	}
	decodeSection(t, loadCoreSections(t), "payoutStatus", &cases)
	for _, c := range cases {
		got := PayoutStatus(PayoutStatusInput{Status: c.Input.Status, Outcome: c.Input.Outcome, Kind: c.Input.Kind, Hold: c.Input.Hold, RefundAt: c.Input.RefundAt})
		if !sameJSON(t, got, c.Expected) {
			raw, _ := json.Marshal(got)
			t.Errorf("PayoutStatus(%+v) = %s, want %s", c.Input, raw, c.Expected)
		}
	}
}

func TestParsePlanLimitMatchesTheReference(t *testing.T) {
	var cases []struct {
		Body     any             `json:"body"`
		Expected json.RawMessage `json:"expected"`
	}
	decodeSection(t, loadCoreSections(t), "parsePlanLimit", &cases)
	for _, c := range cases {
		got := ParsePlanLimit(c.Body)
		if !sameJSON(t, got, c.Expected) {
			raw, _ := json.Marshal(got)
			t.Errorf("ParsePlanLimit(%v) = %s, want %s", c.Body, raw, c.Expected)
		}
	}
}

func TestAdvancedOfferedOnMatchesTheReference(t *testing.T) {
	var cases []struct {
		Network     string `json:"network"`
		Environment string `json:"environment"`
		Expected    bool   `json:"expected"`
	}
	decodeSection(t, loadCoreSections(t), "advancedOfferedOn", &cases)
	for _, c := range cases {
		if got := AdvancedOfferedOn(c.Network, c.Environment); got != c.Expected {
			t.Errorf("AdvancedOfferedOn(%q, %q) = %v, want %v", c.Network, c.Environment, got, c.Expected)
		}
	}
}

func TestMarketsAccessMessageMatchesTheReference(t *testing.T) {
	var cases []struct {
		Fields struct {
			Operator string `json:"operator"`
			Tenant   string `json:"tenant"`
			Identity string `json:"identity"`
			Nonce    string `json:"nonce"`
			At       int64  `json:"at"`
		} `json:"fields"`
		Action   string `json:"action"`
		Expected string `json:"expected"`
	}
	decodeSection(t, loadCoreSections(t), "marketsAccessMessage", &cases)
	for _, c := range cases {
		f := MarketsAccessFields{Operator: c.Fields.Operator, Tenant: c.Fields.Tenant, Identity: c.Fields.Identity, Nonce: c.Fields.Nonce, At: c.Fields.At}
		if got := MarketsAccessMessage(f, c.Action); got != c.Expected {
			t.Errorf("MarketsAccessMessage(%s) = %q, want %q", c.Action, got, c.Expected)
		}
	}
}

func TestMembershipMasterOfMatchesTheReference(t *testing.T) {
	var cases []struct {
		TM       any     `json:"tm"`
		Expected *string `json:"expected"`
	}
	decodeSection(t, loadCoreSections(t), "membershipMasterOf", &cases)
	for _, c := range cases {
		want := ""
		if c.Expected != nil {
			want = *c.Expected
		}
		if got := MembershipMasterOf(c.TM); got != want {
			t.Errorf("MembershipMasterOf(%v) = %q, want %q", c.TM, got, want)
		}
	}
}

func TestOrderNeedsApprovalMatchesTheReference(t *testing.T) {
	var cases []struct {
		Name  string         `json:"name"`
		State map[string]any `json:"state"`
		Key   struct {
			Stake  int            `json:"stake"`
			Policy map[string]any `json:"policy"`
		} `json:"key"`
		Give     AssetAmount `json:"give"`
		Expected bool        `json:"expected"`
	}
	decodeSection(t, loadCoreSections(t), "orderNeedsApproval", &cases)
	for _, c := range cases {
		got, err := OrderNeedsApproval(c.State, c.Key.Stake, c.Key.Policy, c.Give)
		if err != nil || got != c.Expected {
			t.Errorf("%s: OrderNeedsApproval = %v (%v), want %v", c.Name, got, err, c.Expected)
		}
	}
}

func TestRecoveryIDsMatchTheReference(t *testing.T) {
	var cases []struct {
		PublicKey   string `json:"publicKey"`
		RecordID    string `json:"recordId"`
		NewIdentity string `json:"newIdentity"`
	}
	decodeSection(t, loadCoreSections(t), "recoveryIds", &cases)
	for _, c := range cases {
		record, identity, err := RecoveryIDs(c.PublicKey)
		if err != nil || record != c.RecordID || identity != c.NewIdentity {
			t.Errorf("RecoveryIDs(%q) = %q, %q (%v), want %q, %q", c.PublicKey, record, identity, err, c.RecordID, c.NewIdentity)
		}
	}
}

func TestWithdrawalHoldHelpersMatchTheReference(t *testing.T) {
	var v struct {
		Now       string `json:"now"`
		Constants struct {
			HoldMs         int    `json:"holdMs"`
			DisableDelayMs int    `json:"disableDelayMs"`
			MaxAttempts    int    `json:"maxAttempts"`
			CodePattern    string `json:"codePattern"`
		} `json:"constants"`
		WithdrawalHoldKey []struct {
			Network  string `json:"network"`
			Address  string `json:"address"`
			Expected string `json:"expected"`
		} `json:"withdrawalHoldKey"`
		LedgerHoldKey []struct {
			Identity string `json:"identity"`
			Expected string `json:"expected"`
		} `json:"ledgerHoldKey"`
		HoldKeyNetwork []struct {
			Network  string `json:"network"`
			Expected string `json:"expected"`
		} `json:"holdKeyNetwork"`
		Code []struct {
			Code       string `json:"code"`
			Normalised string `json:"normalised"`
			Plausible  bool   `json:"plausible"`
		} `json:"code"`
		HoldKindOfDoc []struct {
			Doc      map[string]any `json:"doc"`
			Expected string         `json:"expected"`
		} `json:"holdKindOfDoc"`
		ParseTransferHold []struct {
			Name     string `json:"name"`
			Raw      any    `json:"raw"`
			Fallback struct {
				ID   string `json:"id"`
				Kind string `json:"kind"`
			} `json:"fallback"`
			Expected json.RawMessage `json:"expected"`
		} `json:"parseTransferHold"`
		HoldFromResponses []struct {
			Name      string          `json:"name"`
			Responses any             `json:"responses"`
			Kind      string          `json:"kind"`
			Expected  json.RawMessage `json:"expected"`
		} `json:"holdFromResponses"`
		ReadWithdrawalHoldSetting []struct {
			Name     string          `json:"name"`
			Stream   json.RawMessage `json:"stream"`
			Expected json.RawMessage `json:"expected"`
		} `json:"readWithdrawalHoldSetting"`
	}
	sections := loadCoreSections(t)
	if err := json.Unmarshal(sections["withdrawalHold"], &v); err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse(time.RFC3339Nano, v.Now)
	if err != nil {
		t.Fatal(err)
	}
	if v.Constants.HoldMs != HoldMS || v.Constants.DisableDelayMs != HoldDisableDelayMS ||
		v.Constants.MaxAttempts != HoldMaxAttempts || v.Constants.CodePattern != HoldCodePattern.String() {
		t.Errorf("constants differ from the reference: %+v", v.Constants)
	}
	for _, c := range v.WithdrawalHoldKey {
		if got := WithdrawalHoldKey(c.Network, c.Address); got != c.Expected {
			t.Errorf("WithdrawalHoldKey(%q, %q) = %q, want %q", c.Network, c.Address, got, c.Expected)
		}
	}
	for _, c := range v.LedgerHoldKey {
		if got := LedgerHoldKey(c.Identity); got != c.Expected {
			t.Errorf("LedgerHoldKey(%q) = %q, want %q", c.Identity, got, c.Expected)
		}
	}
	for _, c := range v.HoldKeyNetwork {
		if got := HoldKeyNetwork(c.Network); got != c.Expected {
			t.Errorf("HoldKeyNetwork(%q) = %q, want %q", c.Network, got, c.Expected)
		}
	}
	for _, c := range v.Code {
		if got := NormaliseHoldCode(c.Code); got != c.Normalised {
			t.Errorf("NormaliseHoldCode(%q) = %q, want %q", c.Code, got, c.Normalised)
		}
		if got := IsPlausibleHoldCode(c.Code); got != c.Plausible {
			t.Errorf("IsPlausibleHoldCode(%q) = %v, want %v", c.Code, got, c.Plausible)
		}
	}
	for _, c := range v.HoldKindOfDoc {
		if got := HoldKindOfDoc(c.Doc); got != c.Expected {
			t.Errorf("HoldKindOfDoc(%v) = %q, want %q", c.Doc, got, c.Expected)
		}
	}
	for _, c := range v.ParseTransferHold {
		got := ParseTransferHold(c.Raw, c.Fallback.ID, c.Fallback.Kind, now)
		if !sameJSON(t, got, c.Expected) {
			raw, _ := json.Marshal(got)
			t.Errorf("%s: ParseTransferHold = %s, want %s", c.Name, raw, c.Expected)
		}
	}
	for _, c := range v.HoldFromResponses {
		got := HoldFromResponses(c.Responses, c.Kind, now)
		if !sameJSON(t, got, c.Expected) {
			raw, _ := json.Marshal(got)
			t.Errorf("%s: HoldFromResponses = %s, want %s", c.Name, raw, c.Expected)
		}
	}
	for _, c := range v.ReadWithdrawalHoldSetting {
		got := ReadWithdrawalHoldSetting(c.Stream, now)
		// sameJSON compares the known list in order: the reference lists
		// them in the order the ledger stores them.
		if !sameJSON(t, got, c.Expected) {
			raw, _ := json.Marshal(got)
			t.Errorf("%s: ReadWithdrawalHoldSetting = %s, want %s", c.Name, raw, c.Expected)
		}
	}
}
