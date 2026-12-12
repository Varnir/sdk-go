package varnir

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests for the wave 1 behaviour no shared vector can see (each is marked
// NOT PINNED in the source): the client's memory of holds, the owner-key
// shortcut, the hold setting's clock-derived times, input validation, the
// recovery client, addKey's client-side refusals, the approval watcher's
// timing, the order-approval routing, and the wallet check past its quote.

func ok200(body string) resultAnswer { return resultAnswer{Status: 200, Body: json.RawMessage(body)} }

func text200(text string) resultAnswer { return resultAnswer{Status: 200, Text: &text} }

// scriptedClient is a testnet-shaped client over the scripted transport of
// results_test.go.
func scriptedClient(t *testing.T, privateKey string, reads map[string][]resultAnswer, ledger ...string) (*Client, *scripted) {
	t.Helper()
	fake := &scripted{reads: map[string][]resultAnswer{}, posts: map[string]resultAnswer{}}
	for path, queue := range reads {
		fake.reads[path] = queue
	}
	for _, answer := range ledger {
		fake.ledger = append(fake.ledger, json.RawMessage(answer))
	}
	opts := testnetOptions(privateKey)
	opts.HTTPClient = &http.Client{Transport: fake}
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return c, fake
}

func errCode(err error) ErrorCode {
	var ve *Error
	if errors.As(err, &ve) {
		return ve.Code
	}
	return ""
}

func posted(fake *scripted) int {
	n := 0
	for _, r := range fake.requests {
		if r.Verb == http.MethodPost {
			n++
		}
	}
	return n
}

const committedHoldL2 = `{"$umid":"UMIDHELD","$summary":{"commit":1},"$streams":{"new":[],"updated":[]},` +
	`"$responses":[[{"id":"X","partitions":{}},{"id":"HOLDL2","hold":{"kind":"l2","state":"held","until":"2099-01-01T00:00:00.000Z"}}]]}`

func TestASendRemembersItsHoldUntilItIsCancelled(t *testing.T) {
	ctx := context.Background()
	c, fake := scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{
		"/book/orders":                 {ok200(`[]`)},
		"/console/stream/HOLDL2":       {ok200(vecHoldL2Doc)},
		"/receipt/UMIDHELD":            {ok200(`{"success":true,"umid":"UMIDHELD"}`)},
		"/console/stream/" + vecHoldL1: {ok200(vecHoldL1Doc)},
	}, committedHoldL2, `{"$umid":"UMIDCANCEL","$summary":{"commit":1}}`)

	sent, err := c.TransferOnLedger(ctx, "niles", vecOther, "1.5", "")
	if err != nil {
		t.Fatal(err)
	}
	if sent.Hold == nil || sent.Hold.ID != "HOLDL2" || sent.Settled {
		t.Fatalf("a held transfer reported Hold=%+v Settled=%v", sent.Hold, sent.Settled)
	}
	// Only the umid is passed: the client's own memory refuses it.
	_, err = c.WaitForTransfer(ctx, sent.UMID, WaitOptions{Interval: time.Millisecond})
	var ve *Error
	if !errors.As(err, &ve) || ve.Code != ErrWithdrawalHeld || ve.HoldID != "HOLDL2" || ve.HoldUntil != "2099-01-01T00:00:00.000Z" {
		t.Fatalf("WaitForTransfer on a remembered hold = %v, want WITHDRAWAL_HELD naming HOLDL2", err)
	}
	if _, err := c.CancelHeldTransfer(ctx, "HOLDL2"); err != nil {
		t.Fatal(err)
	}
	// Forgotten after the cancel: the next wait polls the receipt and reads
	// no hold.
	before := len(fake.requests)
	if _, err := c.WaitForTransfer(ctx, sent.UMID, WaitOptions{Interval: time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	for _, r := range fake.requests[before:] {
		if strings.Contains(r.Path, "HOLDL2") {
			t.Fatalf("a cancelled hold was still re-read: %s", describe(fake.requests[before:]))
		}
	}
}

// A held payinvoice records invoice {id, wallet, key, tenantId} on its l2.hold
// stream; the contract refuses the cancel unless it names that wallet as
// $o.wallet. A plain ledger hold sends $o.hold alone.
func TestCancellingAHeldInvoicePaymentNamesTheInvoiceWallet(t *testing.T) {
	ctx := context.Background()
	wallet := strings.Repeat("9", 64)
	invoiceDoc := `{"to":"` + vecOther + `","invoice":{"id":"` + strings.Repeat("b", 64) + `","wallet":"` + wallet +
		`","key":"niles:#native:5","tenantId":null},"hold":{"id":"HOLDL2","kind":"l2","reason":"new-address","state":"held","until":"2099-01-01T00:00:00.000Z","failedAttempts":0}}`
	outputsOf := func(fake *scripted) string {
		for _, r := range fake.requests {
			if r.Base == "ledger" {
				var body struct {
					Tx struct {
						O json.RawMessage `json:"$o"`
					} `json:"$tx"`
				}
				if err := json.Unmarshal([]byte(r.Body), &body); err != nil {
					t.Fatal(err)
				}
				return string(body.Tx.O)
			}
		}
		return ""
	}
	c, fake := scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{"/console/stream/HOLDL2": {ok200(invoiceDoc)}},
		`{"$umid":"UMIDCANCEL","$summary":{"commit":1}}`)
	if _, err := c.CancelHeldTransfer(ctx, "HOLDL2"); err != nil {
		t.Fatal(err)
	}
	if got, want := outputsOf(fake), `{"hold":{"$stream":"HOLDL2"},"wallet":{"$stream":"`+wallet+`"}}`; got != want {
		t.Fatalf("held invoice payment cancel $o = %s, want %s", got, want)
	}
	plain, plainFake := scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{"/console/stream/HOLDL2": {ok200(vecHoldL2Doc)}},
		`{"$umid":"UMIDCANCEL","$summary":{"commit":1}}`)
	if _, err := plain.CancelHeldTransfer(ctx, "HOLDL2"); err != nil {
		t.Fatal(err)
	}
	if got, want := outputsOf(plainFake), `{"hold":{"$stream":"HOLDL2"}}`; got != want {
		t.Fatalf("plain ledger hold cancel $o = %s, want %s", got, want)
	}
}

// A held payinvoice's release needs the invoice's streams as outputs, which
// SpeedUpTransfer does not name: it refuses before anything is signed.
func TestSpeedingUpAHeldInvoicePaymentIsRefusedBeforeAnythingIsSent(t *testing.T) {
	invoiceDoc := `{"to":"` + vecOther + `","invoice":{"id":"` + strings.Repeat("b", 64) + `","wallet":"` + strings.Repeat("9", 64) +
		`","key":"niles:#native:5","tenantId":null},"hold":{"id":"HOLDL2","kind":"l2","reason":"new-address","state":"held","until":"2099-01-01T00:00:00.000Z","failedAttempts":0}}`
	c, fake := ownerClient(t, map[string][]resultAnswer{"/console/stream/HOLDL2": {ok200(invoiceDoc), ok200(invoiceDoc)}})
	_, err := c.SpeedUpTransfer(context.Background(), "HOLDL2", "ABCDEFGHJKMNPQRS")
	if errCode(err) != ErrValidation {
		t.Fatalf("speed-up of a held invoice payment = %v, want VALIDATION", err)
	}
	for _, r := range fake.requests {
		if r.Base == "ledger" {
			t.Fatalf("a transaction was sent: %s", describe(fake.requests))
		}
	}
}

func TestAReleasedSpeedUpForgetsTheHold(t *testing.T) {
	c, _ := scriptedClient(t, vecPrivateKey, nil)
	c.rememberHold("U1", TransferHold{ID: "HOLDL1", State: HoldStateHeld})
	c.rememberHold("U2", TransferHold{ID: "OTHER", State: HoldStateHeld})
	c.forgetHold("HOLDL1")
	if c.knownHold("U1") != nil || c.knownHold("U2") == nil {
		t.Fatal("forgetHold must drop exactly the holds with that id")
	}
}

// ownerClient is a client whose key IS the identity's owner key: the
// identity is the key's own hash.
func ownerClient(t *testing.T, reads map[string][]resultAnswer, ledger ...string) (*Client, *scripted) {
	t.Helper()
	c, fake := scriptedClient(t, vecPrivateKey, reads, ledger...)
	identity, err := ComputeIdentity(c.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	c.Identity = identity
	return c, fake
}

func TestTheOwnerKeyIsKnownWithoutARead(t *testing.T) {
	c, fake := ownerClient(t, nil, `{"$umid":"U","$summary":{"commit":1},"$responses":[{"effectiveAt":"2099-01-01T00:00:00.000Z"}]}`)
	change, err := c.SetWithdrawalHold(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.requests) != 1 || fake.requests[0].Base != "ledger" {
		t.Fatalf("the owner key hashes to the identity, so no authority read is needed: %s", describe(fake.requests))
	}
	if change.EffectiveAt != "2099-01-01T00:00:00.000Z" {
		t.Fatalf("EffectiveAt = %q", change.EffectiveAt)
	}
}

func TestSetWithdrawalHoldTimes(t *testing.T) {
	ctx := context.Background()
	// On: effective at the submit time.
	c, _ := scriptedClient(t, vecPrivateKey, nil, `{"$umid":"U","$summary":{"commit":1}}`)
	before := time.Now().Add(-time.Millisecond)
	on, err := c.SetWithdrawalHold(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	at, err := time.Parse(time.RFC3339Nano, on.EffectiveAt)
	if err != nil || at.Before(before.Truncate(time.Millisecond)) || at.After(time.Now()) || !strings.HasSuffix(on.EffectiveAt, "Z") {
		t.Fatalf("on EffectiveAt = %q, want the submit time as toISOString writes it", on.EffectiveAt)
	}

	// Off with neither $responses nor a readable identity: submit + 24 h.
	c, _ = ownerClient(t, nil, `{"$umid":"U","$summary":{"commit":1}}`)
	submitted := time.Now()
	off, err := c.SetWithdrawalHold(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	at, _ = time.Parse(time.RFC3339Nano, off.EffectiveAt)
	if d := at.Sub(submitted.Add(24 * time.Hour)); d < -time.Second || d > time.Second {
		t.Fatalf("off EffectiveAt = %q, want about 24 h after the submit", off.EffectiveAt)
	}
}

func TestSpeedUpRefusesWithoutTheOwnerKeyOrACode(t *testing.T) {
	ctx := context.Background()
	c, fake := scriptedClient(t, vecPrivateKey, nil)
	if _, err := c.SpeedUpTransfer(ctx, "H", "0000"); errCode(err) != ErrHoldCodeInvalid || len(fake.requests) != 0 {
		t.Fatalf("an implausible code = %v after %d requests, want HOLD_CODE_INVALID before any", err, len(fake.requests))
	}
	// The authority read fails: not proven the owner, so refused.
	if _, err := c.SpeedUpTransfer(ctx, "H", "ABCDEFGHJKMNPQRS"); errCode(err) != ErrHoldOwnerKeyRequired {
		t.Fatalf("an unreadable authority list = %v, want HOLD_OWNER_KEY_REQUIRED", err)
	}
	if _, err := c.SetWithdrawalHold(ctx, false); errCode(err) != ErrHoldOwnerKeyRequired || posted(fake) != 0 {
		t.Fatalf("turning protection off without the owner key = %v", err)
	}
}

func TestLearnKnownAddressesValidatesBeforeSending(t *testing.T) {
	ctx := context.Background()
	c, fake := scriptedClient(t, vecPrivateKey, nil)
	for _, tc := range []struct {
		signs, umids []string
	}{
		{nil, nil},
		{[]string{"abc"}, nil},
		{nil, []string{strings.Repeat("g", 64)}},
		{[]string{strings.Repeat("a", 63)}, nil},
	} {
		if _, err := c.LearnKnownAddresses(ctx, tc.signs, tc.umids); errCode(err) != ErrValidation {
			t.Errorf("LearnKnownAddresses(%v, %v) = %v, want VALIDATION", tc.signs, tc.umids, err)
		}
	}
	if len(fake.requests) != 0 {
		t.Fatalf("validation must come before any request: %s", describe(fake.requests))
	}
}

func TestWaitForTransferTimesOutWithAPlainError(t *testing.T) {
	c, _ := scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{"/receipt/UMIDX": {text200("Invalid UMID")}})
	_, err := c.WaitForTransfer(context.Background(), "UMIDX", WaitOptions{Timeout: 20 * time.Millisecond, Interval: time.Millisecond})
	var ve *Error
	if err == nil || errors.As(err, &ve) || !strings.Contains(err.Error(), "had not completed after 20ms") {
		t.Fatalf("a timeout = %v, want a plain error naming the wait", err)
	}
}

func TestHoldRejectionsClassify(t *testing.T) {
	for message, want := range map[string]ErrorCode{
		"WITHDRAWAL_HELD: withdrawal held until 2099-01-01T00:00:00.000Z":         ErrWithdrawalHeld,
		"HOLD_NOT_ACTIVE: hold already cancelled":                                 ErrHoldNotActive,
		"hold already released - nothing to do":                                   ErrHoldNotActive,
		"HOLD_CODE_INVALID: invalid speed-up code":                                ErrHoldCodeInvalid,
		"HOLD_SPEEDUP_LOCKED: speed-up locked after 5 wrong codes":                ErrHoldSpeedupLocked,
		"HOLD_OWNER_KEY_REQUIRED: turning the protection off needs the owner key": ErrHoldOwnerKeyRequired,
		"speed-up needs the owner key":                                            ErrHoldOwnerKeyRequired,
		"Order Already Consumed":                                                  ErrAlreadySettled,
	} {
		if got := ClassifyRejection(message); got != want {
			t.Errorf("ClassifyRejection(%q) = %s, want %s", message, got, want)
		}
	}
	held := newRejection("WITHDRAWAL_HELD: transfer held until 2099-01-01T00:00:00.000Z")
	if held.HoldUntil != "2099-01-01T00:00:00.000Z" {
		t.Fatalf("HoldUntil = %q", held.HoldUntil)
	}
}

func TestLeaveTenantRefusals(t *testing.T) {
	ctx := context.Background()
	c, fake := scriptedClient(t, vecPrivateKey, nil,
		`{"$summary":{"commit":0,"errors":["Varnir.Tenants: tm belongs to another tenant"]}}`)
	c.TenantsContract = strings.Repeat("d", 64)
	if _, err := c.LeaveTenant(ctx, vecIdentity); errCode(err) != ErrValidation {
		t.Fatalf("tenantId = own identity: %v", err)
	}
	if _, err := c.LeaveTenant(ctx, strings.Repeat("E", 64)); errCode(err) != ErrValidation {
		t.Fatalf("an upper-case tenantId: %v", err)
	}
	if len(fake.requests) != 0 {
		t.Fatal("validation must come before any request")
	}
	// Any other refusal is the ledger's error, not "already left".
	if r, err := c.LeaveTenant(ctx, ""); err == nil || r != nil || errCode(err) != ErrContractRejected {
		t.Fatalf("another tenant's record = %+v, %v; want CONTRACT_REJECTED", r, err)
	}
}

func TestAddKeyClientSideRefusals(t *testing.T) {
	ctx := context.Background()
	window := int64(1000)
	ownerKey, _ := PublicKeyFor(vecPrivateKey)
	c, fake := scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{
		// Every other authority carries an expiry, so the added key is the
		// only one that could stay permanent.
		"/console/stream/" + vecIdentity + "%3Astream": {ok200(`{"authorities":[{"public":"0xother","type":"secp256k1","stake":100,"expire":"2099-01-01T00:00:00Z"},` +
			`{"public":"` + vecPublicKey + `","type":"secp256k1","stake":80}]}`)},
		"/console/stream/" + vecIdentity: {ok200(`{"restrictions":{}}`)},
	})
	owner, _ := ComputeIdentity(ownerKey)
	for name, opts := range map[string]AddKeyOptions{
		"type mismatch":            {PublicKey: vecPublicKey, Role: RoleProposer, Type: MLDSA65},
		"threshold on offledger":   {PublicKey: vecPublicKey, Role: RoleOffledger, ApprovalThreshold: "0"},
		"threshold on proposer":    {PublicKey: vecPublicKey, Role: RoleProposer, ApprovalThresholdPerAsset: []AssetThreshold{{"TRX-NILE.#native", "1"}}},
		"periodCap without window": {PublicKey: vecPublicKey, Role: RoleProposer, Policy: &SpendPolicy{Rules: []AssetRule{{Asset: "A", PeriodCap: "1"}}}},
		"zone-less expire":         {PublicKey: vecPublicKey, Role: RoleProposer, Expire: "2030-01-01T00:00:00"},
		"not a real date":          {PublicKey: vecPublicKey, Role: RoleProposer, Expire: "2030-02-30T00:00:00Z"},
		"expire in the past":       {PublicKey: vecPublicKey, Role: RoleProposer, Expire: "2020-01-01T00:00:00Z"},
		"the last permanent key":   {PublicKey: vecPublicKey, Role: RoleProposer, Expire: "2099-01-01T00:00:00Z"},
		"unknown role":             {PublicKey: vecPublicKey, Role: "admin"},
	} {
		if _, err := c.AddKeyWithOptions(ctx, opts); errCode(err) != ErrValidation {
			t.Errorf("%s: %v, want VALIDATION", name, err)
		}
	}
	// The owner key itself may never be given an expiry.
	c.Identity = owner
	if _, err := c.AddKeyWithOptions(ctx, AddKeyOptions{PublicKey: ownerKey, Role: RoleProposer, Expire: "2099-01-01T00:00:00Z"}); errCode(err) != ErrValidation {
		t.Errorf("an expiring owner key: %v, want VALIDATION", err)
	}
	if posted(fake) != 0 {
		t.Fatalf("a refused key change must send nothing: %s", describe(fake.requests))
	}
	// A rule with its window is fine.
	c.Identity = vecIdentity
	fake.ledger = []json.RawMessage{json.RawMessage(`{"$umid":"U","$summary":{"commit":1}}`)}
	if _, err := c.AddKeyWithOptions(ctx, AddKeyOptions{PublicKey: vecPublicKey, Role: RoleProposer,
		Policy: &SpendPolicy{Rules: []AssetRule{{Asset: "A", PeriodCap: "1", WindowMs: &window}}}}); err != nil {
		t.Fatal(err)
	}
}

func TestUseApiKeyNeedsTheWholePair(t *testing.T) {
	c, _ := scriptedClient(t, vecPrivateKey, nil)
	if err := c.UseApiKey(KeyPair{PrivateKey: vecAPIPrivateKey}); errCode(err) != ErrValidation {
		t.Fatalf("a half pair = %v, want VALIDATION", err)
	}
	if err := c.UseApiKey(KeyPair{PublicKey: vecPublicKey}); errCode(err) != ErrValidation {
		t.Fatalf("a half pair = %v, want VALIDATION", err)
	}
}

func TestWatchPendingApprovals(t *testing.T) {
	proposal := `{"requiresTreasury":true,"umid":"U","request":{"network":"TRX-NILE","token":"#native","amount":"1"},"expiresAt":"2099-01-01T00:00:00.000Z"}`
	c, _ := scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{
		"/console/stream/" + vecIdentity: {
			ok200(`{"pendingTreasury":{"P1":{"umid":"U1"}}}`),
			ok200(`{"pendingTreasury":{"P1":{"umid":"U1"},"P2":{"umid":"U2"}}}`),
		},
		"/console/stream/P1": {ok200(proposal)},
		"/console/stream/P2": {ok200(proposal)},
	})
	var mu sync.Mutex
	reported := []string{}
	got := make(chan string, 16)
	// An hour between polls: the first report can only come from the poll
	// that runs at once.
	stop := c.WatchPendingApprovals(context.Background(), func(a PendingApproval) { got <- a.ID }, WatchOptions{Interval: time.Hour})
	select {
	case id := <-got:
		reported = append(reported, id)
	case <-time.After(2 * time.Second):
		t.Fatal("the first poll must run at once")
	}
	stop()

	// Short interval: P1 is reported once, then P2, however many polls run.
	stop = c.WatchPendingApprovals(context.Background(), func(a PendingApproval) {
		mu.Lock()
		defer mu.Unlock()
		reported = append(reported, a.ID)
	}, WatchOptions{Interval: time.Millisecond})
	time.Sleep(50 * time.Millisecond)
	stop()
	time.Sleep(5 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(reported, ",") != "P1,P1,P2" {
		t.Fatalf("reported %v, want P1 once per watcher, then P2", reported)
	}
}

func TestWatchPendingApprovalsReportsErrorsAndGoesOn(t *testing.T) {
	c, fake := scriptedClient(t, vecPrivateKey, nil)
	errs := make(chan error, 64)
	stop := c.WatchPendingApprovals(context.Background(), func(PendingApproval) {}, WatchOptions{
		Interval: time.Millisecond,
		OnError:  func(err error) { errs <- err },
	})
	defer stop()
	for i := 0; i < 2; i++ {
		select {
		case <-errs:
		case <-time.After(2 * time.Second):
			t.Fatal("a failed poll must reach OnError, and the watcher must poll again")
		}
	}
	stop()
	fake.mu.Lock()
	n := len(fake.requests)
	fake.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.requests) > n+len(testnetGateways) {
		t.Fatalf("polls went on after stop: %d then %d requests", n, len(fake.requests))
	}
}

// ---- G1: order approval routing ------------------------------------------

func orderClient(t *testing.T, meta, state string, ledger ...string) (*Client, *scripted) {
	t.Helper()
	return scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{
		"/console/stream/" + vecIdentity + "%3Astream": {ok200(meta)},
		"/console/stream/" + vecIdentity:               {ok200(state)},
		"/book/orders":                                 {ok200(`[]`)},
	}, ledger...)
}

var testOrder = CreateOrderOptions{Give: OrderLeg{Chain: "niles", Amount: "1.5"}, Want: OrderLeg{Chain: "niles", Amount: "1.5"}, ExpireMs: vecOrderExpire}

func TestPlaceOrderProposesWhenApprovalIsNeeded(t *testing.T) {
	c, fake := orderClient(t, vecTreasuryMeta, `{"hasTreasury":true,"restrictions":{}}`,
		`{"$umid":"UPROP","$summary":{"commit":1},"$responses":[{"proposal":"PROP1","expiresAt":"2099-01-01T00:00:00.000Z"}]}`)
	placed, err := c.PlaceOrder(context.Background(), testOrder)
	if err != nil {
		t.Fatal(err)
	}
	if placed.Status != OrderAwaitingApproval || placed.Proposal != "PROP1" || placed.UMID != "UPROP" || placed.ExpiresAt == "" {
		t.Fatalf("placed = %+v", placed)
	}
	if !strings.Contains(fake.requests[len(fake.requests)-1].Body, `"$entry":"proposeOrder"`) {
		t.Fatal("the order was not raised as a proposal")
	}
}

func TestPlaceOrderRaisesAGatedOrderForApproval(t *testing.T) {
	c, fake := orderClient(t, vecOwnerMeta, `{"restrictions":{}}`,
		`{"$umid":"UPROP","$summary":{"commit":1},"$streams":{"new":[{"id":"PROPSTREAM"}]}}`)
	fake.posts["/order"] = ok200(`{"status":"fail","code":"APPROVAL_REQUIRED","error":"this order needs approval"}`)
	placed, err := c.PlaceOrder(context.Background(), testOrder)
	if err != nil {
		t.Fatal(err)
	}
	if placed.Status != OrderAwaitingApproval || placed.Proposal != "PROPSTREAM" {
		t.Fatalf("a gated order = %+v, want awaiting approval on the created stream", placed)
	}

	fake.posts["/order"] = ok200(`{"status":"fail","code":"plan_limit","limit":"openOrders","planId":"free","count":5,"cap":5}`)
	fake.ledger = nil
	_, err = c.PlaceOrder(context.Background(), testOrder)
	var ve *Error
	if !errors.As(err, &ve) || ve.Code != ErrPlanLimit || ve.PlanLimit == nil || ve.PlanLimit.Cap != 5 {
		t.Fatalf("a plan-limited order = %v, want PLAN_LIMIT with the refusal", err)
	}

	fake.posts["/order"] = ok200(`{"status":"ok"}`)
	placed, err = c.PlaceOrder(context.Background(), testOrder)
	if err != nil || placed.Status != OrderPosted {
		t.Fatalf("an accepted order = %+v, %v", placed, err)
	}
}

func TestApproveAndVoidRefusals(t *testing.T) {
	ctx := context.Background()
	ownWire := vecOwnWireKey
	ownHash := keyHash("", ownWire)
	doc := func(extra string) string {
		return strings.Replace(vecOrderDoc, `"kind":"swap-order"`, `"kind":"swap-order"`+extra, 1)
	}
	for name, tc := range map[string]struct {
		doc, meta string
		want      ErrorCode
	}{
		"approved":     {doc(`,"approved":"UA","approvedBy":"k"`), vecTreasuryMeta, ErrAlreadySettled},
		"voided":       {doc(`,"voided":"UV","voidedBy":"k"`), vecTreasuryMeta, ErrAlreadySettled},
		"expired":      {strings.Replace(vecOrderDoc, "2099-01-01", "2020-01-01", 1), vecTreasuryMeta, ErrExpired},
		"own proposal": {strings.Replace(vecOrderDoc, strings.Repeat("f", 64), ownHash, 1), vecTreasuryMeta, ErrTreasuryGated},
		"low stake":    {vecOrderDoc, strings.Replace(vecTreasuryMeta, `"stake":80,"label":"treasury"`, `"stake":50,"label":"proposer"`, 1), ErrNotOwner},
		"not one":      {`{"kind":"other"}`, vecTreasuryMeta, ErrNotFound},
	} {
		c, fake := scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{
			"/console/stream/PROPORDER":                    {ok200(tc.doc)},
			"/console/stream/" + vecIdentity + "%3Astream": {ok200(tc.meta)},
			"/console/stream/" + vecIdentity:               {ok200(`{"restrictions":{}}`)},
		})
		if _, err := c.ApproveOrder(ctx, "PROPORDER"); errCode(err) != tc.want {
			t.Errorf("%s: ApproveOrder = %v, want %s", name, err, tc.want)
		}
		if posted(fake) != 0 {
			t.Errorf("%s: a refused approval sent something", name)
		}
	}

	// The proposing key may void its own proposal whatever its stake.
	proposerMeta := strings.Replace(vecTreasuryMeta, `"stake":80,"label":"treasury"`, `"stake":50,"label":"proposer"`, 1)
	c, _ := scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{
		"/console/stream/PROPORDER":                    {ok200(strings.Replace(vecOrderDoc, strings.Repeat("f", 64), ownHash, 1))},
		"/console/stream/" + vecIdentity + "%3Astream": {ok200(proposerMeta)},
		"/console/stream/" + vecIdentity:               {ok200(`{"restrictions":{}}`)},
	}, `{"$umid":"UVOID","$summary":{"commit":1}}`)
	if umid, err := c.VoidOrderProposal(ctx, "PROPORDER"); err != nil || umid != "UVOID" {
		t.Fatalf("the proposer voiding its own proposal = %q, %v", umid, err)
	}
}

func TestListPendingOrderApprovalsKeepsTheStreamOrder(t *testing.T) {
	approved := strings.Replace(vecOrderDoc, `"kind":"swap-order"`, `"kind":"swap-order","approved":"UA"`, 1)
	c, _ := scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{
		"/console/stream/" + vecIdentity: {ok200(`{"pendingOrderApprovals":{"PZ":{"give":{"network":"SEP","token":"#native","amount":"7"}},"PA":{},"PDONE":{}}}`)},
		"/console/stream/PZ":             {ok200(vecOrderDoc)},
		"/console/stream/PA":             {ok200(vecOrderDoc)},
		"/console/stream/PDONE":          {ok200(approved)},
	})
	pending, err := c.ListPendingOrderApprovals(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 2 || pending[0].ID != "PZ" || pending[1].ID != "PA" {
		t.Fatalf("pending = %+v, want PZ then PA (stream order; the approved one left out)", pending)
	}
	if pending[0].Give.Network != "SEP" || pending[1].Give.Network != "TRX-NILE" || pending[0].Expire == nil || *pending[0].Expire != 1800000000000 {
		t.Fatalf("legs/expire = %+v", pending)
	}
}
