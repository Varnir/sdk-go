package varnir

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Send's payout speed (SendOptions.Speed): validated before anything goes
// out, reported on an L1 withdrawal's result, and - only when the caller
// chose one explicitly - recorded with Varnir's API by a signed, best-effort
// POST /api/withdrawals/speed that can never fail the send.
//
// Ported from the reference's test/send-speed.test.ts.
// The signature check uses VerifyPayload over "<routeTag>\n<timestamp>\n
// <body>", which is the message the scanner's requireIdentityOwner verifies,
// and the identity check is the same ComputeIdentity comparison it makes.

const (
	speedUMID          = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	speedProposal      = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	speedRouteTag      = "POST /api/withdrawals/speed"
	speedRecipientIdty = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

// speedReply answers one POST /api/withdrawals/speed: an HTTP status, or a
// network error when networkError is set.
type speedReply struct {
	status       int
	networkError bool
}

type speedCall struct {
	method  string
	url     string
	headers http.Header
	body    string
}

// speedTransport answers /api/withdrawals/speed from replies (in order; the
// last one repeats) and hands everything else to the vector recorder, whose
// fixtures send the withdrawal down the L1 path.
type speedTransport struct {
	rec     *recorder
	replies []speedReply

	mu    sync.Mutex
	calls []speedCall
}

func (s *speedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path != "/api/withdrawals/speed" {
		return s.rec.RoundTrip(req)
	}
	raw, _ := io.ReadAll(req.Body)
	s.mu.Lock()
	s.calls = append(s.calls, speedCall{method: req.Method, url: req.URL.String(), headers: req.Header.Clone(), body: string(raw)})
	n := len(s.calls)
	s.mu.Unlock()

	replies := s.replies
	if len(replies) == 0 {
		replies = []speedReply{{status: 200}}
	}
	reply := replies[min(n-1, len(replies)-1)]
	if reply.networkError {
		return nil, errors.New("scanner down (simulated)")
	}
	return &http.Response{
		StatusCode: reply.status,
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Request:    req,
	}, nil
}

// ledgerPosts is the $tx-carrying POSTs the recorder saw.
func ledgerPosts(rec *recorder) []captured {
	var out []captured
	for _, r := range rec.requests {
		if r.Verb == http.MethodPost && strings.Contains(r.Body, "$tx") {
			out = append(out, r)
		}
	}
	return out
}

type speedRun struct {
	result *SendResult
	err    error
	rec    *recorder
	st     *speedTransport
}

// withShortRetry shortens the 2 s production retry delay for one test.
func withShortRetry(t *testing.T) {
	t.Helper()
	saved := withdrawalSpeedRetryDelay
	withdrawalSpeedRetryDelay = 5 * time.Millisecond
	t.Cleanup(func() { withdrawalSpeedRetryDelay = saved })
}

func sendWithSpeed(t *testing.T, to string, opts SendOptions, replies []speedReply, ledgerAnswer map[string]string) speedRun {
	t.Helper()
	fixtures := map[string]string{
		"/wallets/by-address/TRX-NILE/" + vecAddress: notFoundFixture,
		"/": `{"$umid":"` + speedUMID + `","$summary":{"commit":1},"$streams":{"new":[],"updated":[]}}`,
	}
	for k, v := range ledgerAnswer {
		fixtures[k] = v
	}
	rec := newRecorder(fixtures)
	c := vectorClient(t, rec)
	// The identity this key actually onboarded - so the "own onboarding key"
	// check below is the route's real ComputeIdentity comparison.
	own, err := ComputeIdentity(c.PublicKey)
	if err != nil {
		t.Fatalf("ComputeIdentity: %v", err)
	}
	c.Identity = own
	st := &speedTransport{rec: rec, replies: replies}
	c.Transport.HTTP = &http.Client{Transport: st}
	res, err := c.SendWithOptions(context.Background(), "niles", to, "1", "", opts)
	return speedRun{result: res, err: err, rec: rec, st: st}
}

func TestSendSpeedUnknownIsRefusedBeforeAnything(t *testing.T) {
	for _, bad := range []PayoutSpeed{"fast", "ECONOMY", " economy", "1"} {
		run := sendWithSpeed(t, vecAddress, SendOptions{Speed: bad}, nil, nil)
		var ve *Error
		if !errors.As(run.err, &ve) || ve.Code != ErrValidation || !strings.Contains(ve.Message, "speed") {
			t.Errorf("speed %q -> %v, want ErrValidation naming speed", bad, run.err)
		}
		if run.result != nil || len(run.rec.requests) != 0 || len(run.st.calls) != 0 {
			t.Errorf("speed %q -> something was sent: %s", bad, describe(run.rec.requests))
		}
	}
	// The route does not matter: a ledger-bound send with a bad speed is refused too.
	run := sendWithSpeed(t, speedRecipientIdty, SendOptions{Speed: "warp"}, nil, nil)
	var ve *Error
	if !errors.As(run.err, &ve) || ve.Code != ErrValidation || len(run.rec.requests) != 0 {
		t.Errorf("bad speed on a ledger-bound send -> %v, %s", run.err, describe(run.rec.requests))
	}
}

func TestSendSpeedOmittedDefaultsToEconomyAndSendsNothingExtra(t *testing.T) {
	run := sendWithSpeed(t, vecAddress, SendOptions{}, nil, nil)
	if run.err != nil || run.result.SettledOn != "l1" || run.result.UMID != speedUMID {
		t.Fatalf("omitted speed: %+v, %v", run.result, run.err)
	}
	if run.result.Speed != PayoutSpeedEconomy {
		t.Errorf("Speed = %q, want economy", run.result.Speed)
	}
	if len(run.st.calls) != 0 {
		t.Errorf("an omitted speed issued %d speed request(s), want 0", len(run.st.calls))
	}
	if run.result.SpeedRecorded != nil {
		t.Errorf("SpeedRecorded = %v, want nil when speed was omitted", *run.result.SpeedRecorded)
	}
	// Send (the back-compat signature) takes the same path.
	rec := newRecorder(map[string]string{"/wallets/by-address/TRX-NILE/" + vecAddress: notFoundFixture})
	res, err := vectorClient(t, rec).Send(context.Background(), "niles", vecAddress, "1", "")
	if err != nil || res.Speed != PayoutSpeedEconomy || res.SpeedRecorded != nil {
		t.Errorf("Send: %+v, %v", res, err)
	}
}

func TestSendSpeedExplicitIsRecordedOnceSignedByTheOnboardingKey(t *testing.T) {
	for _, speed := range PayoutSpeeds() {
		run := sendWithSpeed(t, vecAddress, SendOptions{Speed: speed}, nil, nil)
		if run.err != nil || run.result.UMID != speedUMID {
			t.Fatalf("%s: %+v, %v", speed, run.result, run.err)
		}
		if run.result.Speed != speed {
			t.Errorf("%s: Speed = %q", speed, run.result.Speed)
		}
		if run.result.SpeedRecorded == nil || !*run.result.SpeedRecorded {
			t.Errorf("%s: SpeedRecorded = %v, want true on a 200", speed, run.result.SpeedRecorded)
		}
		if len(run.st.calls) != 1 {
			t.Fatalf("%s: %d speed requests, want exactly 1", speed, len(run.st.calls))
		}
		call := run.st.calls[0]
		if call.method != http.MethodPost || call.url != vecAPIBase+"/api/withdrawals/speed" {
			t.Errorf("%s: %s %s", speed, call.method, call.url)
		}
		wantBody := `{"umid":"` + speedUMID + `","speed":"` + string(speed) + `"}`
		if call.body != wantBody {
			t.Errorf("%s: body = %s, want exactly %s", speed, call.body, wantBody)
		}
		if call.headers.Get("Content-Type") != "application/json" {
			t.Errorf("%s: content-type = %q", speed, call.headers.Get("Content-Type"))
		}

		publicKey := call.headers.Get("X-Varnir-Api-Key")
		timestamp := call.headers.Get("X-Varnir-Timestamp")
		signature := call.headers.Get("X-Varnir-Signature")
		identity, err := ComputeIdentity(publicKey)
		ownKey, _ := PublicKeyFor(vecPrivateKey)
		wantIdentity, _ := ComputeIdentity(ownKey)
		if publicKey != ownKey || err != nil || identity != wantIdentity {
			t.Errorf("%s: signed by %q (identity %q, %v), want the identity's own onboarding key", speed, publicKey, identity, err)
		}
		if !isRecentMillis(timestamp) {
			t.Errorf("%s: timestamp %q is not current ms since the epoch", speed, timestamp)
		}
		if !VerifyPayload(speedRouteTag+"\n"+timestamp+"\n"+call.body, signature, publicKey) {
			t.Errorf("%s: signature does not verify over the route's own message", speed)
		}
		if VerifyPayload("POST /api/invoices\n"+timestamp+"\n"+call.body, signature, publicKey) {
			t.Errorf("%s: signature verifies under another route tag", speed)
		}

		posts := ledgerPosts(run.rec)
		if len(posts) != 1 || strings.Contains(posts[0].Body, "speed") {
			t.Errorf("%s: the speed leaked into the signed $tx (or %d posts): %v", speed, len(posts), posts)
		}
	}
}

func isRecentMillis(s string) bool {
	if s == "" {
		return false
	}
	var ms int64
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
		ms = ms*10 + int64(r-'0')
	}
	diff := time.Now().UnixMilli() - ms
	return diff > -60_000 && diff < 60_000
}

func TestSendSpeedRetriesOnceOn503(t *testing.T) {
	withShortRetry(t)

	run := sendWithSpeed(t, vecAddress, SendOptions{Speed: PayoutSpeedInstant}, []speedReply{{status: 503}, {status: 200}}, nil)
	if run.err != nil || len(run.st.calls) != 2 || run.result.SpeedRecorded == nil || !*run.result.SpeedRecorded {
		t.Fatalf("503 then 200: err=%v calls=%d recorded=%v", run.err, len(run.st.calls), run.result.SpeedRecorded)
	}
	if run.st.calls[1].body != run.st.calls[0].body {
		t.Error("the retry carried a different body")
	}

	run = sendWithSpeed(t, vecAddress, SendOptions{Speed: PayoutSpeedInstant}, []speedReply{{status: 503}}, nil)
	if run.err != nil || len(run.st.calls) != 2 {
		t.Fatalf("503 twice: err=%v calls=%d, want exactly two attempts", run.err, len(run.st.calls))
	}
	if run.result.SpeedRecorded == nil || *run.result.SpeedRecorded || run.result.Speed != PayoutSpeedInstant {
		t.Errorf("503 twice: SpeedRecorded=%v Speed=%q, want false/instant", run.result.SpeedRecorded, run.result.Speed)
	}
}

func TestSendSpeedGivesUpAtOnceOnOtherRefusals(t *testing.T) {
	withShortRetry(t)
	for _, status := range []int{429, 401, 400, 500} {
		run := sendWithSpeed(t, vecAddress, SendOptions{Speed: PayoutSpeedStandard}, []speedReply{{status: status}}, nil)
		if run.err != nil || run.result.UMID != speedUMID {
			t.Fatalf("%d: the send failed: %v", status, run.err)
		}
		if len(run.st.calls) != 1 {
			t.Errorf("%d: %d attempts, want 1 (no retry)", status, len(run.st.calls))
		}
		if run.result.SpeedRecorded == nil || *run.result.SpeedRecorded {
			t.Errorf("%d: SpeedRecorded = %v, want false", status, run.result.SpeedRecorded)
		}
	}
}

func TestSendSpeedNetworkErrorNeverFailsTheSend(t *testing.T) {
	withShortRetry(t)

	run := sendWithSpeed(t, vecAddress, SendOptions{Speed: PayoutSpeedStandard}, []speedReply{{networkError: true}}, nil)
	if run.err != nil || run.result.UMID != speedUMID || run.result.SettledOn != "l1" {
		t.Fatalf("network error failed the send: %+v, %v", run.result, run.err)
	}
	if run.result.SpeedRecorded == nil || *run.result.SpeedRecorded {
		t.Errorf("SpeedRecorded = %v, want false", run.result.SpeedRecorded)
	}
	if len(run.st.calls) != 2 {
		t.Errorf("%d attempts, want 2 (one retry)", len(run.st.calls))
	}

	run = sendWithSpeed(t, vecAddress, SendOptions{Speed: PayoutSpeedStandard}, []speedReply{{networkError: true}, {status: 200}}, nil)
	if run.err != nil || run.result.SpeedRecorded == nil || !*run.result.SpeedRecorded {
		t.Errorf("network error then 200: %v, %v", run.err, run.result.SpeedRecorded)
	}
}

func TestSendSpeedWithoutAnAPIBaseIsFalseNotAnError(t *testing.T) {
	rec := newRecorder(map[string]string{"/wallets/by-address/TRX-NILE/" + vecAddress: notFoundFixture})
	c := vectorClient(t, rec)
	c.Transport.APIBaseURL = ""
	res, err := c.SendWithOptions(context.Background(), "niles", vecAddress, "1", "", SendOptions{Speed: PayoutSpeedInstant})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if res.SpeedRecorded == nil || *res.SpeedRecorded || res.Speed != PayoutSpeedInstant {
		t.Errorf("SpeedRecorded=%v Speed=%q, want false/instant", res.SpeedRecorded, res.Speed)
	}
}

func TestSendSpeedHeldForCosignSendsNoSpeed(t *testing.T) {
	run := sendWithSpeed(t, vecAddress, SendOptions{Speed: PayoutSpeedInstant}, nil, map[string]string{
		"/": `{"$umid":"` + speedUMID + `","$summary":{"commit":1},"$streams":{"new":[{"id":"` + speedProposal + `"}],"updated":[]}}`,
		"/console/stream/" + speedProposal: `{"requiresTreasury":true,"umid":"` + speedUMID + `",` +
			`"request":{"network":"TRX-NILE","token":"#native","amount":"1000000","to":"` + vecAddress + `"},` +
			`"approved":null,"expiresAt":"2099-01-01T00:00:00Z"}`,
	})
	if run.err != nil || !run.result.Held || run.result.ProposalID != speedProposal {
		t.Fatalf("proposal: %+v, %v", run.result, run.err)
	}
	if len(run.st.calls) != 0 {
		t.Errorf("a held send issued %d speed request(s)", len(run.st.calls))
	}
	if run.result.Speed != "" || run.result.SpeedRecorded != nil {
		t.Errorf("a held send carries Speed=%q SpeedRecorded=%v, want neither", run.result.Speed, run.result.SpeedRecorded)
	}
}

func TestSendSpeedIgnoredOnLedgerSettlement(t *testing.T) {
	run := sendWithSpeed(t, speedRecipientIdty, SendOptions{Speed: PayoutSpeedInstant}, nil, nil)
	if run.err != nil || run.result.SettledOn != "ledger" {
		t.Fatalf("ledger route: %+v, %v", run.result, run.err)
	}
	if len(run.st.calls) != 0 {
		t.Errorf("a ledger settlement issued %d speed request(s)", len(run.st.calls))
	}
	if run.result.Speed != "" || run.result.SpeedRecorded != nil {
		t.Errorf("a ledger settlement carries Speed=%q SpeedRecorded=%v, want neither", run.result.Speed, run.result.SpeedRecorded)
	}
}
