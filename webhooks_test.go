package varnir

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// VerifyWebhookSignature / VerifyWebhookRequest - the receiver's half of the
// X-Varnir-Signature scheme (the scanner's webhook-security.ts).
// Mirrors the reference's test/webhook-verify.test.ts.
//
// The expected signatures are NOT produced by the code under test, nor by Go
// at all. They were computed once with Python's hmac module and cross-checked
// with `openssl dgst -sha256 -hmac` for the 0-offset vector (both agree), then
// hard-coded here:
//
//	python3 -c 'import hmac,hashlib; print(hmac.new(SECRET, f"{ts}.".encode()+BODY, hashlib.sha256).hexdigest())'
//
// A verifier that agreed only with itself would prove nothing.

const (
	whSecret = "whsec_3f9a1c2e7b4d6a8f0e1d2c3b4a5f6e7d"
	whStamp  = "1767225600" // 2026-01-01T00:00:00Z
	// Non-ASCII on purpose: the message is BYTES, and a UTF-8 slip shows up here.
	whBody = `{"event":"invoice.paid","invoiceId":"inv_42","amount":"1.5","memo":"café ☕"}`
)

var whNow = time.Unix(1767225600, 0)

// Python hmac over "<ts>." + BODY, keyed with whSecret, by offset from whStamp.
var whVectors = map[int64]string{
	0:    "f829d9ba9182c3277dcab44d9f2fefe9ce3e6d56e7fa8e3b61b355d289e3c065",
	-300: "942346097358a77ce11f958d7bbefac4b2f64507e676c5d7f3563ceb83988f9a",
	300:  "5513fa0b680bb4dda05c26335e1cdfd64462cff9567cd47c4667ff93764f2d66",
	-301: "030072f64df07c8fe4454744c06ca7efcf503c8a865943e95850c031997dbafa",
	301:  "0a9b25c5576886a300b559c112d839acb9a5ff889e87f0fd50a2c03024a4a13f",
	-600: "0975d5da5fbf197cd29b00a892c22a065d5861ef535b7799801d6afbf94d0d2e",
	-10:  "701c90bc3643cef94b5f29e7b872b8598bf6b96a9b9d891846260f2c0acdba96",
}

// Python hmac over "1767225600." + bytes([0x7b,0xff,0xfe,0x00,0x7d]) - not valid UTF-8.
const whRawBytesSig = "5f2694c19543b21bc9de52fae563d0bcf8bc1a6bb2202b7544599a7f681aa2ce"

var whGood = "v1=" + whVectors[0]

func whAt(offset int64) (stamp, sig string) {
	return itoa(1767225600 + offset), "v1=" + whVectors[offset]
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func whVerify(body, stamp, sig string, opts ...WebhookVerifyOptions) bool {
	o := WebhookVerifyOptions{Now: whNow}
	if len(opts) > 0 {
		o = opts[0]
		if o.Now.IsZero() {
			o.Now = whNow
		}
	}
	return VerifyWebhookSignature(whSecret, body, stamp, sig, o)
}

func TestWebhookConstantsMatchTheSender(t *testing.T) {
	if WebhookTimestampHeader != "x-varnir-timestamp" || WebhookSignatureHeader != "x-varnir-signature" || WebhookToleranceSeconds != 300 {
		t.Fatalf("constants = %q %q %d", WebhookTimestampHeader, WebhookSignatureHeader, WebhookToleranceSeconds)
	}
}

func TestWebhookIndependentVectorVerifies(t *testing.T) {
	if !whVerify(whBody, whStamp, whGood) {
		t.Error("a Python-hmac vector does not verify")
	}
	upper := "v1=" + strings.ToUpper(whVectors[0])
	if !whVerify(whBody, whStamp, upper) {
		t.Error("uppercase hex from a lenient sender should still verify")
	}
}

func TestWebhookTampering(t *testing.T) {
	var reserialised bytes.Buffer
	var parsed any
	_ = json.Unmarshal([]byte(whBody), &parsed)
	enc := json.NewEncoder(&reserialised)
	enc.SetIndent("", "  ")
	_ = enc.Encode(parsed)

	lastFlipped := whGood[:len(whGood)-1] + map[bool]string{true: "1", false: "0"}[strings.HasSuffix(whGood, "0")]
	cases := map[string]bool{
		"tampered body":                     whVerify(strings.Replace(whBody, "1.5", "15", 1), whStamp, whGood),
		"body with a trailing newline":      whVerify(whBody+"\n", whStamp, whGood),
		"re-serialised JSON":                whVerify(reserialised.String(), whStamp, whGood),
		"tampered timestamp (in tolerance)": whVerify(whBody, "1767225601", whGood),
		"one hex digit changed":             whVerify(whBody, whStamp, lastFlipped),
		"wrong secret":                      VerifyWebhookSignature(whSecret+"x", whBody, whStamp, whGood, WebhookVerifyOptions{Now: whNow}),
		"empty secret":                      VerifyWebhookSignature("", whBody, whStamp, whGood, WebhookVerifyOptions{Now: whNow}),
	}
	for name, got := range cases {
		if got {
			t.Errorf("%s -> true, want false", name)
		}
	}
}

func TestWebhookToleranceBothDirections(t *testing.T) {
	for offset, want := range map[int64]bool{-300: true, 300: true, -301: false, 301: false} {
		stamp, sig := whAt(offset)
		if got := whVerify(whBody, stamp, sig); got != want {
			t.Errorf("offset %+d s -> %v, want %v (boundary is inclusive)", offset, got, want)
		}
	}
	// A day old, with a signature that would otherwise be valid for it, is
	// covered by the ±301 cases; a signature for the wrong stamp fails anyway.
	if whVerify(whBody, itoa(1767225600-86400), whGood) {
		t.Error("a day old -> true")
	}

	stamp, sig := whAt(-600)
	if !whVerify(whBody, stamp, sig, WebhookVerifyOptions{ToleranceSeconds: 900}) {
		t.Error("ToleranceSeconds should widen the window")
	}
	if whVerify(whBody, stamp, sig) {
		t.Error("600 s old should fail at the default tolerance")
	}
	stamp, sig = whAt(-10)
	if !whVerify(whBody, stamp, sig) || whVerify(whBody, stamp, sig, WebhookVerifyOptions{ToleranceSeconds: 5}) {
		t.Error("ToleranceSeconds should narrow the window too")
	}
}

func TestWebhookDefaultClockIsTheRealClock(t *testing.T) {
	// The vector is stamped 2026-01-01; against the real clock (no Now) it is
	// far outside tolerance. A default of the zero Time or "no check" would
	// accept it.
	if time.Since(whNow) < time.Hour {
		t.Skip("the fixed vector is not stale against this machine's clock")
	}
	if VerifyWebhookSignature(whSecret, whBody, whStamp, whGood) {
		t.Error("a months-old delivery verified with the default clock")
	}
}

func TestWebhookMalformedHeadersAreFalse(t *testing.T) {
	bare := whVectors[0]
	if whVerify(whBody, whStamp, bare) {
		t.Error("bare hex without v1= (the old scheme) -> true")
	}
	if whVerify(whBody, whStamp, "v2="+bare) {
		t.Error("v2= prefix -> true")
	}
	if whVerify(whBody, whStamp, "") {
		t.Error("missing signature -> true")
	}
	if whVerify(whBody, "", whGood) {
		t.Error("missing timestamp -> true")
	}
	for _, ts := range []string{"", "abc", "1767225600.5", "-1767225600", "1.7672256e9", " ", "0x69559b00", "+1767225600"} {
		if whVerify(whBody, ts, whGood) {
			t.Errorf("non-integer timestamp %q -> true", ts)
		}
	}
	if whVerify(whBody, whStamp, whGood[:20]) {
		t.Error("truncated signature -> true")
	}
	if whVerify(whBody, whStamp, "v1="+strings.Repeat("z", 64)) {
		t.Error("non-hex signature -> true")
	}
	if VerifyWebhookSignature(whSecret, []byte(nil), whStamp, whGood, WebhookVerifyOptions{Now: whNow}) {
		t.Error("a nil body -> true")
	}
}

func TestWebhookByteBodies(t *testing.T) {
	if !VerifyWebhookSignature(whSecret, []byte(whBody), whStamp, whGood, WebhookVerifyOptions{Now: whNow}) {
		t.Error("[]byte body does not verify")
	}
	raw := []byte{0x7b, 0xff, 0xfe, 0x00, 0x7d}
	sig := "v1=" + whRawBytesSig
	if !VerifyWebhookSignature(whSecret, raw, whStamp, sig, WebhookVerifyOptions{Now: whNow}) {
		t.Error("a non-UTF-8 byte body does not verify byte-for-byte")
	}
	if VerifyWebhookSignature(whSecret, []byte{0x7b, 0xff, 0xfe, 0x01, 0x7d}, whStamp, sig, WebhookVerifyOptions{Now: whNow}) {
		t.Error("a single flipped byte still verifies")
	}
	// A string holding the same invalid bytes is the same message: Go strings
	// are bytes, and nothing decodes them.
	if !VerifyWebhookSignature(whSecret, string(raw), whStamp, sig, WebhookVerifyOptions{Now: whNow}) {
		t.Error("a string holding non-UTF-8 bytes does not verify byte-for-byte")
	}
}

func TestWebhookRequestHeaderLookup(t *testing.T) {
	now := WebhookVerifyOptions{Now: whNow}

	canonical := http.Header{}
	canonical.Set("X-Varnir-Timestamp", whStamp)
	canonical.Set("X-Varnir-Signature", whGood)
	if !VerifyWebhookRequest(whSecret, whBody, canonical, now) {
		t.Error("canonical http.Header -> false")
	}

	lower := http.Header{"x-varnir-timestamp": {whStamp}, "x-varnir-signature": {whGood}, "Host": {"example.test"}}
	if !VerifyWebhookRequest(whSecret, whBody, lower, now) {
		t.Error("lowercase-keyed http.Header -> false")
	}
	mixed := http.Header{"X-VARNIR-TIMESTAMP": {whStamp}, "X-Varnir-Signature": {whGood}}
	if !VerifyWebhookRequest(whSecret, []byte(whBody), mixed, now) {
		t.Error("mixed-case header keys -> false")
	}

	twice := http.Header{"X-Varnir-Timestamp": {whStamp}, "X-Varnir-Signature": {whGood, whGood}}
	if VerifyWebhookRequest(whSecret, whBody, twice, now) {
		t.Error("a header sent twice -> true, want treated as missing")
	}
	split := http.Header{"X-Varnir-Timestamp": {whStamp}, "X-Varnir-Signature": {whGood}, "x-varnir-signature": {whGood}}
	if VerifyWebhookRequest(whSecret, whBody, split, now) {
		t.Error("a header sent twice under two spellings -> true, want treated as missing")
	}
	if VerifyWebhookRequest(whSecret, whBody, http.Header{"X-Varnir-Signature": {whGood}}, now) {
		t.Error("missing timestamp header -> true")
	}
	if VerifyWebhookRequest(whSecret, whBody, http.Header{}, now) {
		t.Error("empty header -> true")
	}
	if VerifyWebhookRequest(whSecret, whBody, nil, now) {
		t.Error("nil header -> true")
	}
	if VerifyWebhookRequest(whSecret, whBody, canonical, WebhookVerifyOptions{Now: whNow.Add(301 * time.Second)}) {
		t.Error("stale via VerifyWebhookRequest -> true")
	}
}
