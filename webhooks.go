package varnir

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Verifying a Varnir webhook delivery - for the RECEIVER, which holds only
// the webhook signing secret (GetWebhookSettings), not a client or a key.
// Nothing here needs a Client.
//
// The scheme (the sender is the scanner's webhook-security.ts):
//
//	X-Varnir-Timestamp: <unix seconds>
//	X-Varnir-Signature: v1=<lowercase hex HMAC-SHA256>
//
// The HMAC is over the bytes of "<timestamp>." followed by the raw body,
// keyed with the secret's UTF-8 bytes. Signing the timestamp is what stops
// replay: a captured delivery re-sent later has a stale timestamp, and
// changing the timestamp breaks the signature. Receivers allow
// WebhookToleranceSeconds either side of their own clock.
//
// "v1=" versions the scheme. The pre-timestamp scheme sent a bare hex HMAC of
// the body alone; this verifier refuses it rather than accepting an unstamped
// (replayable) delivery.
//
// HMAC-SHA256 comes from Go's standard library (crypto/hmac, crypto/sha256);
// Varnir implements no cryptography of its own here either.

const (
	// WebhookTimestampHeader is the delivery's unix-seconds timestamp header
	// (lowercase; HTTP header names are case-insensitive).
	WebhookTimestampHeader = "x-varnir-timestamp"
	// WebhookSignatureHeader is the delivery's "v1=<hex>" signature header
	// (lowercase; HTTP header names are case-insensitive).
	WebhookSignatureHeader = "x-varnir-signature"
	// WebhookToleranceSeconds is how far, in seconds, a delivery's timestamp
	// may be from the receiver's clock, either way.
	WebhookToleranceSeconds = 300
)

const webhookSignaturePrefix = "v1="

var (
	// A hex SHA-256 HMAC is exactly 64 characters.
	webhookSignatureHex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// Unix seconds: digits only - no sign, no fraction, no exponent.
	webhookTimestamp = regexp.MustCompile(`^[0-9]{1,15}$`)
)

// WebhookVerifyOptions overrides VerifyWebhookSignature's defaults. The zero
// value means "the defaults".
type WebhookVerifyOptions struct {
	// ToleranceSeconds is the allowed clock difference either way. Zero means
	// WebhookToleranceSeconds (300).
	ToleranceSeconds int64
	// Now is the receiver's current time. The zero Time means time.Now();
	// injectable for tests.
	Now time.Time
}

// VerifyWebhookSignature reports whether a webhook delivery really came from
// Varnir, recently.
//
// Verify against the RAW body exactly as received - the bytes you read off
// the request, BEFORE parsing JSON - and reject the delivery (do not process
// it) when this returns false. A re-serialised parse will not match. body may
// be a string or a []byte; a []byte is used as-is, never decoded.
//
// timestamp and signature are the X-Varnir-Timestamp and X-Varnir-Signature
// header values ("" when missing). opts is optional; see WebhookVerifyOptions.
//
// Returns false, never panics, for: an empty secret, a missing timestamp or
// signature, a signature without the "v1=" prefix, a timestamp that is not an
// integer number of seconds, a timestamp more than the tolerance in the past
// OR the future (the boundary itself is accepted), and a signature that does
// not match. The signature comparison is constant-time; uppercase hex is
// accepted.
func VerifyWebhookSignature[B ~string | ~[]byte](secret string, body B, timestamp, signature string, opts ...WebhookVerifyOptions) bool {
	if secret == "" {
		return false
	}
	var o WebhookVerifyOptions
	if len(opts) > 0 {
		o = opts[0]
	}

	stamp := strings.TrimSpace(timestamp)
	if !webhookTimestamp.MatchString(stamp) {
		return false
	}
	seconds, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil {
		return false
	}
	tolerance := o.ToleranceSeconds
	if tolerance == 0 {
		tolerance = WebhookToleranceSeconds
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	diff := now.Unix() - seconds
	if diff < 0 {
		diff = -diff
	}
	if diff > tolerance {
		return false
	}

	presented := strings.TrimSpace(signature)
	if !strings.HasPrefix(presented, webhookSignaturePrefix) {
		return false
	}
	presentedHex := strings.ToLower(presented[len(webhookSignaturePrefix):])
	if !webhookSignatureHex.MatchString(presentedHex) {
		return false
	}

	// The message is "<timestamp>." followed by the body's own bytes. A byte
	// body is appended as-is, never decoded: decoding would rewrite bytes that
	// are not valid UTF-8 and the HMAC would stop matching.
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(stamp + "."))
	mac.Write([]byte(body))
	expectedHex := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expectedHex), []byte(presentedHex))
}

// VerifyWebhookRequest is VerifyWebhookSignature, reading X-Varnir-Timestamp
// and X-Varnir-Signature out of the request's headers case-insensitively -
// pass r.Header from a net/http handler. Keys are matched ignoring case, so a
// hand-built http.Header with lowercase keys works too. A header that arrives
// more than once is treated as missing.
//
// Same rules otherwise: pass the RAW body exactly as received, before JSON
// parsing, and reject the delivery on false.
func VerifyWebhookRequest[B ~string | ~[]byte](secret string, rawBody B, header http.Header, opts ...WebhookVerifyOptions) bool {
	return VerifyWebhookSignature(secret, rawBody,
		webhookHeaderValue(header, WebhookTimestampHeader),
		webhookHeaderValue(header, WebhookSignatureHeader),
		opts...)
}

// webhookHeaderValue looks one header up case-insensitively; "" when absent
// or sent more than once.
func webhookHeaderValue(header http.Header, name string) string {
	var values []string
	for key, vs := range header {
		if strings.EqualFold(key, name) {
			values = append(values, vs...)
		}
	}
	if len(values) != 1 {
		return ""
	}
	return values[0]
}
