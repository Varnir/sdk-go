package varnir

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The scanner-web API - the second of Varnir's two services.
//
// Everything here is under /api/ on ONE origin, unlike the gateway's walked
// node list: these routes are served by a single deployment, so failing over
// between them is not a thing that exists.
//
// Two auth regimes, and the split is deliberate:
//
//   - Unsigned GET reads (APIGet) send NO HEADERS AT ALL. That keeps
//     them CORS "simple requests", so a browser issues them without a
//     preflight OPTIONS - and adding even a content-type would turn every
//     one of them into a preflight the route does not answer.
//   - The routes that create or read secrets or private data (invoices,
//     webhooks) are signed with the X-Varnir-* headers below. That includes
//     the invoice LIST: identity ids are public, so an unsigned read would
//     hand any caller every merchant's invoices.

// routeTag values, verbatim from scanner-web's own constants.
//
// A FIXED LITERAL, never derived from the URL being called. That is the whole
// mechanism: the tag is part of the signed message, so a signature captured
// from one route cannot be replayed against another. Note ':id' - the tag
// carries the route's SHAPE, not the identity in it.
const (
	routeCreateInvoice = "POST /api/invoices"
	routeListInvoices  = "GET /api/users/:id/invoices"
	routeGetWebhook    = "GET /api/users/:id/webhook"
	routeSetWebhook    = "PUT /api/users/:id/webhook"
	routeDeleteWebhook = "DELETE /api/users/:id/webhook"
	// routeWithdrawalSpeed is scanner-web's WITHDRAWAL_SPEED_ROUTE_TAG
	// (the scanner's send-speed.ts).
	routeWithdrawalSpeed = "POST /api/withdrawals/speed"
)

// requireAPIBase returns the API origin, or an error naming what to set.
//
// A client with no API base is a normal thing - a service that only moves
// money on the ledger needs none - so this is a clear refusal rather than a
// nil dereference or, worse, a request to the literal path "/api/..." against
// whichever gateway answered first.
func (t *Transport) requireAPIBase(action string) (string, error) {
	if t.APIBaseURL == "" {
		return "", &Error{
			Code: ErrValidation,
			Message: fmt.Sprintf(
				"%s talks to the Varnir API, but this client was built without one. "+
					"Pass Options.ApiBaseUrl (scanner-web's origin) to use it", action),
		}
	}
	return strings.TrimRight(t.APIBaseURL, "/"), nil
}

// APIGet reads an unsigned API route.
//
// Deliberately no request headers - see the note at the top of this file.
func (t *Transport) APIGet(ctx context.Context, action, path string, out any) error {
	return t.APIRequest(ctx, action, http.MethodGet, path, "", nil, out)
}

// APIRequest issues one request against the API origin.
//
// bodyText is sent BYTE FOR BYTE as given. It is not re-serialised here and
// must not be re-serialised by the caller either: the signature covers this
// exact string, and a re-marshalled object is not guaranteed to reproduce it
// (key order). The mismatch surfaces as a 401, which reads like a bad key.
func (t *Transport) APIRequest(ctx context.Context, action, method, path, bodyText string, headers map[string]string, out any) error {
	base, err := t.requireAPIBase(action)
	if err != nil {
		return err
	}

	var body io.Reader
	if bodyText != "" {
		body = strings.NewReader(bodyText)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return &Error{Code: ErrValidation, Message: err.Error()}
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}

	resp, err := t.HTTP.Do(req)
	if err != nil {
		return &Error{
			Code:      ErrNodeUnreachable,
			Message:   fmt.Sprintf("%s %s did not answer: %v", method, path, err),
			Retryable: true,
		}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return &Error{Code: ErrNodeUnreachable, Message: err.Error(), Retryable: true}
	}

	if resp.StatusCode >= 400 {
		// The server's own message is what carries the refusal reason, and
		// these routes are scope-gated - so it is classified rather than
		// wrapped, and a permission refusal surfaces as SCOPE_DENIED instead
		// of an HTTP status the caller has to interpret.
		message := apiErrorMessage(raw)
		if message == "" {
			message = fmt.Sprintf("%s %s failed (HTTP %d)", method, path, resp.StatusCode)
		}
		return newRejection(message)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &Error{Code: ErrValidation, Message: fmt.Sprintf("%s %s returned unreadable JSON: %v", method, path, err)}
	}
	return nil
}

func apiErrorMessage(raw []byte) string {
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return ""
	}
	return body.Error
}

// apiAuthHeaders builds the signed headers scanner-web's authenticated routes
// expect.
//
// The signed message is "<routeTag>\n<timestamp>\n<bodyText>". The public key
// goes on the wire UNCHANGED - '0x...' for secp256k1, '<type>:<base64>' for
// ML-DSA-65 - because the server reads the key's type off that header to pick
// the verifying primitive. Stripping the tag makes a post-quantum key verify
// as a classical one, which fails as an authentication error rather than as a
// format one.
//
// Signed with the key UseApiKey attached, when one is; with this client's
// own key otherwise. See ownKeyAuthHeaders for the routes that must always
// use the own key.
func (c *Client) apiAuthHeaders(routeTag, bodyText string) (map[string]string, error) {
	c.mu.Lock()
	key := c.apiKey
	c.mu.Unlock()
	if key != nil {
		return signedAPIHeaders(routeTag, bodyText, key.PublicKey, key.PrivateKey)
	}
	return c.ownKeyAuthHeaders(routeTag, bodyText)
}

// ownKeyAuthHeaders signs with this identity's own key, never an attached
// API key: the routes that derive the identity from the signing key
// (requireIdentityOwner - wallet checks, the withdrawal speed record) accept
// only the identity's own onboarding key.
func (c *Client) ownKeyAuthHeaders(routeTag, bodyText string) (map[string]string, error) {
	return signedAPIHeaders(routeTag, bodyText, c.PublicKey, c.PrivateKey)
}

func signedAPIHeaders(routeTag, bodyText, publicKey, privateKey string) (map[string]string, error) {
	timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
	signature, err := SignPayload(routeTag+"\n"+timestamp+"\n"+bodyText, privateKey)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"X-Varnir-Api-Key":   publicKey,
		"X-Varnir-Timestamp": timestamp,
		"X-Varnir-Signature": signature,
	}, nil
}

// UseApiKey signs every later API request (invoices, webhooks) with a
// separate key - typically an offledger authority added with
// AddKeyWithOptions{Role: RoleOffledger, Scopes: ...} - instead of this
// identity's own key. Ledger transactions are still signed with the own key.
// Wallet checks and the withdrawal-speed record always use the own key: those
// routes accept nothing else.
//
// A scoped key scopes every later call, including ones unrelated to why it
// was attached; UseOwnKey switches back. Both halves of the pair are
// required, else VALIDATION.
func (c *Client) UseApiKey(pair KeyPair) error {
	if pair.PrivateKey == "" || pair.PublicKey == "" {
		return &Error{Code: ErrValidation, Message: "UseApiKey needs both halves of the key pair (PrivateKey and PublicKey)."}
	}
	if KeyTypeOf(pair.PrivateKey) == Falcon512 {
		return ErrFalconUnsupported("UseApiKey")
	}
	c.mu.Lock()
	c.apiKey = &pair
	c.mu.Unlock()
	return nil
}

// UseOwnKey goes back to signing API requests with this identity's own key.
// It does NOT withdraw the attached key: that stays an authority on the
// identity until RemoveKey, or its own expiry. (A Go client always holds its
// own key, so unlike the reference this never refuses.)
func (c *Client) UseOwnKey() {
	c.mu.Lock()
	c.apiKey = nil
	c.mu.Unlock()
}

// withdrawalSpeedRetryDelay is how long recordWithdrawalSpeed waits before
// its one retry. A package variable only so tests can shorten it; not part of
// the public API.
var withdrawalSpeedRetryDelay = 2 * time.Second

// withdrawalSpeedTimeout bounds each attempt, so a hung API cannot hang Send.
const withdrawalSpeedTimeout = 10 * time.Second

// withdrawalSpeedBody renders {"umid":...,"speed":...} exactly as the
// reference's JSON.stringify({umid, speed}) does: those two keys, in that
// order, no HTML escaping, no trailing newline.
func withdrawalSpeedBody(umid string, speed PayoutSpeed) (string, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(struct {
		UMID  string `json:"umid"`
		Speed string `json:"speed"`
	}{umid, string(speed)})
	return strings.TrimSuffix(buf.String(), "\n"), err
}

// recordWithdrawalSpeed records the payout speed chosen for an L1 withdrawal
// that went out, with Varnir's API: POST /api/withdrawals/speed, body exactly
// {"umid":"...","speed":"..."} (built once; that string is what is signed and
// sent), route tag "POST /api/withdrawals/speed". Mirrors the reference's
// recordWithdrawalSpeed and the web wallet's postWithdrawalSpeed.
//
// BEST-EFFORT, AND NEVER AN ERROR. It runs after the ledger accepted the
// withdrawal, so the money has already moved; failing Send here would invite
// the caller to send again. true on any 2xx (the API keeps the first choice
// for a umid and answers 200 to a repeat too), false on anything else:
//
//   - 503: the API could not read the identity yet - retried ONCE after
//     withdrawalSpeedRetryDelay.
//   - a network error or timeout: retried once the same way.
//   - 429, 401, 400, anything else: given up at once.
//
// WHICH KEY SIGNS. The route accepts only the identity's OWN onboarding key
// (it derives the identity from the signing public key). This signs with
// c.PrivateKey - the ledger key that just signed the withdrawal - through
// ownKeyAuthHeaders, never a key UseApiKey attached (that is a separate
// off-ledger authority that hashes to no identity). A
// client whose PrivateKey is a secondary ledger authority rather than the
// onboarding key cannot satisfy the route, and the request is still attempted
// (the route, not this client, is the authority on who may record) and
// reports false.
func (c *Client) recordWithdrawalSpeed(ctx context.Context, umid string, speed PayoutSpeed) bool {
	bodyText, err := withdrawalSpeedBody(umid, speed)
	if err != nil {
		return false
	}
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(withdrawalSpeedRetryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false
			case <-timer.C:
			}
		}
		// Signed per attempt: the timestamp is part of the signed message and
		// the API refuses one more than 5 minutes off its clock.
		headers, err := c.ownKeyAuthHeaders(routeWithdrawalSpeed, bodyText)
		if err != nil {
			return false
		}
		headers["content-type"] = "application/json"
		status, err := c.Transport.apiPostStatus(ctx, "RecordWithdrawalSpeed", "/api/withdrawals/speed", bodyText, headers, withdrawalSpeedTimeout)
		if err != nil {
			var ve *Error
			if errors.As(err, &ve) && ve.Code == ErrValidation {
				// No API base configured, or an unbuildable request:
				// retrying cannot help.
				return false
			}
			continue // network error or timeout: the one retry
		}
		if status >= 200 && status < 300 {
			return true
		}
		if status != http.StatusServiceUnavailable {
			return false
		}
	}
	return false
}

// apiPostStatus POSTs bodyText (byte for byte) to an API route and reports
// only the HTTP status, for callers that decide by status rather than by the
// classified rejection APIRequest returns. A network failure or timeout is an
// ErrNodeUnreachable *Error; a missing API base is ErrValidation. timeout
// bounds this one attempt.
func (t *Transport) apiPostStatus(ctx context.Context, action, path, bodyText string, headers map[string]string, timeout time.Duration) (int, error) {
	base, err := t.requireAPIBase(action)
	if err != nil {
		return 0, err
	}
	attemptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, base+path, strings.NewReader(bodyText))
	if err != nil {
		return 0, &Error{Code: ErrValidation, Message: err.Error()}
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := t.HTTP.Do(req)
	if err != nil {
		return 0, &Error{
			Code:      ErrNodeUnreachable,
			Message:   fmt.Sprintf("POST %s did not answer: %v", path, err),
			Retryable: true,
		}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}
