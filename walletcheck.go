package varnir

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Wallet check ("Check this wallet"): the flow behind CheckWallet and its
// companions, the typed result, the typed errors, and strict parsing of
// every answer - ported from the reference's wallet-check.ts. Spec:
// the check-wallet design; wire contract:
// https://docs.varnir.site/sdk/wallet-check.
//
// The flow: validate -> quote (owner-signed GET /api/check/quote) -> maxPrice
// guard -> read the chain from this host (walletcheck_fetch.go; the signed
// /api/check/chain proxy when TronGrid rate-limits) -> Deep: quote again at
// the size the read found -> maxPrice guard -> sign and submit the
// Varnir.Plans holdService hold with the identity's own key (skipped while
// free) -> POST /api/check -> the typed result.
//
// The ref is the idempotency key: a call that failed after the quote is
// retried by passing its ref back (CheckWalletOptions.Ref = err.Ref), and
// never charges twice. Every request here is signed with the identity's OWN
// key, never a key UseApiKey attached: the routes accept nothing else.
//
// The Safety Score is computed by the backend, never here. It is an internal
// indicator, not a regulated risk rating or financial advice; show
// Disclaimer wherever the score is shown.

// WalletCheckDisclaimer is shown under every score.
const WalletCheckDisclaimer = "The Safety Score is an internal indicator, not a regulated risk rating or financial advice. " +
	"It is worked out automatically from public blockchain data that your device read, and it can be " +
	"incomplete or wrong. Check for yourself before you send money."

// Wallet-check retry guidance (WalletCheckError.Retry).
const (
	// RetrySameRef: retry CheckWallet with the same Ref; never charges twice.
	RetrySameRef = "same-ref"
	// RetryNewQuote: start again without a ref (nothing was charged).
	RetryNewQuote = "new-quote"
	// RetryLater: wait (RetryAfterMs when known), then retry.
	RetryLater = "later"
	// RetryNever: not retryable as is.
	RetryNever = "never"
)

var (
	checkHex32    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	checkRef      = regexp.MustCompile(`^c1\.([bd])([sml])([01])([01])\.([0-9a-z]{1,11})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{22})$`)
	checkCursor   = regexp.MustCompile(`^[0-9]{1,16}\.[0-9a-f]{32}$`)
	checkPriceKey = regexp.MustCompile(`^check\.[a-z0-9.]{1,40}$`)
	checkBand     = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)
	checkToken    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	checkURL      = regexp.MustCompile(`^https?://`)
)

// CheckWalletOptions describes one wallet check.
type CheckWalletOptions struct {
	// Address is the TRON address to check (base58check, T...).
	Address string
	// Chain is "tron" (default) or "tron-nile" (Tron's testnet, drills).
	Chain string
	// Depth is "basic" (default, 30 days) or "deep" (90 days, a paid plan).
	Depth string
	// Premium (Deep only) writes the report with the premium model.
	Premium *bool
	// Refresh skips any stored result and writes a new report.
	Refresh *bool
	// MaxPrice is the most credits this check may cost; 0 means no limit.
	// Refused (PRICE_TOO_HIGH) before the chain is read and again before the
	// hold, so nothing is held or charged.
	MaxPrice int
	// Ref resumes an earlier attempt (every error after the quote carries
	// it). Retrying with it never charges twice.
	Ref string
	// OnProgress is told each stage.
	OnProgress func(CheckWalletProgress)
	// HTTPClient reads TronGrid (default: the client's own transport).
	HTTPClient *http.Client
	// FetchOptions overrides the chain reader's pacing and caps.
	FetchOptions *WalletCheckFetchOptions
}

// CheckWalletProgress is one progress report: Stage "quote", "read" (with
// Read), "hold" (Ref, Credits) or "check" (Ref).
type CheckWalletProgress struct {
	Stage   string
	Read    *WalletCheckReadProgress
	Ref     string
	Credits int
}

// QuoteWalletCheckOptions prices a check.
type QuoteWalletCheckOptions struct {
	// Depth defaults to "basic".
	Depth string
	// Size (Deep only) defaults to "small".
	Size string
	// Multisig (Deep only) adds signer recovery for multi-key accounts.
	Multisig bool
	// Premium (Deep only) adds the premium model.
	Premium bool
}

// WalletCheckQuote is a price for one check, and the ref to sign into its
// hold.
type WalletCheckQuote struct {
	Depth    string `json:"depth"`
	Size     string `json:"size"`
	Multisig bool   `json:"multisig"`
	Premium  bool   `json:"premium"`
	Service  string `json:"service"`
	// PriceKeys are the Varnir.Plans price keys, in the order the hold signs
	// them.
	PriceKeys []string                 `json:"priceKeys"`
	Breakdown []WalletCheckPriceCredit `json:"breakdown"`
	// Price is in credits; Cap is the most one check may cost.
	Price int    `json:"price"`
	Cap   int    `json:"cap"`
	Ref   string `json:"ref"`
	// NotAfter is the latest ms the hold may be placed.
	NotAfter int64 `json:"notAfter"`
	HoldMs   int64 `json:"holdMs"`
	// FreeEligible is nil when unknown.
	FreeEligible *bool   `json:"freeEligible"`
	FreeReason   *string `json:"freeReason"`
	FreeNextAt   *int64  `json:"freeNextAt"`
	Disclaimer   string  `json:"disclaimer"`
}

// WalletCheckPriceCredit is one line of a quote.
type WalletCheckPriceCredit struct {
	Key     string `json:"key"`
	Credits int    `json:"credits"`
}

// WalletCheckResult is one wallet check's result. Score (0-100, nil when
// there is not enough history) is worked out by the backend; Report is the
// report as the backend wrote it (spec section 12.1), checked for shape and
// self-consistency here.
type WalletCheckResult struct {
	ID         string         `json:"id"`
	Report     map[string]any `json:"report"`
	Score      *int           `json:"score"`
	Band       *string        `json:"band"`
	Cached     bool           `json:"cached"`
	Older      bool           `json:"older"`
	CheckedAt  *int64         `json:"checkedAt"`
	Depth      string         `json:"depth"`
	Requested  string         `json:"requestedDepth"`
	Price      int            `json:"price"`
	Charged    bool           `json:"charged"`
	Free       bool           `json:"free"`
	Pending    bool           `json:"chargePending"`
	Verified   bool           `json:"verified"`
	VerifyNote string         `json:"verificationNote,omitempty"`
	Disclaimer string         `json:"disclaimer"`
	// Ref is the ref the check ran under; empty on GetWalletCheck.
	Ref string `json:"ref,omitempty"`
	// Shared is set on GetWalletCheck only: whether a share link is on.
	Shared *bool `json:"shared,omitempty"`
}

// WalletCheckSummary is one entry of "my checks".
type WalletCheckSummary struct {
	ID             string  `json:"id"`
	Chain          string  `json:"chain"`
	Address        string  `json:"address"`
	Depth          string  `json:"depth"`
	RequestedDepth string  `json:"requestedDepth"`
	Score          *int    `json:"score"`
	Band           *string `json:"band"`
	Credits        int     `json:"credits"`
	Free           bool    `json:"free"`
	Cached         bool    `json:"cached"`
	Shared         bool    `json:"shared"`
	// Status is "charged", "free" or "charge_pending".
	Status    string `json:"status"`
	CheckedAt *int64 `json:"checkedAt"`
	CreatedAt int64  `json:"createdAt"`
}

// WalletCheckPage is one page of checks; pass NextCursor for the next.
type WalletCheckPage struct {
	Items      []WalletCheckSummary `json:"items"`
	NextCursor *string              `json:"nextCursor"`
}

// WalletCheckShare is a share link. The token is shown once.
type WalletCheckShare struct {
	ID       string `json:"id"`
	Token    string `json:"token"`
	URL      string `json:"url"`
	SharedAt int64  `json:"sharedAt"`
}

// WalletCheckError is every wallet-check failure the backend, the hold or
// the flow reports, with what to do next (Retry). errors.As into *Error also
// works, with the same Code and Message.
type WalletCheckError struct {
	Code    ErrorCode
	Message string
	// Status is the HTTP status, when the backend answered.
	Status int
	// ServerCode is the backend's own `error` code (quote_expired, ...), or a
	// client-side one (malformed_response, ledger, network, chain_read).
	ServerCode string
	// Ref is the attempt's idempotency key, once a quote was issued.
	Ref string
	// Retry is one of the Retry* values.
	Retry        string
	RetryAfterMs int64
	// Reasons are the backend's validation errors (UPLOAD_REJECTED).
	Reasons []string
	// Price and MaxPrice are set on PRICE_TOO_HIGH.
	Price, MaxPrice int
	// Result is set on CHARGE_PENDING: the report is done, the charge is
	// still being taken. Retry with the same ref.
	Result *WalletCheckResult
}

func (e *WalletCheckError) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// Retryable means "retry with the same ref, or after the wait".
func (e *WalletCheckError) Retryable() bool { return e.Retry == RetrySameRef || e.Retry == RetryLater }

// As lets errors.As read a WalletCheckError as an *Error.
func (e *WalletCheckError) As(target any) bool {
	if t, ok := target.(**Error); ok {
		*t = &Error{Code: e.Code, Message: e.Message, Retryable: e.Retryable()}
		return true
	}
	return false
}

// WalletCheckCancelled is a check stopped by its context. Ref is set once a
// quote was issued; after the hold, resume with it.
type WalletCheckCancelled struct {
	Ref   string
	Cause error
}

func (e *WalletCheckCancelled) Error() string { return "the check was cancelled" }
func (e *WalletCheckCancelled) Unwrap() error { return e.Cause }

func checkErr(code ErrorCode, message, retry string, status int, serverCode, ref string) *WalletCheckError {
	return &WalletCheckError{Code: code, Message: message, Retry: retry, Status: status, ServerCode: serverCode, Ref: ref}
}

func malformedCheck(what, ref string) *WalletCheckError {
	return checkErr(ErrCheckUnavailable, fmt.Sprintf("The server answered %s in an unexpected shape.", what), RetrySameRef, 0, "malformed_response", ref)
}

// walletCheckFailure is the typed error for a backend refusal.
func walletCheckFailure(status int, body any, ref string, retryAfterMs int64) error {
	b, _ := body.(map[string]any)
	code := "unknown"
	if s, ok := b["error"].(string); ok {
		code = s
	}
	message := fmt.Sprintf("The check service answered HTTP %d.", status)
	if s, ok := b["message"].(string); ok {
		message = s
	} else if s, ok := b["error"].(string); ok {
		message = s
	}
	mk := func(c ErrorCode, retry string) *WalletCheckError {
		return checkErr(c, message, retry, status, code, ref)
	}
	if status == 429 {
		retry := RetryLater
		if ref != "" {
			retry = RetrySameRef
		}
		e := mk(ErrRateLimited, retry)
		e.RetryAfterMs = retryAfterMs
		return e
	}
	switch code {
	case "paused":
		return mk(ErrCheckNotEnabled, RetryLater)
	case "not_enabled", "not_allowed", "plan_not_allowed":
		return mk(ErrCheckNotEnabled, RetryNever)
	case "busy":
		return mk(ErrCheckUnavailable, RetryLater)
	case "quote_expired", "hold_expired", "hold_settled", "ref_used", "bad_ref":
		return mk(ErrQuoteExpired, RetryNewQuote)
	case "hold_missing":
		return mk(ErrHoldRejected, RetrySameRef)
	case "hold_mismatch", "payment_failed":
		return mk(ErrHoldRejected, RetryNewQuote)
	case "invalid_upload", "data_mismatch", "too_large":
		list, ok := b["reasons"].([]any)
		if !ok {
			list, _ = b["errors"].([]any)
		}
		e := mk(ErrUploadRejected, RetryNewQuote)
		e.Reasons = []string{}
		for _, r := range list {
			if s, ok := r.(string); ok && len(e.Reasons) < 10 {
				e.Reasons = append(e.Reasons, s)
			}
		}
		return e
	case "in_progress":
		return mk(ErrCheckUnavailable, RetrySameRef)
	}
	switch {
	case status == 400 || code == "bad_price":
		return &Error{Code: ErrValidation, Message: message}
	case status == 401:
		return &Error{Code: ErrNotOwner, Message: message}
	case status == 404:
		return &Error{Code: ErrNotFound, Message: message}
	case status == 409 && code == "not_shareable":
		return &Error{Code: ErrValidation, Message: message}
	}
	return mk(ErrCheckUnavailable, RetrySameRef)
}

// holdFailure is the typed error for a Varnir.Plans holdService refusal, or
// a ledger outage.
func holdFailure(err error, ref string) error {
	var ve *Error
	if !errors.As(err, &ve) {
		return err
	}
	if ve.Code == ErrNodeUnreachable {
		// The hold may or may not have landed; the same ref is a no-op if it did.
		return checkErr(ErrCheckUnavailable, ve.Message, RetrySameRef, 0, "ledger", ref)
	}
	m := strings.ToLower(ve.Message)
	switch {
	case strings.Contains(m, "not enough credits"):
		return checkErr(ErrInsufficientCredits, ve.Message, RetryNever, 0, "ledger", ref)
	case strings.Contains(m, "is switched off") || strings.Contains(m, "is not open to the"):
		return checkErr(ErrCheckNotEnabled, ve.Message, RetryNever, 0, "ledger", ref)
	case strings.Contains(m, "hold request expired") || strings.Contains(m, "too far ahead") || strings.Contains(m, "do not match the current price"):
		return checkErr(ErrQuoteExpired, ve.Message, RetryNewQuote, 0, "ledger", ref)
	case strings.Contains(m, "holds may be open at once"):
		return checkErr(ErrRateLimited, ve.Message, RetryLater, 0, "ledger", ref)
	}
	return checkErr(ErrHoldRejected, ve.Message, RetryNewQuote, 0, "ledger", ref)
}

// ── strict parsing ──────────────────────────────────────────────────────

func isCount(v any) bool {
	f, ok := v.(float64)
	return ok && f >= 0 && f == math.Trunc(f) && f <= 1<<53-1
}

func isMs(v any) bool { return isCount(v) && v.(float64) > 0 }

func isStr(v any, maxLen int) bool {
	s, ok := v.(string)
	return ok && utf16Len(s) <= maxLen
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xffff {
			n++
		}
	}
	return n
}

func isBool(v any) bool { _, ok := v.(bool); return ok }

func isScore(v any) bool {
	f, ok := v.(float64)
	return ok && f == math.Trunc(f) && f >= 0 && f <= 100
}

func isBandValue(v any) bool { s, ok := v.(string); return ok && checkBand.MatchString(s) }
func isDepth(v any) bool     { return v == "basic" || v == "deep" }
func isCheckChain(v any) bool {
	return v == "tron" || v == "tron-nile"
}
func isNull(v any) bool { return v == nil }

// isTronAddress is a well-formed TRON base58check address: T..., 34
// characters, version byte 0x41, valid checksum.
func isTronAddress(v any) bool {
	s, ok := v.(string)
	return ok && len(s) == 34 && s[0] == 'T' && tronOK(s)
}

func intPtr(v any) *int {
	if v == nil {
		return nil
	}
	n := int(v.(float64))
	return &n
}

func int64Ptr(v any) *int64 {
	if v == nil {
		return nil
	}
	n := int64(v.(float64))
	return &n
}

func strPtr(v any) *string {
	if v == nil {
		return nil
	}
	s := v.(string)
	return &s
}

func boolPtr(v any) *bool {
	if v == nil {
		return nil
	}
	b := v.(bool)
	return &b
}

// checkRefTerms is what a backend-issued ref prices.
type checkRefTerms struct {
	quote    QuoteWalletCheckOptions
	notAfter int64
}

// parseCheckRef reads what a ref prices from its public part
// (c1.<code>.<notAfter base36>.<nonce>.<mac>), or ok false.
func parseCheckRef(ref string) (checkRefTerms, bool) {
	m := checkRef.FindStringSubmatch(ref)
	if m == nil {
		return checkRefTerms{}, false
	}
	notAfter, err := strconv.ParseInt(m[5], 36, 64)
	if err != nil || notAfter > 1<<53-1 {
		return checkRefTerms{}, false
	}
	depth := "basic"
	if m[1] == "d" {
		depth = "deep"
	}
	size := map[string]string{"s": "small", "m": "medium", "l": "large"}[m[2]]
	return checkRefTerms{
		quote:    QuoteWalletCheckOptions{Depth: depth, Size: size, Multisig: m[3] == "1", Premium: m[4] == "1"},
		notAfter: notAfter,
	}, true
}

func parseQuote(body any, asked QuoteWalletCheckOptions) (*WalletCheckQuote, error) {
	b, ok := body.(map[string]any)
	if !ok {
		return nil, malformedCheck("the quote", "")
	}
	keys, _ := b["priceKeys"].([]any)
	breakdown, _ := b["breakdown"].([]any)
	good := b["depth"] == asked.Depth && b["size"] == asked.Size && b["multisig"] == asked.Multisig &&
		b["premium"] == asked.Premium && b["service"] == "check" && keys != nil && len(keys) >= 1 && len(keys) <= 8 &&
		breakdown != nil && len(breakdown) == len(keys)
	priceKeys := []string{}
	lines := []WalletCheckPriceCredit{}
	sum := 0.0
	if good {
		for i, k := range keys {
			s, ok := k.(string)
			x, okX := breakdown[i].(map[string]any)
			if !ok || !checkPriceKey.MatchString(s) || !okX || x["key"] != s || !isCount(x["credits"]) {
				good = false
				break
			}
			priceKeys = append(priceKeys, s)
			lines = append(lines, WalletCheckPriceCredit{Key: s, Credits: int(x["credits"].(float64))})
			sum += x["credits"].(float64)
		}
	}
	good = good && isCount(b["price"]) && b["price"].(float64) >= 1 && sum == b["price"].(float64) &&
		isCount(b["cap"]) && b["price"].(float64) <= b["cap"].(float64)
	ref, _ := b["ref"].(string)
	good = good && checkRef.MatchString(ref) && isMs(b["notAfter"]) && isMs(b["holdMs"]) &&
		(isNull(b["freeEligible"]) || isBool(b["freeEligible"])) &&
		(isNull(b["freeReason"]) || isStr(b["freeReason"], 32)) &&
		(isNull(b["freeNextAt"]) || isMs(b["freeNextAt"])) &&
		isStr(b["disclaimer"], 2000) && b["disclaimer"] != ""
	if !good {
		return nil, malformedCheck("the quote", "")
	}
	terms, ok := parseCheckRef(ref)
	// The ref must price what the quote says it prices.
	if !ok || terms.quote != asked {
		return nil, malformedCheck("the quote", "")
	}
	if asked.Depth == "basic" && !(len(priceKeys) == 1 && priceKeys[0] == "check.basic") {
		return nil, malformedCheck("the quote", "")
	}
	if asked.Depth == "deep" && priceKeys[0] != "check.deep."+asked.Size[:1] {
		return nil, malformedCheck("the quote", "")
	}
	return &WalletCheckQuote{
		Depth: asked.Depth, Size: asked.Size, Multisig: asked.Multisig, Premium: asked.Premium, Service: "check",
		PriceKeys: priceKeys, Breakdown: lines,
		Price: int(b["price"].(float64)), Cap: int(b["cap"].(float64)), Ref: ref,
		NotAfter: int64(b["notAfter"].(float64)), HoldMs: int64(b["holdMs"].(float64)),
		FreeEligible: boolPtr(b["freeEligible"]), FreeReason: strPtr(b["freeReason"]), FreeNextAt: int64Ptr(b["freeNextAt"]),
		Disclaimer: b["disclaimer"].(string),
	}, nil
}

func isReport(v any) bool {
	r, ok := v.(map[string]any)
	if !ok {
		return false
	}
	s, okS := r["score"].(map[string]any)
	w, okW := r["writer"].(map[string]any)
	ver, okV := r["verification"].(map[string]any)
	if !okS || !okW || !okV {
		return false
	}
	isArr := func(x any) bool { _, ok := x.([]any); return ok }
	isObj := func(x any) bool { _, ok := x.(map[string]any); return ok }
	band := s["band"]
	bandOK := band == nil
	if m, ok := band.(map[string]any); ok {
		bandOK = isBandValue(m["id"])
	}
	return r["v"] == 1.0 && isCheckChain(r["chain"]) && isTronAddress(r["address"]) && isDepth(r["depth"]) &&
		isMs(r["generatedAt"]) && isCount(r["engineVersion"]) &&
		(isNull(s["value"]) || isScore(s["value"])) && bandOK && isArr(s["signals"]) && isArr(s["top3"]) &&
		isObj(w["walletType"]) && isStr(w["headline"], 400) && isArr(w["facts"]) && isArr(w["patterns"]) &&
		isArr(w["changes"]) && isArr(w["caveats"]) &&
		isCount(ver["spotChecks"]) && isCount(ver["passed"]) && isBool(ver["verified"]) &&
		isStr(r["disclaimer"], 2000) && r["disclaimer"] != ""
}

// parseResult parses a check answer (POST /api/check, GET
// /api/check/report/:id). address pins which address the report must be
// about; owner asks for the owner-only `shared` field.
func parseResult(body any, address, ref string, owner bool) (*WalletCheckResult, error) {
	bad := malformedCheck("the check", ref)
	b, ok := body.(map[string]any)
	if !ok {
		return nil, bad
	}
	id, _ := b["id"].(string)
	verifyNote, hasNote := b["verificationNote"]
	good := checkHex32.MatchString(id) && isReport(b["report"]) &&
		(isNull(b["score"]) || isScore(b["score"])) && (isNull(b["band"]) || isBandValue(b["band"])) &&
		isBool(b["cached"]) && isBool(b["older"]) && (isNull(b["checkedAt"]) || isMs(b["checkedAt"])) &&
		isDepth(b["depth"]) && isDepth(b["requestedDepth"]) && isCount(b["price"]) &&
		isBool(b["charged"]) && isBool(b["free"]) && isBool(b["chargePending"]) && isBool(b["verified"]) &&
		(!hasNote || isStr(verifyNote, 400)) && hasNull(b, "share") &&
		isStr(b["disclaimer"], 2000) && b["disclaimer"] != "" && (!owner || isBool(b["shared"]))
	if !good {
		return nil, bad
	}
	report := b["report"].(map[string]any)
	score := report["score"].(map[string]any)
	var reportBand any
	if m, ok := score["band"].(map[string]any); ok {
		reportBand = m["id"]
	}
	// The answer must agree with itself, and be about this address.
	if score["value"] != b["score"] || reportBand != b["band"] || report["depth"] != b["depth"] {
		return nil, bad
	}
	if address != "" && report["address"] != address {
		return nil, bad
	}
	if (b["free"] == true && b["price"].(float64) != 0) || (b["charged"] == true && b["free"] == true) {
		return nil, bad
	}
	result := &WalletCheckResult{
		ID: id, Report: report, Score: intPtr(b["score"]), Band: strPtr(b["band"]),
		Cached: b["cached"].(bool), Older: b["older"].(bool), CheckedAt: int64Ptr(b["checkedAt"]),
		Depth: b["depth"].(string), Requested: b["requestedDepth"].(string), Price: int(b["price"].(float64)),
		Charged: b["charged"].(bool), Free: b["free"].(bool), Pending: b["chargePending"].(bool),
		Verified: b["verified"].(bool), Disclaimer: b["disclaimer"].(string), Ref: ref,
	}
	if s, ok := verifyNote.(string); ok {
		result.VerifyNote = s
	}
	if owner {
		result.Shared = boolPtr(b["shared"])
	}
	return result, nil
}

// hasNull: the key is present and null (the reference's `b.share === null`).
func hasNull(b map[string]any, key string) bool {
	v, ok := b[key]
	return ok && v == nil
}

func parsePage(body any, limit int) (*WalletCheckPage, error) {
	b, ok := body.(map[string]any)
	items, okItems := b["items"].([]any)
	if !ok || !okItems || len(items) > limit {
		return nil, malformedCheck("the list", "")
	}
	next := b["nextCursor"]
	if s, ok := next.(string); next != nil && (!ok || !checkCursor.MatchString(s)) {
		return nil, malformedCheck("the list", "")
	}
	page := &WalletCheckPage{Items: []WalletCheckSummary{}, NextCursor: strPtr(next)}
	for _, raw := range items {
		it, ok := raw.(map[string]any)
		id, _ := it["id"].(string)
		status := it["status"]
		good := ok && checkHex32.MatchString(id) && isCheckChain(it["chain"]) && isTronAddress(it["address"]) &&
			isDepth(it["depth"]) && isDepth(it["requestedDepth"]) && (isNull(it["score"]) || isScore(it["score"])) &&
			(isNull(it["band"]) || isBandValue(it["band"])) && isCount(it["credits"]) && isBool(it["free"]) &&
			isBool(it["cached"]) && isBool(it["shared"]) &&
			(status == "charged" || status == "free" || status == "charge_pending") &&
			(isNull(it["checkedAt"]) || isMs(it["checkedAt"])) && isMs(it["createdAt"])
		if !good {
			return nil, malformedCheck("the list", "")
		}
		page.Items = append(page.Items, WalletCheckSummary{
			ID: id, Chain: it["chain"].(string), Address: it["address"].(string), Depth: it["depth"].(string),
			RequestedDepth: it["requestedDepth"].(string), Score: intPtr(it["score"]), Band: strPtr(it["band"]),
			Credits: int(it["credits"].(float64)), Free: it["free"].(bool), Cached: it["cached"].(bool),
			Shared: it["shared"].(bool), Status: status.(string), CheckedAt: int64Ptr(it["checkedAt"]),
			CreatedAt: int64(it["createdAt"].(float64)),
		})
	}
	return page, nil
}

func parseShare(body any, id string) (*WalletCheckShare, error) {
	b, ok := body.(map[string]any)
	token, _ := b["token"].(string)
	link, _ := b["url"].(string)
	if !ok || b["id"] != id || !checkToken.MatchString(token) || !isStr(b["url"], 512) || !checkURL.MatchString(link) || !isMs(b["sharedAt"]) {
		return nil, malformedCheck("the share link", "")
	}
	return &WalletCheckShare{ID: id, Token: token, URL: link, SharedAt: int64(b["sharedAt"].(float64))}, nil
}

// walletCheckSize is a Deep dive's price size for the transfers the read
// found: up to 1,000 small, up to 5,000 medium, else large.
func walletCheckSize(upload *WalletCheckUpload) string {
	switch n := len(upload.Transfers); {
	case n <= 1000:
		return "small"
	case n <= 5000:
		return "medium"
	}
	return "large"
}

// ── the API ─────────────────────────────────────────────────────────────

type checkAnswer struct {
	status       int
	body         any
	retryAfterMs int64
}

// checkAPI is one signed call to the check API, signed over its own method,
// path and query (the backend recomputes the tag), with the identity's own
// key. A network failure is CHECK_UNAVAILABLE carrying ref.
func (c *Client) checkAPI(ctx context.Context, method, path string, body *string, ref string) (*checkAnswer, error) {
	base, err := c.Transport.requireAPIBase("wallet check")
	if err != nil {
		return nil, err
	}
	bodyText := ""
	var reader io.Reader
	if body != nil {
		bodyText = *body
		reader = strings.NewReader(bodyText)
	}
	headers, err := c.ownKeyAuthHeaders(method+" "+path, bodyText)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, reader)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	if body != nil {
		req.Header.Set("content-type", "application/json")
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := c.Transport.HTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, &WalletCheckCancelled{Ref: ref, Cause: ctx.Err()}
		}
		return nil, checkErr(ErrCheckUnavailable, "Couldn't reach the check service: "+err.Error(), RetrySameRef, 0, "network", ref)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	answer := &checkAnswer{status: resp.StatusCode}
	if json.Unmarshal(raw, &answer.body) != nil {
		answer.body = nil
	}
	if ra, err := strconv.ParseFloat(strings.TrimSpace(resp.Header.Get("retry-after")), 64); err == nil && ra > 0 && !math.IsInf(ra, 0) {
		answer.retryAfterMs = int64(ra * 1000)
	}
	return answer, nil
}

// QuoteWalletCheck prices a check and issues its ref, without reading the
// chain or holding anything. Owner-signed, so it says whether the check
// would be free.
func (c *Client) QuoteWalletCheck(ctx context.Context, opts QuoteWalletCheckOptions) (*WalletCheckQuote, error) {
	asked := opts
	if asked.Depth == "" {
		asked.Depth = "basic"
	}
	if asked.Size == "" {
		asked.Size = "small"
	}
	if !isDepth(asked.Depth) {
		return nil, &Error{Code: ErrValidation, Message: "depth must be 'basic' or 'deep'."}
	}
	if asked.Size != "small" && asked.Size != "medium" && asked.Size != "large" {
		return nil, &Error{Code: ErrValidation, Message: "size must be 'small', 'medium' or 'large'."}
	}
	if asked.Depth == "basic" && (asked.Multisig || asked.Premium || asked.Size != "small") {
		return nil, &Error{Code: ErrValidation, Message: "Size, signer recovery and the premium model are Deep dive options."}
	}
	q := "depth=" + asked.Depth
	if asked.Depth == "deep" {
		q += "&size=" + asked.Size + "&multisig=" + boolFlag(asked.Multisig) + "&premium=" + boolFlag(asked.Premium)
	}
	q += "&identity=" + url.QueryEscape(c.Identity)
	answer, err := c.checkAPI(ctx, http.MethodGet, "/api/check/quote?"+q, nil, "")
	if err != nil {
		return nil, err
	}
	if answer.status != 200 {
		return nil, walletCheckFailure(answer.status, answer.body, "", answer.retryAfterMs)
	}
	return parseQuote(answer.body, asked)
}

func boolFlag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// ListWalletChecks lists this identity's checks, newest first, without
// report bodies. limit is 1 to 50 (0 means 20); page with NextCursor.
func (c *Client) ListWalletChecks(ctx context.Context, limit int, cursor string) (*WalletCheckPage, error) {
	if limit == 0 {
		limit = 20
	}
	if limit < 1 || limit > 50 {
		return nil, &Error{Code: ErrValidation, Message: "listWalletChecks: limit must be 1 to 50."}
	}
	if cursor != "" && !checkCursor.MatchString(cursor) {
		return nil, &Error{Code: ErrValidation, Message: "listWalletChecks: cursor must be a nextCursor from an earlier page."}
	}
	q := "identity=" + url.QueryEscape(c.Identity) + "&limit=" + strconv.Itoa(limit)
	if cursor != "" {
		q += "&cursor=" + url.QueryEscape(cursor)
	}
	answer, err := c.checkAPI(ctx, http.MethodGet, "/api/check/reports?"+q, nil, "")
	if err != nil {
		return nil, err
	}
	if answer.status != 200 {
		return nil, walletCheckFailure(answer.status, answer.body, "", answer.retryAfterMs)
	}
	return parsePage(answer.body, limit)
}

func requireCheckID(id, method string) error {
	if !checkHex32.MatchString(id) {
		return &Error{Code: ErrValidation, Message: method + ": id must be a check id (32 hex)."}
	}
	return nil
}

// GetWalletCheck reads one of this identity's checks with its report, or nil
// when there is none (another identity's check is nil too).
func (c *Client) GetWalletCheck(ctx context.Context, id string) (*WalletCheckResult, error) {
	if err := requireCheckID(id, "getWalletCheck"); err != nil {
		return nil, err
	}
	answer, err := c.checkAPI(ctx, http.MethodGet, "/api/check/report/"+id+"?identity="+url.QueryEscape(c.Identity), nil, "")
	if err != nil {
		return nil, err
	}
	if answer.status == 404 {
		return nil, nil
	}
	if answer.status != 200 {
		return nil, walletCheckFailure(answer.status, answer.body, "", answer.retryAfterMs)
	}
	result, err := parseResult(answer.body, "", "", true)
	if err != nil {
		return nil, err
	}
	if result.ID != id {
		return nil, malformedCheck("the check", "")
	}
	return result, nil
}

// ShareWalletCheck turns a check's share link on (a new link replaces the
// old). The token is returned once. Only verified, complete reports can be
// shared.
func (c *Client) ShareWalletCheck(ctx context.Context, id string) (*WalletCheckShare, error) {
	if err := requireCheckID(id, "shareWalletCheck"); err != nil {
		return nil, err
	}
	body, _ := jsonStringify(map[string]string{"owner": c.Identity})
	answer, err := c.checkAPI(ctx, http.MethodPost, "/api/check/report/"+id+"/share", &body, "")
	if err != nil {
		return nil, err
	}
	if answer.status != 200 {
		return nil, walletCheckFailure(answer.status, answer.body, "", answer.retryAfterMs)
	}
	return parseShare(answer.body, id)
}

// RevokeWalletCheckShare turns a check's share link off.
func (c *Client) RevokeWalletCheckShare(ctx context.Context, id string) error {
	if err := requireCheckID(id, "revokeWalletCheckShare"); err != nil {
		return err
	}
	answer, err := c.checkAPI(ctx, http.MethodDelete, "/api/check/report/"+id+"/share?identity="+url.QueryEscape(c.Identity), nil, "")
	if err != nil {
		return err
	}
	if answer.status != 200 {
		return walletCheckFailure(answer.status, answer.body, "", answer.retryAfterMs)
	}
	b, _ := answer.body.(map[string]any)
	if b == nil || b["id"] != id || b["shared"] != false {
		return malformedCheck("the share change", "")
	}
	return nil
}

// jsonStringify is JSON.stringify for plain Go values: no HTML escaping, no
// trailing newline.
func jsonStringify(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// plansConfigured: both Varnir.Plans ids are 64 hex.
func plansConfigured(plans, config string) bool {
	return hex64Pattern.MatchString(plans) && hex64Pattern.MatchString(config)
}

// walletCheckRetryDelay is the wait between "hold placed" and "the backend
// sees it" retries. A variable only so tests can shorten it.
var walletCheckRetryDelay = 1500 * time.Millisecond

// submitCheckHold signs and submits the Varnir.Plans holdService credit hold
// with the identity's own key: $i.owner = {$stream, service, priceKeys,
// credits, ref, notAfter}, $o {}, $r {config}.
func (c *Client) submitCheckHold(ctx context.Context, quote *WalletCheckQuote, ref string, notAfter int64) error {
	keys := make([]al.Value, 0, len(quote.PriceKeys))
	for _, k := range quote.PriceKeys {
		keys = append(keys, k)
	}
	tx := al.NewObject().
		Set("$contract", contractRef(c.PlansContract)).
		Set("$namespace", c.Namespace).
		Set("$entry", "holdService").
		Set("$i", al.NewObject().Set("owner", al.NewObject().
			Set("$stream", c.Identity).
			Set("service", "check").
			Set("priceKeys", keys).
			Set("credits", quote.Price).
			Set("ref", ref).
			Set("notAfter", notAfter))).
		Set("$o", al.NewObject()).
		Set("$r", al.NewObject().Set("config", c.PlansConfig)).
		Set("$expire", c.expire())
	_, err := c.submitSigned(ctx, tx)
	return err
}

var reAlreadySettled = regexp.MustCompile(`(?i)was already settled`)

// CheckWallet checks a TRON wallet before you pay it: it reads the address's
// recent history from this host (TronGrid, keyless and paced; the scanner's
// signed proxy when TronGrid rate-limits), pays for the check with a
// Varnir.Plans credit hold signed by this identity's own key, and returns
// the report the backend writes, with its Safety Score. Nothing is charged
// unless the report is stored; a failed check releases its hold.
//
// Idempotent by Ref: every error after the quote carries Ref, and passing it
// back resumes the same check without charging twice. Errors are
// *WalletCheckError (with Retry guidance), VALIDATION for bad options before
// anything is sent, CHECK_NOT_ENABLED when PlansContract/PlansConfig are not
// set, and *WalletCheckCancelled when ctx ends.
//
// NOT PINNED past its first request: requests.json records the quote only.
// The rest (the chain read and its proxy fallback, the Deep re-quote, the
// hold, POST /api/check and its hold_missing retries) is transcribed from
// the reference and covered by this package's own tests.
func (c *Client) CheckWallet(ctx context.Context, opts CheckWalletOptions) (*WalletCheckResult, error) {
	if ctx.Err() != nil {
		return nil, &WalletCheckCancelled{Cause: ctx.Err()}
	}
	if !plansConfigured(c.PlansContract, c.PlansConfig) {
		return nil, checkErr(ErrCheckNotEnabled, "Wallet checks are not set up for this network: Options.PlansContract and "+
			"PlansConfig (Varnir.Plans and its config stream) are needed.", RetryNever, 0, "", "")
	}
	if err := validateCheckWallet(opts); err != nil {
		return nil, err
	}
	chain := opts.Chain
	if chain == "" {
		chain = "tron"
	}
	var fromRef *checkRefTerms
	if opts.Ref != "" {
		terms, _ := parseCheckRef(opts.Ref)
		fromRef = &terms
	}
	depth, premium := opts.Depth, opts.Premium != nil && *opts.Premium
	if depth == "" {
		depth = "basic"
	}
	if fromRef != nil {
		depth, premium = fromRef.quote.Depth, fromRef.quote.Premium
	}
	progress := func(p CheckWalletProgress) {
		if opts.OnProgress != nil {
			opts.OnProgress(p)
		}
	}
	cancelled := func(ref string) error {
		if ctx.Err() != nil {
			return &WalletCheckCancelled{Ref: ref, Cause: ctx.Err()}
		}
		return nil
	}
	guard := func(price int, ref string) error {
		if opts.MaxPrice > 0 && price > opts.MaxPrice {
			e := checkErr(ErrPriceTooHigh, fmt.Sprintf("This check costs %d credits, above your maxPrice of %d. Nothing was charged.", price, opts.MaxPrice), RetryNever, 0, "", ref)
			e.Price, e.MaxPrice = price, opts.MaxPrice
			return e
		}
		return nil
	}

	// 1. Quote. A retry prices its own ref's request; a new Deep dive guesses
	//    small and single-key first, so an obviously-too-expensive check is
	//    refused before the chain is read.
	progress(CheckWalletProgress{Stage: "quote"})
	first := QuoteWalletCheckOptions{Depth: depth, Size: "small", Premium: premium}
	if fromRef != nil {
		first = fromRef.quote
	}
	quote, err := c.QuoteWalletCheck(ctx, first)
	if err != nil {
		return nil, err
	}
	if fromRef == nil && !(quote.FreeEligible != nil && *quote.FreeEligible) {
		if err := guard(quote.Price, ""); err != nil {
			return nil, err
		}
	}
	if err := cancelled(""); err != nil {
		return nil, err
	}

	// 2. Read the chain from this host.
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = c.Transport.HTTP
	}
	upload, err := fetchTronUpload(ctx, opts.Address, depth, tronFetchDeps{
		fetch:      c.withProxyFallback(directTronFetch(httpClient), chain),
		now:        time.Now,
		chain:      chain,
		options:    opts.FetchOptions,
		onProgress: func(p WalletCheckReadProgress) { progress(CheckWalletProgress{Stage: "read", Read: &p}) },
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, &WalletCheckCancelled{Ref: opts.Ref, Cause: ctx.Err()}
		}
		return nil, checkErr(ErrCheckUnavailable, err.Error(), RetrySameRef, 0, "chain_read", opts.Ref)
	}
	if err := cancelled(opts.Ref); err != nil {
		return nil, err
	}

	// 3. A new Deep dive is priced by what the read found.
	if fromRef == nil && depth == "deep" {
		size := walletCheckSize(upload)
		multisig := isMultiKeyAccount(upload.Account)
		if size != quote.Size || multisig != quote.Multisig {
			if quote, err = c.QuoteWalletCheck(ctx, QuoteWalletCheckOptions{Depth: depth, Size: size, Multisig: multisig, Premium: premium}); err != nil {
				return nil, err
			}
		}
	}
	ref := opts.Ref
	if ref == "" {
		ref = quote.Ref
	}
	notAfter := quote.NotAfter
	if fromRef != nil {
		notAfter = fromRef.notAfter
	}

	held := false
	hold := func() error {
		if err := guard(quote.Price, ref); err != nil {
			return err
		}
		if err := cancelled(ref); err != nil {
			return err
		}
		progress(CheckWalletProgress{Stage: "hold", Ref: ref, Credits: quote.Price})
		if err := c.submitCheckHold(ctx, quote, ref, notAfter); err != nil {
			// A retry whose ref was already captured or released: the run's
			// stored answer (or its refusal) is the backend's to give.
			var ve *Error
			if !(fromRef != nil && errors.As(err, &ve) && reAlreadySettled.MatchString(ve.Message)) {
				return holdFailure(err, ref)
			}
		}
		held = true
		return nil
	}

	// 4. The hold (skipped while free; a retry posts first and holds only if
	//    it must).
	if fromRef == nil && !(quote.FreeEligible != nil && *quote.FreeEligible) {
		if err := hold(); err != nil {
			return nil, err
		}
	}

	// 5. Run. A missing hold is placed once; a just-placed hold may take a
	//    moment to be visible to the backend's ledger read.
	type runBody struct {
		Owner   string             `json:"owner"`
		Depth   string             `json:"depth"`
		Ref     string             `json:"ref"`
		Upload  *WalletCheckUpload `json:"upload"`
		Refresh *bool              `json:"refresh,omitempty"`
	}
	bodyText, err := jsonStringify(runBody{Owner: c.Identity, Depth: depth, Ref: ref, Upload: upload, Refresh: opts.Refresh})
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	for attempt := 0; ; attempt++ {
		if err := cancelled(ref); err != nil {
			return nil, err
		}
		progress(CheckWalletProgress{Stage: "check", Ref: ref})
		answer, err := c.checkAPI(ctx, http.MethodPost, "/api/check", &bodyText, ref)
		if err != nil {
			return nil, err
		}
		if answer.status == 200 || answer.status == 202 {
			result, err := parseResult(answer.body, opts.Address, ref, false)
			if err != nil {
				return nil, err
			}
			if answer.status == 202 || result.Pending {
				e := checkErr(ErrChargePending, fmt.Sprintf("The check %s is done, but the charge is still being taken. Retry with the same ref.", result.ID),
					RetrySameRef, answer.status, "", ref)
				e.Result = result
				return nil, e
			}
			return result, nil
		}
		b, _ := answer.body.(map[string]any)
		missing := answer.status == 409 && b != nil && b["error"] == "hold_missing"
		if missing && !held {
			if err := hold(); err != nil {
				return nil, err
			}
			continue
		}
		if missing && attempt < 3 {
			if err := sleepContext(ctx, walletCheckRetryDelay*time.Duration(attempt+1)); err != nil {
				return nil, &WalletCheckCancelled{Ref: ref, Cause: err}
			}
			continue
		}
		return nil, walletCheckFailure(answer.status, answer.body, ref, answer.retryAfterMs)
	}
}

// validateCheckWallet refuses bad options before anything is sent.
func validateCheckWallet(opts CheckWalletOptions) error {
	fail := func(m string) error { return &Error{Code: ErrValidation, Message: "checkWallet: " + m} }
	if !isTronAddress(opts.Address) {
		return fail("address must be a TRON address (base58check, starts with T).")
	}
	if opts.Chain != "" && !isCheckChain(opts.Chain) {
		return fail("chain must be 'tron' or 'tron-nile'.")
	}
	if opts.Depth != "" && !isDepth(opts.Depth) {
		return fail("depth must be 'basic' or 'deep'.")
	}
	if opts.MaxPrice < 0 {
		return fail("maxPrice must be a whole number of credits, 1 or more.")
	}
	if opts.Ref != "" {
		terms, ok := parseCheckRef(opts.Ref)
		if !ok {
			return fail("ref must be the ref of an earlier check (err.ref or result.ref).")
		}
		if opts.Depth != "" && terms.quote.Depth != opts.Depth {
			return fail(fmt.Sprintf("ref was quoted for a %s check, not %s.", terms.quote.Depth, opts.Depth))
		}
		if opts.Premium != nil && terms.quote.Premium != *opts.Premium {
			return fail("ref was quoted with a different premium option.")
		}
	}
	depth := opts.Depth
	if depth == "" {
		depth = "basic"
	}
	if opts.Premium != nil && *opts.Premium && depth != "deep" {
		return fail("premium is a Deep dive option.")
	}
	return nil
}
