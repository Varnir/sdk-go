package varnir

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// CheckWallet past its quote: NOT PINNED by any shared vector (requests.json
// records the quote only), so the flow is driven here end to end against a
// fake that plays the check API, TronGrid and the ledger.

type checkCall struct {
	method, host, path, body string
	header                   http.Header
}

type checkFake struct {
	mu     sync.Mutex
	calls  []checkCall
	handle func(c checkCall) (int, string, http.Header)
}

func (f *checkFake) RoundTrip(req *http.Request) (*http.Response, error) {
	body := ""
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		body = string(raw)
	}
	path := req.URL.EscapedPath()
	if req.URL.RawQuery != "" {
		path += "?" + req.URL.RawQuery
	}
	call := checkCall{method: req.Method, host: req.URL.Host, path: path, body: body, header: req.Header.Clone()}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
	status, text, header := f.handle(call)
	if status == 0 {
		return nil, errors.New("connection refused")
	}
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(text)), Header: header, Request: req}, nil
}

func (f *checkFake) count(pred func(checkCall) bool) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if pred(c) {
			n++
		}
	}
	return n
}

var fastFetch = &WalletCheckFetchOptions{
	MaxRps: 1000, StartRps: 1000, MinRps: 1000,
	Budget:     map[string]time.Duration{"basic": 10 * time.Second, "deep": 10 * time.Second},
	WindowDays: map[string]int64{"basic": 30, "deep": 90},
	Pages:      map[string][2]int{"basic": {10, 3}, "deep": {100, 20}},
	PageSize:   200, MaxRetries: 1, Backoff: time.Millisecond,
	Counterparties: map[string]int{"basic": 5, "deep": 20}, SliceCounterparties: 5,
}

func checkRefFor(depth, size string, multisig, premium bool) string {
	code := map[string]string{"basic": "b", "deep": "d"}[depth] + size[:1] + boolFlag(multisig) + boolFlag(premium)
	return "c1." + code + "." + strconv.FormatInt(4070908800000, 36) + "." + strings.Repeat("A", 22) + "." + strings.Repeat("B", 22)
}

func quoteBody(price int, free bool) string {
	return fmt.Sprintf(`{"depth":"basic","size":"small","multisig":false,"premium":false,"service":"check","priceKeys":["check.basic"],`+
		`"breakdown":[{"key":"check.basic","credits":%d}],"price":%d,"cap":1000,"ref":"%s","notAfter":4070908800000,"holdMs":900000,`+
		`"freeEligible":%v,"freeReason":null,"freeNextAt":null,"disclaimer":"An internal indicator, not advice."}`, price, price, checkRefFor("basic", "small", false, false), free)
}

func checkResultBody(pending bool) string {
	return `{"id":"` + vecCheckID + `","report":{"v":1,"chain":"tron","address":"` + vecAddress + `","depth":"basic","generatedAt":1577836800000,` +
		`"engineVersion":1,"score":{"value":72,"band":{"id":"normal","min":60,"label":"Normal"},"signals":[],"top3":[],"confidence":"high",` +
		`"notEnoughHistory":false,"scoringVersion":1},"adjustment":null,"writer":{"walletType":{"kind":"personal","confidence":"high","why":"x"},` +
		`"headline":"h","facts":[],"patterns":[],"changes":[],"caveats":[]},"verification":{"spotChecks":3,"passed":3,"verified":true},"disclaimer":"d"},` +
		`"score":72,"band":"normal","cached":false,"older":false,"checkedAt":1577836800000,"depth":"basic","requestedDepth":"basic","price":20,` +
		`"charged":true,"free":false,"chargePending":` + strconv.FormatBool(pending) + `,"verified":true,"share":null,"disclaimer":"d"}`
}

// tronGrid answers a minimal account history: one USDT transfer in the
// window from a counterparty, nothing before it, no native transactions.
func tronGrid(path string) (int, string) {
	now := time.Now().UnixMilli()
	switch {
	case strings.Contains(path, "/transactions/trc20") && strings.Contains(path, "max_timestamp"):
		return 200, `{"data":[]}`
	case strings.Contains(path, "/transactions/trc20"):
		return 200, fmt.Sprintf(`{"data":[{"type":"Transfer","transaction_id":"%s","block_timestamp":%d,"token_info":{"address":"%s","symbol":"USDT"},`+
			`"from":"%s","to":"%s","value":"1000"}],"meta":{}}`, strings.Repeat("AB", 32), now-dayMs, WalletCheckUSDT["tron"], vecVarnirAddress, vecAddress)
	case strings.Contains(path, "/transactions"):
		return 200, `{"data":[],"meta":{}}`
	case strings.Contains(path, "/v1/accounts/"+vecVarnirAddress):
		return 200, `{"data":[{"create_time":1577836800000}]}`
	case strings.Contains(path, "/v1/accounts/"+vecAddress):
		return 200, `{"data":[{"balance":1000000,"create_time":1577836800000,"owner_permission":{"threshold":1,"keys":[{"address":"` + vecAddress +
			`","weight":1}]},"trc20":[{"` + WalletCheckUSDT["tron"] + `":"5000000"}]}]}`
	}
	return 404, `{}`
}

func checkClient(t *testing.T, fake *checkFake) *Client {
	t.Helper()
	opts := testnetOptions(vecPrivateKey)
	opts.HTTPClient = &http.Client{Transport: fake}
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func isLedgerCall(c checkCall) bool {
	return c.method == http.MethodPost && strings.Contains(c.body, "$tx")
}
func isRunCall(c checkCall) bool { return c.method == http.MethodPost && c.path == "/api/check" }

func TestCheckWalletRunsTheWholeFlow(t *testing.T) {
	fake := &checkFake{handle: func(c checkCall) (int, string, http.Header) {
		switch {
		case strings.HasPrefix(c.path, "/api/check/quote"):
			return 200, quoteBody(20, false), nil
		case c.host == "api.trongrid.io":
			s, b := tronGrid(c.path)
			return s, b, nil
		case isLedgerCall(c):
			return 200, `{"$umid":"UHOLD","$summary":{"commit":1}}`, nil
		case isRunCall(c):
			return 200, checkResultBody(false), nil
		}
		return 0, "", nil
	}}
	c := checkClient(t, fake)
	stages := []string{}
	result, err := c.CheckWallet(context.Background(), CheckWalletOptions{
		Address: vecAddress, FetchOptions: fastFetch,
		OnProgress: func(p CheckWalletProgress) {
			if len(stages) == 0 || stages[len(stages)-1] != p.Stage {
				stages = append(stages, p.Stage)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.ID != vecCheckID || result.Score == nil || *result.Score != 72 || result.Ref != checkRefFor("basic", "small", false, false) {
		t.Fatalf("result = %+v", result)
	}
	if strings.Join(stages, ",") != "quote,read,hold,check" {
		t.Fatalf("stages = %v", stages)
	}

	var hold, run checkCall
	for _, call := range fake.calls {
		if isLedgerCall(call) {
			hold = call
		}
		if isRunCall(call) {
			run = call
		}
		if strings.HasPrefix(call.path, "/api/") {
			// Every check request is signed with the identity's own key.
			if call.header.Get("X-Varnir-Api-Key") != c.PublicKey || call.header.Get("X-Varnir-Signature") == "" {
				t.Errorf("%s %s is not signed with the own key", call.method, call.path)
			}
		}
	}
	var holdTx struct {
		Tx struct {
			Contract string `json:"$contract"`
			Entry    string `json:"$entry"`
			I        struct {
				Owner map[string]any `json:"owner"`
			} `json:"$i"`
			O map[string]any    `json:"$o"`
			R map[string]string `json:"$r"`
		} `json:"$tx"`
	}
	if err := json.Unmarshal([]byte(hold.body), &holdTx); err != nil {
		t.Fatalf("hold body: %v (%s)", err, hold.body)
	}
	owner := holdTx.Tx.I.Owner
	if holdTx.Tx.Contract != vecPlansContract+"@1" || holdTx.Tx.Entry != "holdService" || owner["$stream"] != vecIdentity ||
		owner["service"] != "check" || owner["credits"] != 20.0 || owner["ref"] != result.Ref || owner["notAfter"] != 4070908800000.0 ||
		len(holdTx.Tx.O) != 0 || holdTx.Tx.R["config"] != vecPlansConfig {
		t.Fatalf("hold tx = %s", hold.body)
	}
	if !strings.HasPrefix(hold.body, `{"$sigs":{"`+vecIdentity+`"`) {
		t.Fatalf("the hold must be signed by the identity: %s", hold.body)
	}
	var runBody struct {
		Owner, Depth, Ref string
		Upload            WalletCheckUpload
	}
	if err := json.Unmarshal([]byte(run.body), &runBody); err != nil {
		t.Fatal(err)
	}
	u := runBody.Upload
	if runBody.Owner != vecIdentity || runBody.Depth != "basic" || runBody.Ref != result.Ref || u.V != 1 || u.Address != vecAddress ||
		len(u.Transfers) != 1 || u.Transfers[0].From != vecVarnirAddress || u.Account.USDTBalance != "5000000" ||
		u.Account.BalanceSun != "1000000" || !u.Counterparties[vecVarnirAddress].Activated || u.Partial || u.Truncated {
		t.Fatalf("upload = %+v", u)
	}
	if strings.Contains(run.body, "USDT\"") && strings.Contains(run.body, `"symbol"`) {
		t.Fatal("token symbols must never be uploaded")
	}
}

func TestCheckWalletRetryHoldsOnlyWhenMissing(t *testing.T) {
	runs := 0
	fake := &checkFake{handle: func(c checkCall) (int, string, http.Header) {
		switch {
		case strings.HasPrefix(c.path, "/api/check/quote"):
			return 200, quoteBody(20, false), nil
		case c.host == "api.trongrid.io":
			s, b := tronGrid(c.path)
			return s, b, nil
		case isLedgerCall(c):
			return 200, `{"$umid":"UHOLD","$summary":{"commit":1}}`, nil
		case isRunCall(c):
			runs++
			if runs == 1 {
				return 409, `{"error":"hold_missing"}`, nil
			}
			return 200, checkResultBody(false), nil
		}
		return 0, "", nil
	}}
	c := checkClient(t, fake)
	ref := checkRefFor("basic", "small", false, false)
	if _, err := c.CheckWallet(context.Background(), CheckWalletOptions{Address: vecAddress, Ref: ref, FetchOptions: fastFetch}); err != nil {
		t.Fatal(err)
	}
	// A retry posts first, holds once on hold_missing, then posts again.
	if fake.count(isRunCall) != 2 || fake.count(isLedgerCall) != 1 {
		t.Fatalf("runs %d, holds %d; want 2 and 1", fake.count(isRunCall), fake.count(isLedgerCall))
	}
}

func TestCheckWalletFallsBackToTheProxy(t *testing.T) {
	fake := &checkFake{handle: func(c checkCall) (int, string, http.Header) {
		switch {
		case strings.HasPrefix(c.path, "/api/check/quote"):
			return 200, quoteBody(20, true), nil
		case c.host == "api.trongrid.io":
			return 429, `{}`, nil
		case strings.HasPrefix(c.path, "/api/check/chain/"):
			s, b := tronGrid(strings.TrimPrefix(c.path, "/api/check/chain"))
			return s, b, nil
		case isRunCall(c):
			return 200, checkResultBody(false), nil
		}
		return 0, "", nil
	}}
	c := checkClient(t, fake)
	if _, err := c.CheckWallet(context.Background(), CheckWalletOptions{Address: vecAddress, FetchOptions: fastFetch}); err != nil {
		t.Fatal(err)
	}
	if n := fake.count(func(c checkCall) bool { return c.host == "api.trongrid.io" }); n != 1 {
		t.Fatalf("TronGrid asked %d times; after its 429 every read goes through the proxy", n)
	}
	proxied := fake.count(func(call checkCall) bool {
		return strings.HasPrefix(call.path, "/api/check/chain/v1/accounts/") && strings.Contains(call.path, "identity="+vecIdentity) &&
			call.header.Get("X-Varnir-Signature") != ""
	})
	if proxied < 4 {
		t.Fatalf("only %d signed proxy reads", proxied)
	}
	// Free: no hold at all.
	if fake.count(isLedgerCall) != 0 {
		t.Fatal("a free check must not place a hold")
	}
}

func TestCheckWalletRefusals(t *testing.T) {
	ctx := context.Background()
	quoteOnly := func(price int, status int, body string) *checkFake {
		return &checkFake{handle: func(c checkCall) (int, string, http.Header) {
			switch {
			case strings.HasPrefix(c.path, "/api/check/quote"):
				return 200, quoteBody(price, false), nil
			case c.host == "api.trongrid.io":
				s, b := tronGrid(c.path)
				return s, b, nil
			case isLedgerCall(c):
				return 200, `{"$umid":"UHOLD","$summary":{"commit":1}}`, nil
			case isRunCall(c):
				return status, body, nil
			}
			return 0, "", nil
		}}
	}

	// No Plans ids: CHECK_NOT_ENABLED before anything is sent.
	fake := quoteOnly(20, 200, checkResultBody(false))
	c := checkClient(t, fake)
	c.PlansContract = ""
	_, err := c.CheckWallet(ctx, CheckWalletOptions{Address: vecAddress})
	var wc *WalletCheckError
	if !errors.As(err, &wc) || wc.Code != ErrCheckNotEnabled || len(fake.calls) != 0 {
		t.Fatalf("no Plans ids = %v", err)
	}

	// A bad address: VALIDATION before anything is sent.
	c.PlansContract = vecPlansContract
	if _, err := c.CheckWallet(ctx, CheckWalletOptions{Address: "T123"}); errCode(err) != ErrValidation || len(fake.calls) != 0 {
		t.Fatalf("a bad address = %v", err)
	}
	if _, err := c.CheckWallet(ctx, CheckWalletOptions{Address: vecAddress, Ref: "c1.nope"}); errCode(err) != ErrValidation {
		t.Fatalf("a bad ref = %v", err)
	}

	// Above maxPrice: refused after the quote, before the chain is read.
	_, err = c.CheckWallet(ctx, CheckWalletOptions{Address: vecAddress, MaxPrice: 10, FetchOptions: fastFetch})
	if !errors.As(err, &wc) || wc.Code != ErrPriceTooHigh || wc.Price != 20 || wc.MaxPrice != 10 {
		t.Fatalf("over maxPrice = %v", err)
	}
	if fake.count(func(c checkCall) bool { return c.host == "api.trongrid.io" }) != 0 {
		t.Fatal("over maxPrice, the chain must not be read")
	}

	// 202: CHARGE_PENDING, carrying the result and the ref.
	fake = quoteOnly(20, 202, checkResultBody(false))
	c = checkClient(t, fake)
	_, err = c.CheckWallet(ctx, CheckWalletOptions{Address: vecAddress, FetchOptions: fastFetch})
	if !errors.As(err, &wc) || wc.Code != ErrChargePending || wc.Result == nil || wc.Ref == "" || wc.Retry != RetrySameRef {
		t.Fatalf("a 202 = %v", err)
	}

	// The hold refused for credits: INSUFFICIENT_CREDITS, nothing posted.
	fake = quoteOnly(20, 200, checkResultBody(false))
	fake.handle = func(base func(checkCall) (int, string, http.Header)) func(checkCall) (int, string, http.Header) {
		return func(c checkCall) (int, string, http.Header) {
			if isLedgerCall(c) {
				return 200, `{"$summary":{"commit":0,"errors":["Varnir.Plans: not enough credits for this hold"]}}`, nil
			}
			return base(c)
		}
	}(fake.handle)
	c = checkClient(t, fake)
	_, err = c.CheckWallet(ctx, CheckWalletOptions{Address: vecAddress, FetchOptions: fastFetch})
	if !errors.As(err, &wc) || wc.Code != ErrInsufficientCredits || wc.ServerCode != "ledger" || fake.count(isRunCall) != 0 {
		t.Fatalf("a refused hold = %v", err)
	}

	// A cancelled context: WalletCheckCancelled.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	var stop *WalletCheckCancelled
	if _, err := c.CheckWallet(cancelled, CheckWalletOptions{Address: vecAddress}); !errors.As(err, &stop) || !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled check = %v", err)
	}
}

func TestWalletCheckErrorsReadAsVarnirErrors(t *testing.T) {
	err := walletCheckFailure(409, map[string]any{"error": "quote_expired"}, "REF", 0)
	var ve *Error
	if !errors.As(err, &ve) || ve.Code != ErrQuoteExpired || ve.Retryable {
		t.Fatalf("errors.As into *Error = %+v", ve)
	}
}
