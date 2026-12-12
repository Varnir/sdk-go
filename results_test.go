package varnir

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// The RESULT vectors (results.json), generated FROM the TypeScript reference
// by driving it against scripted gateway and ledger answers.
//
// requests.json pins what a method sends, but its recorder refuses every
// request, so nothing after the first refused one is reached and no return
// value is ever seen. This file is that half: per case, the client the
// reference was built as, every GET answered from `reads` (a queue: the next
// answer, the last one repeating; no entry is a dead gateway), every ledger
// submit answered from `ledger` in order, POSTs to the API from `posts` -
// and then the issued requests (NOT deduplicated, so a failover walk counts
// once per gateway) and the result, or the error's code and guidance, are
// compared with the reference's.

type resultAnswer struct {
	Status  int               `json:"status"`
	Body    json.RawMessage   `json:"body"`
	Text    *string           `json:"text"`
	Headers map[string]string `json:"headers"`
}

type resultRequest struct {
	Verb string          `json:"verb"`
	Base string          `json:"base"`
	Path string          `json:"path"`
	Body json.RawMessage `json:"body"`
}

type resultCase struct {
	Name     string                    `json:"name"`
	Method   string                    `json:"method"`
	Client   string                    `json:"client"`
	Args     []json.RawMessage         `json:"args"`
	Reads    map[string][]resultAnswer `json:"reads"`
	Ledger   []json.RawMessage         `json:"ledger"`
	Posts    map[string]resultAnswer   `json:"posts"`
	Requests []resultRequest           `json:"requests"`
	Result   json.RawMessage           `json:"result"`
	Error    map[string]any            `json:"error"`
}

type resultVectors struct {
	IdentityPlaceholder      string       `json:"identityPlaceholder"`
	OtherIdentityPlaceholder string       `json:"otherIdentityPlaceholder"`
	PrivateKey               string       `json:"privateKey"`
	TenantsContract          string       `json:"tenantsContract"`
	Cases                    []resultCase `json:"cases"`
}

// The testnet configuration the reference's default client carries.
var testnetGateways = []string{
	"https://gate1-testnet.varnir.site", "https://gate2-testnet.varnir.site",
	"https://gate3-testnet.varnir.site", "https://gate4-testnet.varnir.site",
}

// The testnet ledger nodes: an on-ledger transfer first reads this identity's
// own stream from them (tag-free tenancy fees, B7), as the reference does.
var testnetLedgerNodes = []string{
	"https://node1-testnet.varnir.site", "https://node2-testnet.varnir.site",
	"https://node3-testnet.varnir.site", "https://node4-testnet.varnir.site",
}

func testnetOptions(privateKey string) Options {
	return Options{
		Identity:            vecIdentity,
		PrivateKey:          privateKey,
		Nodes:               testnetGateways,
		LedgerNodes:         testnetLedgerNodes,
		ApiBaseUrl:          "https://scanner.varnir.site",
		OnboardContract:     "79bfad7705d57b81e4e15cbce425686d97e240972e5d319058c675685bc4dc98",
		AssignOwnerContract: "fd9e832e1169d5fb1aa7a591cdbd8bb74dff7addde4e26176bf21f6569ef8e64",
		TransferContract:    vecTransferContract,
		KeysContract:        vecKeysContract,
		SwapContract:        vecSwapContract,
		RecoveryContract:    vecRecoveryContract,
		PlansContract:       vecPlansContract,
		PlansConfig:         vecPlansConfig,
		TokenRegistryStream: vecRegistryStream,
	}
}

// scripted is the fake transport for one case.
type scripted struct {
	mu       sync.Mutex
	reads    map[string][]resultAnswer
	ledger   []json.RawMessage
	posts    map[string]resultAnswer
	requests []captured
}

func (s *scripted) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if req.URL.RawQuery != "" {
		path += "?" + req.URL.RawQuery
	}
	body := ""
	if req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		body = string(raw)
	}
	isLedger := req.Method == http.MethodPost && strings.Contains(body, "$tx")
	base := "gateway"
	switch {
	case strings.HasPrefix(req.URL.EscapedPath(), "/api/"):
		base = "api"
	case isLedger:
		base = "ledger"
	}
	s.requests = append(s.requests, captured{Verb: req.Method, Base: base, Path: path, Body: body})

	if isLedger {
		if len(s.ledger) == 0 {
			return nil, errors.New("connect ECONNREFUSED (scripted dead node)")
		}
		next := s.ledger[0]
		s.ledger = s.ledger[1:]
		return reply(req, resultAnswer{Status: 200, Body: next}), nil
	}
	if req.Method == http.MethodPost {
		if answer, ok := s.posts[req.URL.EscapedPath()]; ok {
			return reply(req, answer), nil
		}
	}
	queue := s.reads[path]
	if len(queue) == 0 {
		return nil, errors.New("connect ECONNREFUSED (scripted dead gateway)")
	}
	answer := queue[0]
	if len(queue) > 1 {
		s.reads[path] = queue[1:]
	}
	return reply(req, answer), nil
}

func reply(req *http.Request, a resultAnswer) *http.Response {
	header := http.Header{}
	text := ""
	if a.Text != nil {
		text = *a.Text
	} else {
		text = string(a.Body)
		header.Set("content-type", "application/json")
	}
	for k, v := range a.Headers {
		header.Set(k, v)
	}
	return &http.Response{StatusCode: a.Status, Body: io.NopCloser(strings.NewReader(text)), Header: header, Request: req}
}

// realIdentities puts the vector identities back into scripted data.
func realIdentities(s string, v resultVectors) string {
	s = strings.ReplaceAll(s, v.IdentityPlaceholder, vecIdentity)
	return strings.ReplaceAll(s, v.OtherIdentityPlaceholder, vecOther)
}

func loadResults(t *testing.T) resultVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/results.json")
	if err != nil {
		t.Fatalf("result vectors missing - run ./copy-vectors.sh: %v", err)
	}
	// The placeholders are substituted in the raw bytes, so every scripted
	// answer carries the real identities, as the reference's fetch saw them.
	var head resultVectors
	if err := json.Unmarshal(raw, &head); err != nil {
		t.Fatalf("result vectors unreadable: %v", err)
	}
	var v resultVectors
	if err := json.Unmarshal([]byte(realIdentities(string(raw), head)), &v); err != nil {
		t.Fatalf("result vectors unreadable: %v", err)
	}
	v.IdentityPlaceholder, v.OtherIdentityPlaceholder = head.IdentityPlaceholder, head.OtherIdentityPlaceholder
	if len(v.Cases) == 0 {
		t.Fatal("result vectors loaded but empty - a suite checking zero cases is worse than none")
	}
	return v
}

func arg[T any](t *testing.T, c resultCase, i int) T {
	t.Helper()
	var out T
	if i >= len(c.Args) {
		return out
	}
	if err := json.Unmarshal(c.Args[i], &out); err != nil {
		t.Fatalf("%s: argument %d unreadable: %v", c.Name, i, err)
	}
	return out
}

// callResult calls the case's method on the Go client and renders what it
// returned in the reference's result shape.
func callResult(t *testing.T, c *Client, tc resultCase) (any, error) {
	t.Helper()
	ctx := context.Background()
	switch tc.Method {
	case "getBalances":
		return c.GetBalances(ctx)
	case "transferOnLedger":
		a := arg[struct{ To, Chain, Amount string }](t, tc, 0)
		r, err := c.TransferOnLedger(ctx, a.Chain, a.To, a.Amount, "")
		if err != nil {
			return nil, err
		}
		out := map[string]any{"umid": r.UMID}
		if r.Hold != nil {
			out["hold"] = r.Hold
		}
		return out, nil
	case "send":
		a := arg[struct{ To, Chain, Amount string }](t, tc, 0)
		r, err := c.Send(ctx, a.Chain, a.To, a.Amount, "")
		if err != nil {
			return nil, err
		}
		out := map[string]any{"umid": r.UMID, "settledOn": r.SettledOn}
		if r.Speed != "" {
			out["speed"] = string(r.Speed)
		}
		if r.Hold != nil {
			out["hold"] = r.Hold
		}
		return out, nil
	case "getTransferHold":
		return c.GetTransferHold(ctx, arg[string](t, tc, 0))
	case "getWithdrawalHoldSetting":
		return c.GetWithdrawalHoldSetting(ctx)
	case "speedUpTransfer":
		return c.SpeedUpTransfer(ctx, arg[string](t, tc, 0), arg[string](t, tc, 1))
	case "cancelHeldTransfer":
		umid, err := c.CancelHeldTransfer(ctx, arg[string](t, tc, 0))
		if err != nil {
			return nil, err
		}
		return map[string]any{"umid": umid}, nil
	case "setWithdrawalHold":
		return c.SetWithdrawalHold(ctx, arg[bool](t, tc, 0))
	case "learnKnownAddresses":
		opts := arg[struct {
			LedgerTransferUmids []string `json:"ledgerTransferUmids"`
		}](t, tc, 1)
		return c.LearnKnownAddresses(ctx, arg[[]string](t, tc, 0), opts.LedgerTransferUmids)
	case "waitForTransfer":
		// The reference is driven with intervalMs 0; a nanosecond is the
		// nearest a Go duration gets without meaning "the default".
		opts := WaitOptions{Interval: time.Nanosecond}
		umid := ""
		if err := json.Unmarshal(tc.Args[0], &umid); err != nil {
			transfer := arg[struct {
				UMID string        `json:"umid"`
				Hold *TransferHold `json:"hold"`
			}](t, tc, 0)
			umid, opts.Hold = transfer.UMID, transfer.Hold
		}
		return c.WaitForTransfer(ctx, umid, opts)
	case "quoteWalletCheck":
		return c.QuoteWalletCheck(ctx, QuoteWalletCheckOptions{})
	case "listWalletChecks":
		opts := arg[struct {
			Limit  int    `json:"limit"`
			Cursor string `json:"cursor"`
		}](t, tc, 0)
		return c.ListWalletChecks(ctx, opts.Limit, opts.Cursor)
	case "getWalletCheck":
		return c.GetWalletCheck(ctx, arg[string](t, tc, 0))
	case "shareWalletCheck":
		return c.ShareWalletCheck(ctx, arg[string](t, tc, 0))
	case "revokeWalletCheckShare":
		return nil, c.RevokeWalletCheckShare(ctx, arg[string](t, tc, 0))
	case "leaveTenant":
		opts := arg[map[string]string](t, tc, 0)
		r, err := c.LeaveTenant(ctx, opts["tenantId"])
		if err != nil {
			return nil, err
		}
		var umid any
		if r.UMID != "" {
			umid = r.UMID
		}
		return map[string]any{"umid": umid, "alreadyLeft": r.AlreadyLeft}, nil
	}
	t.Fatalf("results.json case %q calls %q, which this test does not drive - port it", tc.Name, tc.Method)
	return nil, nil
}

// errorFields is what of an error the vectors compare: the code, and the
// wallet-check guidance where the reference set it.
func errorFields(err error) map[string]any {
	out := map[string]any{}
	var wc *WalletCheckError
	if errors.As(err, &wc) {
		out["code"] = string(wc.Code)
		out["retry"] = wc.Retry
		if wc.ServerCode != "" {
			out["serverCode"] = wc.ServerCode
		}
		if wc.Status != 0 {
			out["status"] = float64(wc.Status)
		}
		if wc.RetryAfterMs != 0 {
			out["retryAfterMs"] = float64(wc.RetryAfterMs)
		}
		if wc.Reasons != nil {
			reasons := []any{}
			for _, r := range wc.Reasons {
				reasons = append(reasons, r)
			}
			out["reasons"] = reasons
		}
		return out
	}
	var ve *Error
	if errors.As(err, &ve) {
		out["code"] = string(ve.Code)
		return out
	}
	out["code"] = nil
	return out
}

func TestResultsMatchTheReference(t *testing.T) {
	v := loadResults(t)
	saved := createdStreamRetryDelays
	createdStreamRetryDelays = []time.Duration{0, 0, 0, 0, 0}
	defer func() { createdStreamRetryDelays = saved }()

	for _, tc := range v.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			fake := &scripted{reads: map[string][]resultAnswer{}, ledger: tc.Ledger, posts: tc.Posts}
			for path, queue := range tc.Reads {
				fake.reads[path] = append([]resultAnswer{}, queue...)
			}
			opts := testnetOptions(v.PrivateKey)
			if tc.Client == "tenants" {
				opts.TenantsContract = v.TenantsContract
			}
			opts.HTTPClient = &http.Client{Transport: fake}
			client, err := New(opts)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			got, callErr := callResult(t, client, tc)

			want := tc.Requests
			if len(fake.requests) != len(want) {
				t.Errorf("issued %d requests, the reference issued %d:\n got  %s\n want %s",
					len(fake.requests), len(want), describe(fake.requests), describeResultRequests(want))
			} else {
				vectors := requestVectors{IdentityPlaceholder: v.IdentityPlaceholder, OtherIdentityPlaceholder: v.OtherIdentityPlaceholder}
				for i, w := range want {
					g := fake.requests[i]
					path := g.Path
					if g.Verb != w.Verb || g.Base != w.Base || path != w.Path {
						t.Errorf("request %d: sent %s %s (%s), the reference sent %s %s (%s)", i, g.Verb, path, g.Base, w.Verb, w.Path, w.Base)
						continue
					}
					wantBody, gotBody := "", ""
					if len(w.Body) > 0 {
						wantBody = normaliseBody(t, string(w.Body), vectors)
					}
					if g.Body != "" {
						gotBody = normaliseBody(t, g.Body, vectors)
					}
					if gotBody != wantBody {
						t.Errorf("request %d (%s %s) body differs:\n got  %s\n want %s", i, w.Verb, w.Path, gotBody, wantBody)
					}
				}
			}

			if tc.Error != nil {
				if callErr == nil {
					raw, _ := json.Marshal(got)
					t.Fatalf("resolved %s, the reference threw %v", raw, tc.Error)
				}
				fields := errorFields(callErr)
				for _, key := range []string{"code", "retry", "serverCode", "status", "retryAfterMs", "reasons"} {
					wantValue, present := tc.Error[key]
					if !present {
						continue
					}
					if !reflect.DeepEqual(fields[key], wantValue) {
						t.Errorf("error %s = %v, the reference's is %v (error: %v)", key, fields[key], wantValue, callErr)
					}
				}
				return
			}
			if callErr != nil {
				t.Fatalf("failed with %v, the reference resolved %s", callErr, tc.Result)
			}
			if !sameJSON(t, got, tc.Result) {
				raw, _ := json.Marshal(got)
				t.Errorf("result differs:\n got  %s\n want %s", raw, tc.Result)
			}
		})
	}
}

func describeResultRequests(requests []resultRequest) string {
	lines := make([]string, 0, len(requests))
	for _, r := range requests {
		lines = append(lines, fmt.Sprintf("%s %s", r.Verb, r.Path))
	}
	return "[" + strings.Join(lines, ", ") + "]"
}
