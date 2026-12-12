package varnir

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"testing"

	al "github.com/activeledger/SDK-Golang/v2"
)

// The REQUEST vectors, generated FROM the TypeScript reference client.
//
// core.json pins what this SDK COMPUTES. It says nothing about what this SDK
// SENDS, and that gap is not theoretical: Go and PHP both shipped
// `getBalances` against `/api/balances/{identity}`, an endpoint that does not
// exist, and their tests passed because a fake transport returned a
// fabricated body and the test asserted the BODY. Nothing ever looked at the
// path. The same blindness let an envelope that serialised to "{}" through
// the transport tests.
//
// So these tests assert the REQUEST - verb, base URL, path, body bytes and
// header names - and the responses are fixtures chosen only to get each
// method as far as issuing it.
//
// Every recorded method must be driven here. A vector with no case is a
// FAILURE, not a gap someone might notice: that is what makes a newly
// recorded method this port has not caught up with a red test.

const (
	vecOther            = "9a1d4c0f7b23e8d6a5c4b3920e1f8d7c6b5a49382716f0e9d8c7b6a5948372f1"
	vecPrivateKey       = "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc"
	vecPublicKey        = "0x02a1633cafcc01ebfb6d78e39f687a1f0995c62fc95f51ead10a02ee0be551b5dc"
	vecGateway          = "https://gateway.test"
	vecAPIBase          = "https://api.test"
	vecRegistryStream   = "cfc6d4133fbe5ea99762c7b8dd9925074b158bf3ad24dc88cd2c5113f2dc02c0"
	vecTransferContract = "088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f"
	vecKeysContract     = "b6270b7200a7deefdd568a2cb174f5658af5756b021adc67a6dd7e958e8994c1"
	vecSwapContract     = "0a1bfa700f4d0798442c985c6b677a2819e3c67250fda438bca377c4fb7dff29"
	vecAssignContract   = "assignownercontract"
	vecAddress          = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
	vecVarnirAddress    = "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7"
	vecOrderExpire      = int64(1800000000000)
	// The umid generate-requests.ts answers send.toExternalAddress.speed's
	// withdrawal with ('c0ffee'.padEnd(64, '0')).
	vecSpeedUMID = "c0ffee0000000000000000000000000000000000000000000000000000000000"
	// vecPrivateKey's own on-wire public key, the authority a confirm checks.
	vecOwnWireKey = "0x02a7451395735369f2ecdfc829c0f774e88ef1303dfe5b2f04dbaab30a535dfdd6"
	// The testnet contract ids the recorder's default config carries.
	vecRecoveryContract = "23e033bbba208de4a7ce51f27a23ee299909847ff0f5f4f4eb5445c379f2ce79"
	vecPlansContract    = "76f193e869e21934868647c20411a7bf168eda74da82e4635e677e479ec35420"
	vecPlansConfig      = "838429b38548b2847e0cc8e2f574c7cff0ef3af065e9289dc928851384dc08ab"
	// The separate key the useApiKey vectors attach ('11' x 32).
	vecAPIPrivateKey = "0x1111111111111111111111111111111111111111111111111111111111111111"
	vecCheckID       = "0123456789abcdef0123456789abcdef"
)

// unportedMethods is the explicit, named allow-list of recorded methods this
// port does not drive, each with its reason - so a gap is visible in the
// source rather than absent from it.
//
// Empty since SDK parity wave 1: every recorded method is driven through the
// fake transport below. A method the reference records ahead of its port is
// named here, with its reason, until it is ported.
var unportedMethods = map[string]string{}

type recordedRequest struct {
	Method  string          `json:"method"`
	Verb    string          `json:"verb"`
	Base    string          `json:"base"`
	Path    string          `json:"path"`
	Body    json.RawMessage `json:"body"`
	Headers []string        `json:"headers"`
	// APIKeyHeader names which key the X-Varnir-Api-Key header carried:
	// "{ownKey}" or "{apiKey}". Recorded for the useApiKey/useOwnKey vectors.
	APIKeyHeader string `json:"apiKeyHeader"`
}

type requestVectors struct {
	IdentityPlaceholder      string            `json:"identityPlaceholder"`
	OtherIdentityPlaceholder string            `json:"otherIdentityPlaceholder"`
	Requests                 []recordedRequest `json:"requests"`
}

func loadRequests(t *testing.T) requestVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/requests.json")
	if err != nil {
		t.Fatalf("request vectors missing - run ./copy-vectors.sh: %v", err)
	}
	var v requestVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("request vectors unreadable: %v", err)
	}
	if len(v.Requests) == 0 {
		t.Fatal("request vectors loaded but empty - a suite checking zero requests is worse than none")
	}
	return v
}

// captured is one request this SDK actually issued.
type captured struct {
	Verb    string
	Base    string
	Path    string
	Body    string
	Headers []string
	// APIKey is the X-Varnir-Api-Key header's value, when sent.
	APIKey string
}

// recorder is the fake transport. It is an http.RoundTripper rather than a
// seam in the client, deliberately: that way the URL building, the header
// setting and the body serialisation under test are the REAL ones, and the
// only thing replaced is the socket.
type recorder struct {
	requests  []captured
	responses map[string]string
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	path := req.URL.EscapedPath()
	if path == "" {
		// A bare origin has an empty path in Go and "/" in JavaScript, which
		// is what the vectors were recorded through. The request is the same
		// one; only the two languages' URL types disagree about how to say
		// so.
		path = "/"
	}
	if req.URL.RawQuery != "" {
		path += "?" + req.URL.RawQuery
	}
	// The discriminator is the PATH prefix, not the host - exactly as the
	// recorder does it. An origin check reported "gateway" for /api routes
	// when the generator first tried it, and a field that is wrong is worse
	// than no field.
	base := "gateway"
	if strings.HasPrefix(path, "/api/") {
		base = "api"
	}

	body := ""
	if req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		body = string(raw)
	}
	names := []string{}
	for name := range req.Header {
		names = append(names, strings.ToLower(name))
	}
	sort.Strings(names)

	r.requests = append(r.requests, captured{Verb: req.Method, Base: base, Path: path, Body: body, Headers: names,
		APIKey: req.Header.Get("X-Varnir-Api-Key")})

	status, answer := http.StatusOK, r.respond(path)
	if answer == notFoundFixture {
		status, answer = http.StatusNotFound, `{"error":"not found"}`
	}
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(answer)),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Request:    req,
	}, nil
}

// notFoundFixture, as a response fixture, answers that path 404 - how the
// gateway says an address is not a Varnir wallet's.
const notFoundFixture = "__404__"

// respond picks a fixture: exact path first, then the longest configured
// prefix. "/" is matched only exactly, since it prefixes everything.
func (r *recorder) respond(path string) string {
	if body, ok := r.responses[path]; ok {
		return body
	}
	best := ""
	found := ""
	for prefix, body := range r.responses {
		if len(prefix) > 1 && strings.HasPrefix(path, prefix) && len(prefix) > len(best) {
			best, found = prefix, body
		}
	}
	if best != "" {
		return found
	}
	return "{}"
}

// reset drops what has been captured so far.
//
// Used where a method needs another one to have run first - postOrder needs
// a signed order, submitSwap needs a built swap - and the recorder attributed
// those setup requests to the setup method's own vector, not to this one.
func (r *recorder) reset() {
	r.requests = nil
}

func newRecorder(overrides map[string]string) *recorder {
	responses := map[string]string{
		// A committed ledger answer, so a write reaches the end of its own
		// method rather than stopping at an error before a follow-up request.
		"/": `{"$summary":{"commit":1,"errors":[]},"$umid":"UMID-TEST"}`,
		// An empty book: nothing reserved, so the advisory guard reads no
		// balance, and nothing crosses, so a market order finds no liquidity.
		"/orders": `[]`,
	}
	for path, body := range overrides {
		responses[path] = body
	}
	return &recorder{responses: responses}
}

func vectorClient(t *testing.T, rec *recorder) *Client {
	t.Helper()
	c, err := New(Options{
		Identity:            vecIdentity,
		PrivateKey:          vecPrivateKey,
		Nodes:               []string{vecGateway},
		LedgerNodes:         testnetLedgerNodes,
		ApiBaseUrl:          vecAPIBase,
		TransferContract:    vecTransferContract,
		KeysContract:        vecKeysContract,
		SwapContract:        vecSwapContract,
		AssignOwnerContract: vecAssignContract,
		TokenRegistryStream: vecRegistryStream,
		RecoveryContract:    vecRecoveryContract,
		PlansContract:       vecPlansContract,
		PlansConfig:         vecPlansConfig,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	c.Transport.HTTP = &http.Client{Transport: rec}
	return c
}

// methodCase drives one recorded method.
type methodCase struct {
	// responses overrides the default fixtures where a method's own recorded
	// request count depends on what it got back.
	responses map[string]string
	run       func(t *testing.T, c *Client, rec *recorder)
	// dedupe drops repeated identical requests before comparing, as the
	// recorder does: for a method that legitimately reads the same stream
	// twice (speedUpTransfer on a ledger hold).
	dedupe bool
}

// mustOrder signs an order and forgets the requests that took, so a method
// that needs one starts from a clean record - see recorder.reset.
func mustOrder(t *testing.T, c *Client, rec *recorder) *SignedOrder {
	t.Helper()
	leg := OrderLeg{Chain: "niles", Amount: "1.5"}
	signed, err := c.CreateOrder(context.Background(), CreateOrderOptions{Give: leg, Want: leg, ExpireMs: vecOrderExpire})
	if err != nil {
		t.Fatalf("CreateOrder: %v", err)
	}
	rec.reset()
	return signed
}

// requestCases is every driven method: the cases below and the wave 1 ones
// (requests_wave1_test.go).
func requestCases() map[string]methodCase {
	cases := baseRequestCases()
	for name, tc := range wave1Cases() {
		if _, clash := cases[name]; clash {
			panic("two request cases for " + name)
		}
		cases[name] = tc
	}
	return cases
}

func baseRequestCases() map[string]methodCase {
	ctx := context.Background()
	leg := OrderLeg{Chain: "niles", Amount: "1.5"}

	return map[string]methodCase{
		"getIdentityStream": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetIdentityStream(ctx)
		}},
		"identityExists": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.IdentityExists(ctx, c.Identity)
		}},
		"listTokens": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.ListTokens(ctx)
		}},
		"getToken": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetToken(ctx, "TRX-NILE", "0xabc")
		}},
		"listTransactions": {run: func(t *testing.T, c *Client, _ *recorder) {
			// Zero means "the defaults", and the defaults are IN the recorded
			// path - from=0&limit=25 is part of the contract, not a local
			// convenience.
			c.ListTransactions(ctx, 0, 0)
		}},
		"getTransfer": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetTransfer(ctx, "UMID123")
		}},
		"getTransferProposal": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetTransferProposal(ctx, "PROP123")
		}},
		"listPendingApprovals": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.ListPendingApprovals(ctx)
		}},
		"listLedgerKeys": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.ListLedgerKeys(ctx)
		}},
		"getOrderBook": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetOrderBook(ctx)
		}},
		"getDeposit": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetDeposit(ctx, "niles", "TXHASH123")
		}},
		"getBalances": {
			// The recorder refused the identity read, so that is all it
			// reached; the registry and book reads that follow are pinned
			// by results.json.
			responses: map[string]string{"/console/stream/" + vecIdentity: notFoundFixture},
			run:       func(t *testing.T, c *Client, _ *recorder) { c.GetBalances(ctx) },
		},
		"listWallets": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.ListWallets(ctx)
		}},
		"getWallet": {
			// One wallet already assigned, so this stops at the read. With an
			// empty list it would go on to claim one, which is a different
			// method's vector.
			responses: map[string]string{
				"/users/" + vecIdentity + "/wallets": `[{"id":"W1","network":"niles","symbol":"TRX","address":"` + vecAddress + `","key_method":"standard"}]`,
			},
			run: func(t *testing.T, c *Client, _ *recorder) { c.GetWallet(ctx, "niles") },
		},
		"getWalletL1Balances": {run: func(t *testing.T, c *Client, _ *recorder) {
			// No wallets on the chain, so there is nothing to ask the gateway
			// about - exactly what the recorder captured.
			c.GetWalletL1Balances(ctx, "niles")
		}},
		"listInvoices": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.ListInvoices(ctx)
		}},
		"getInvoice": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetInvoice(ctx, "INV123")
		}},
		"getWebhookSettings": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetWebhookSettings(ctx)
		}},

		// send() in the four shapes the reference records: which path it takes
		// is the contract, so each is pinned separately.
		"send.toIdentity": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.Send(ctx, "niles", vecOther, "1.5", ""); err != nil {
				t.Fatalf("Send: %v", err)
			}
		}},
		"send.toExternalAddress": {
			responses: map[string]string{"/wallets/by-address/TRX-NILE/" + vecAddress: notFoundFixture},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.Send(ctx, "niles", vecAddress, "1.5", ""); err != nil {
					t.Fatalf("Send: %v", err)
				}
			}},
		"send.toVarnirAddress": {
			responses: map[string]string{"/wallets/by-address/TRX-NILE/" + vecVarnirAddress: `{"id":"WALLETSTREAM1","owner":"` + vecOther + `"}`},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.Send(ctx, "niles", vecVarnirAddress, "1.5", ""); err != nil {
					t.Fatalf("Send: %v", err)
				}
			}},
		"send.settlementL1": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.Send(ctx, "niles", vecVarnirAddress, "1.5", "", SettlementL1); err != nil {
				t.Fatalf("Send: %v", err)
			}
		}},
		"transferOnLedger": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.TransferOnLedger(ctx, "niles", vecOther, "1.5", ""); err != nil {
				t.Fatalf("TransferOnLedger: %v", err)
			}
		}},

		// The repeat-payment guard's client-side fields: ref alone, ref with
		// repeat:true, and ref on the L1-withdrawal (external address) path.
		"send.toIdentity.ref": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.SendWithOptions(ctx, "niles", vecOther, "1.5", "", SendOptions{Ref: "inv-42"}); err != nil {
				t.Fatalf("Send: %v", err)
			}
		}},
		"send.toIdentity.repeat": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.SendWithOptions(ctx, "niles", vecOther, "1.5", "", SendOptions{Ref: "inv-42", Repeat: true}); err != nil {
				t.Fatalf("Send: %v", err)
			}
		}},
		"send.toExternalAddress.ref": {
			responses: map[string]string{"/wallets/by-address/TRX-NILE/" + vecAddress: notFoundFixture},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.SendWithOptions(ctx, "niles", vecAddress, "1.5", "", SendOptions{Ref: "inv-42"}); err != nil {
					t.Fatalf("Send: %v", err)
				}
			}},
		// An explicit payout speed. The generator answers THIS case's
		// withdrawal (and only this case's) with a committed transfer carrying
		// umid c0ffee000..., so the signed POST /api/withdrawals/speed that
		// follows it is reached; the withdrawal's $tx is identical to
		// send.toExternalAddress, because the speed is never signed into it.
		"send.toExternalAddress.speed": {
			responses: map[string]string{
				"/wallets/by-address/TRX-NILE/" + vecAddress: notFoundFixture,
				"/": `{"$umid":"` + vecSpeedUMID + `","$summary":{"commit":1},"$streams":{"new":[],"updated":[]}}`,
			},
			run: func(t *testing.T, c *Client, _ *recorder) {
				res, err := c.SendWithOptions(ctx, "niles", vecAddress, "1.5", "", SendOptions{Speed: PayoutSpeedInstant})
				if err != nil {
					t.Fatalf("Send: %v", err)
				}
				if res.Speed != PayoutSpeedInstant || res.SpeedRecorded == nil || !*res.SpeedRecorded {
					t.Fatalf("Speed = %q, SpeedRecorded = %v; want instant, recorded", res.Speed, res.SpeedRecorded)
				}
			}},
		"transferOnLedger.ref": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.TransferOnLedger(ctx, "niles", vecOther, "1.5", "", LedgerTransferOptions{Ref: "inv-42"}); err != nil {
				t.Fatalf("TransferOnLedger: %v", err)
			}
		}},
		"addKey": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.AddKey(ctx, vecPublicKey, ""); err != nil {
				t.Fatalf("AddKey: %v", err)
			}
		}},
		"removeKey": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.RemoveKey(ctx, vecPublicKey); err != nil {
				t.Fatalf("RemoveKey: %v", err)
			}
		}},
		"setApprovalThreshold": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.SetApprovalThreshold(ctx, "1000000"); err != nil {
				t.Fatalf("SetApprovalThreshold: %v", err)
			}
		}},
		"confirmTransfer": {run: func(t *testing.T, c *Client, _ *recorder) {
			// Stops at the proposal read, because that stream is not a
			// proposal. The write it would then build is NOT in the vectors -
			// see TestConfirmAndVoidShapesMatchTheReference.
			c.ConfirmTransfer(ctx, "PROP123")
		}},
		"confirmTransfer.heldTransfer": {
			// The reads answered the way generate-requests.ts answers them: a
			// held ON-LEDGER transfer, and this key at stake 80. The confirm
			// must name the stored recipient on $o.to.
			responses: map[string]string{
				"/console/stream/PROPXFER": `{"requiresTreasury":true,"umid":"UMIDRAISE","entry":"transfer",` +
					`"request":{"$stream":"` + vecIdentity + `","network":"TRX-NILE","token":"#native","amount":"1500000"},` +
					`"recipient":{"stream":"` + vecOther + `","wallet":"WALLETSTREAM1","toAddress":"` + vecVarnirAddress + `"},` +
					`"proposedBy":"` + strings.Repeat("f", 64) + `","expiresAt":"2099-01-01T00:00:00.000Z"}`,
				"/console/stream/" + vecIdentity + "%3Astream": `{"authorities":[{"public":"` + vecOwnWireKey +
					`","type":"secp256k1","stake":80,"label":"treasury"}]}`,
				"/console/stream/" + vecIdentity: `{"restrictions":{}}`,
			},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.ConfirmTransfer(ctx, "PROPXFER"); err != nil {
					t.Fatalf("ConfirmTransfer: %v", err)
				}
			},
		},
		"voidTransfer": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.VoidTransfer(ctx, "PROP123")
		}},
		"createWallet": {
			// The pool answers empty, so this stops at the claim - which is
			// all the recorder captured too. The AssignOwner write that
			// follows a real claim is checked in
			// TestCreateWalletAssignsOwnershipItself.
			responses: map[string]string{"/pregen-pool/claim": `{"error":"no wallet available"}`},
			run:       func(t *testing.T, c *Client, _ *recorder) { c.CreateWallet(ctx, "niles", "") },
		},

		"createOrder": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.CreateOrder(ctx, CreateOrderOptions{Give: leg, Want: leg, ExpireMs: vecOrderExpire}); err != nil {
				t.Fatalf("CreateOrder: %v", err)
			}
		}},
		"postOrder": {run: func(t *testing.T, c *Client, rec *recorder) {
			if err := c.PostOrder(ctx, mustOrder(t, c, rec)); err != nil {
				t.Fatalf("PostOrder: %v", err)
			}
		}},
		"fillOrder": {run: func(t *testing.T, c *Client, rec *recorder) {
			// A maker cannot fill its own order, so the fill has to be of
			// someone else's - the same counterparty the recorder built.
			counter := *mustOrder(t, c, rec)
			counter.Order.Maker = vecOther
			if _, err := c.FillOrder(ctx, &counter, FillOptions{}); err != nil {
				t.Fatalf("FillOrder: %v", err)
			}
		}},
		"matchOrders": {run: func(t *testing.T, c *Client, rec *recorder) {
			mine := mustOrder(t, c, rec)
			counter := *mine
			counter.Order.Maker = vecOther
			if _, err := c.MatchOrders(ctx, mine, &counter); err != nil {
				t.Fatalf("MatchOrders: %v", err)
			}
		}},
		"marketOrder": {run: func(t *testing.T, c *Client, _ *recorder) {
			// The book is empty, so this reads it and refuses - a market
			// order that trades nothing is a failure, not a zero-sized
			// success.
			c.MarketOrder(ctx, MarketOrderOptions{Give: leg, WantNetwork: "TRX-NILE"})
		}},
		"cancelOrder": {
			// The ledger refuses, so the best-effort prune fan-out that
			// follows a successful cancel does not run - which is why the
			// recorder captured one request here and a separate vector for
			// pruneOrder.
			responses: map[string]string{"/": `{"$summary":{"commit":0,"errors":["Order Already Consumed"]}}`},
			run:       func(t *testing.T, c *Client, _ *recorder) { c.CancelOrder(ctx, "HASH1") },
		},
		"pruneOrder": {run: func(t *testing.T, c *Client, _ *recorder) {
			if err := c.PruneOrder(ctx, "HASH1"); err != nil {
				t.Fatalf("PruneOrder: %v", err)
			}
		}},
		"buildSwap": {run: func(t *testing.T, c *Client, _ *recorder) {
			maker, taker := vecSwapSides()
			if _, err := c.BuildSwap(ctx, maker, taker); err != nil {
				t.Fatalf("BuildSwap: %v", err)
			}
		}},
		"submitSwap": {run: func(t *testing.T, c *Client, rec *recorder) {
			maker, taker := vecSwapSides()
			swap, err := c.BuildSwap(ctx, maker, taker)
			if err != nil {
				t.Fatalf("BuildSwap: %v", err)
			}
			rec.reset()
			// Signing issues no request of its own - but without it the
			// submitted body carries an EMPTY $sigs, which is exactly the
			// wrong thing for a port to copy. SubmitSwap refuses that.
			if err := c.SignSwap(swap); err != nil {
				t.Fatalf("SignSwap: %v", err)
			}
			if _, err := c.SubmitSwap(ctx, swap); err != nil {
				t.Fatalf("SubmitSwap: %v", err)
			}
		}},

		"createInvoice": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.CreateScannerInvoice(ctx, CreateScannerInvoiceOptions{Wallets: []string{vecAddress}, Name: "Invoice 1", Amount: "1.5"})
		}},
		"setWebhookUrl": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.SetWebhookUrl(ctx, "https://example.test/hook")
		}},
		"deleteWebhookUrl": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.DeleteWebhookUrl(ctx)
		}},
	}
}

// vecSwapSides is the maker/taker pair the recorder swapped between.
func vecSwapSides() (SwapSide, SwapSide) {
	return SwapSide{Identity: vecIdentity, Chain: "niles", Amount: "1.5"},
		SwapSide{Identity: vecOther, Chain: "niles", Amount: "1.5"}
}

func TestEveryRecordedRequestIsIssued(t *testing.T) {
	vectors := loadRequests(t)
	cases := requestCases()

	byMethod := map[string][]recordedRequest{}
	methods := []string{}
	for _, r := range vectors.Requests {
		if _, seen := byMethod[r.Method]; !seen {
			methods = append(methods, r.Method)
		}
		byMethod[r.Method] = append(byMethod[r.Method], r)
	}

	for _, method := range methods {
		want := byMethod[method]
		tc, ok := cases[method]
		if !ok {
			if reason, allowed := unportedMethods[method]; allowed {
				t.Logf("%s: not driven - %s", method, reason)
				continue
			}
			t.Errorf("requests.json records %q but nothing here drives it. Port it, or name it in "+
				"unportedMethods with a reason - an unported method must not pass in silence", method)
			continue
		}

		t.Run(method, func(t *testing.T) {
			rec := newRecorder(tc.responses)
			client := vectorClient(t, rec)
			tc.run(t, client, rec)
			// The generator records each distinct request once (identical
			// requests, such as one node read walked across the nodes, collapse).
			rec.requests = dedupeRequests(rec.requests)

			if len(rec.requests) != len(want) {
				t.Fatalf("issued %d requests, the vector records %d:\n got  %s\n want %s",
					len(rec.requests), len(want), describe(rec.requests), describeVectors(want))
			}
			for i, expected := range want {
				compareRequest(t, i, rec.requests[i], expected, vectors)
			}
		})
	}

	for method := range cases {
		if _, ok := byMethod[method]; !ok {
			t.Errorf("a test case drives %q, which requests.json does not record - regenerate the vectors "+
				"or drop the case, because nothing is pinning that request", method)
		}
	}
	for _, problem := range staleGuardEntries(unportedMethods, cases, byMethod) {
		t.Error(problem)
	}
}

// staleGuardEntries names every unportedMethods entry that no longer
// belongs there: a method a case now drives (the entry would hide nothing,
// and outlive the port), or one requests.json does not record at all.
func staleGuardEntries(guard map[string]string, cases map[string]methodCase, recorded map[string][]recordedRequest) []string {
	problems := []string{}
	for method := range guard {
		if _, driven := cases[method]; driven {
			problems = append(problems, fmt.Sprintf("unportedMethods names %q, but a case drives it - remove the entry", method))
		}
		if _, ok := recorded[method]; !ok {
			problems = append(problems, fmt.Sprintf("unportedMethods names %q, which requests.json does not record - remove the entry", method))
		}
	}
	sort.Strings(problems)
	return problems
}

// The guard can fail: a driven entry and an unrecorded one are each named.
func TestStaleGuardEntriesFail(t *testing.T) {
	cases := map[string]methodCase{"driven": {}}
	recorded := map[string][]recordedRequest{"driven": nil, "unported": nil}
	if got := staleGuardEntries(map[string]string{"unported": "reason"}, cases, recorded); len(got) != 0 {
		t.Fatalf("a genuine entry was reported: %v", got)
	}
	got := staleGuardEntries(map[string]string{"driven": "reason", "gone": "reason"}, cases, recorded)
	if len(got) != 2 || !strings.Contains(got[0], `"driven"`) || !strings.Contains(got[1], `"gone"`) {
		t.Fatalf("stale entries reported as %v, want the driven one and the unrecorded one", got)
	}
}

func dedupeRequests(requests []captured) []captured {
	out := []captured{}
	seen := map[string]bool{}
	for _, r := range requests {
		key := r.Verb + " " + r.Base + " " + r.Path + " " + r.Body
		if !seen[key] {
			seen[key] = true
			out = append(out, r)
		}
	}
	return out
}

func compareRequest(t *testing.T, index int, got captured, want recordedRequest, vectors requestVectors) {
	t.Helper()
	if want.APIKeyHeader != "" {
		own, _ := PublicKeyFor(vecPrivateKey)
		api, _ := PublicKeyFor(vecAPIPrivateKey)
		named := map[string]string{own: "{ownKey}", api: "{apiKey}"}[got.APIKey]
		if named != want.APIKeyHeader {
			t.Errorf("request %d (%s %s) carried X-Varnir-Api-Key %q (%s), the reference sends %s",
				index, want.Verb, want.Path, got.APIKey, named, want.APIKeyHeader)
		}
	}
	path := substituteIdentities(got.Path, vectors)
	if got.Verb != want.Verb || got.Base != want.Base || path != want.Path {
		t.Errorf("request %d: sent %s %s (%s), the reference sends %s %s (%s)",
			index, got.Verb, path, got.Base, want.Verb, want.Path, want.Base)
		return
	}

	wantBody := ""
	if len(want.Body) > 0 {
		wantBody = normaliseBody(t, string(want.Body), vectors)
	}
	gotBody := ""
	if got.Body != "" {
		gotBody = normaliseBody(t, got.Body, vectors)
	}
	if gotBody != wantBody {
		t.Errorf("request %d (%s %s) body differs from the reference:\n got  %s\n want %s",
			index, want.Verb, want.Path, gotBody, wantBody)
	}

	names := got.Headers
	if want.Path == "/a/stream" {
		// A node read names its own User-Agent on purpose (Cloudflare refuses a
		// default agent, noderead.go); the reference's fetch adds its agent
		// itself, so the vector does not list it.
		names = []string{}
		for _, n := range got.Headers {
			if n != "user-agent" {
				names = append(names, n)
			}
		}
	}
	gotHeaders := strings.Join(names, ",")
	wantNames := append([]string{}, want.Headers...)
	for i := range wantNames {
		wantNames[i] = strings.ToLower(wantNames[i])
	}
	sort.Strings(wantNames)
	if wantHeaders := strings.Join(wantNames, ","); gotHeaders != wantHeaders {
		t.Errorf("request %d (%s %s) headers are %q, the reference sends %q - a missing X-Varnir-Signature "+
			"is a 401 that reads like a bad key, and an added header on a GET turns it into a CORS preflight",
			index, want.Verb, want.Path, gotHeaders, wantHeaders)
	}
}

// substituteIdentities puts the placeholders back, so a vector is about the
// SHAPE of a request rather than about one recording's identities.
func substituteIdentities(s string, vectors requestVectors) string {
	s = strings.ReplaceAll(s, vecIdentity, vectors.IdentityPlaceholder)
	return strings.ReplaceAll(s, vecOther, vectors.OtherIdentityPlaceholder)
}

// normaliseBody renders a request body the way the recorder wrote the vector
// down, so the two are comparable as bytes.
//
// The identities are substituted in the BODY too, not just the path: one of
// them is the `$sigs` KEY, and the keying rule - the stream id being signed
// for, never the $i object key - is exactly the sort of thing a port gets
// subtly wrong and nothing notices.
//
// Then the values that change every run are replaced, and the result is
// re-serialised through the SAME canonical serialiser both sides use - so
// what is compared includes FIELD ORDER, which is the signed message.
func normaliseBody(t *testing.T, body string, vectors requestVectors) string {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(substituteIdentities(body, vectors)))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil {
		// A body that is not JSON is compared as itself - nothing this SDK
		// sends is, but saying so beats a confusing parse failure.
		return body
	}
	value, err := decodeOrdered(decoder, token)
	if err != nil {
		t.Fatalf("could not read a request body as JSON: %v\n%s", err, body)
	}
	rendered, err := al.CanonicalJSON(normaliseRecorded(value, ""))
	if err != nil {
		t.Fatalf("could not re-serialise a request body: %v", err)
	}
	return rendered
}

// decodeOrdered parses JSON while KEEPING FIELD ORDER, which encoding/json's
// map[string]any deliberately throws away. Order is the whole point here: a
// transaction's field order is the message that was signed.
func decodeOrdered(decoder *json.Decoder, token json.Token) (al.Value, error) {
	switch t := token.(type) {
	case json.Delim:
		switch t {
		case '{':
			object := al.NewObject()
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				next, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				value, err := decodeOrdered(decoder, next)
				if err != nil {
					return nil, err
				}
				name, ok := key.(string)
				if !ok {
					return nil, fmt.Errorf("object key is not a string: %v", key)
				}
				object.Set(name, value)
			}
			_, err := decoder.Token() // closing brace
			return object, err
		case '[':
			items := []al.Value{}
			for decoder.More() {
				next, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				value, err := decodeOrdered(decoder, next)
				if err != nil {
					return nil, err
				}
				items = append(items, value)
			}
			_, err := decoder.Token() // closing bracket
			return items, err
		}
		return nil, fmt.Errorf("unexpected delimiter %v", t)
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i, nil
		}
		f, err := t.Float64()
		return f, err
	case nil:
		return nil, nil
	default:
		return token, nil
	}
}

// normaliseRecorded replaces the values that change every run, exactly as
// generate-requests.ts does:
//
//	$sigs values   - a signature over a body that contains a timestamp
//	$expire        - now + TTL
//	order expire   - a timestamp in practice
//	salt           - random by design; it is what makes two otherwise
//	                 identical orders hash differently
//	sig, orderHash - derived from the two above
//
// Everything else is the contract: field names, field ORDER, and which fields
// are present at all.
func normaliseRecorded(value al.Value, key string) al.Value {
	if key == "$sigs" {
		if object, ok := value.(*al.Object); ok {
			replaced := al.NewObject()
			for _, name := range object.Keys() {
				replaced.Set(name, "{sig}")
			}
			return replaced
		}
	}
	switch key {
	case "$expire", "expire", "expireMs":
		return "{expire}"
	case "salt":
		return "{salt}"
	case "sig":
		return "{sig}"
	case "orderHash":
		return "{orderHash}"
	}

	switch typed := value.(type) {
	case []al.Value:
		items := make([]al.Value, 0, len(typed))
		for _, item := range typed {
			items = append(items, normaliseRecorded(item, ""))
		}
		return items
	case *al.Object:
		replaced := al.NewObject()
		for _, name := range typed.Keys() {
			child, _ := typed.Get(name)
			replaced.Set(name, normaliseRecorded(child, name))
		}
		return replaced
	}
	return value
}

// TestRefOutside1To256CharsRefusesBeforeAnyRequest pins the client-side
// bound on ref: a request is refused before any network call, not after a
// rejection round trip.
func TestRefOutside1To256CharsRefusesBeforeAnyRequest(t *testing.T) {
	ctx := context.Background()
	rec := newRecorder(nil)
	c := vectorClient(t, rec)

	_, err := c.SendWithOptions(ctx, "niles", vecOther, "1.5", "", SendOptions{Ref: strings.Repeat("x", 257)})
	ve, ok := err.(*Error)
	if !ok || ve.Code != ErrValidation {
		t.Fatalf("Send with an over-long ref = %v, want *Error{Code: ErrValidation}", err)
	}
	if len(rec.requests) != 0 {
		t.Fatalf("ref validation must fail before any request is issued, got %s", describe(rec.requests))
	}

	_, err = c.TransferOnLedger(ctx, "niles", vecOther, "1.5", "", LedgerTransferOptions{Ref: strings.Repeat("x", 257)})
	ve, ok = err.(*Error)
	if !ok || ve.Code != ErrValidation {
		t.Fatalf("TransferOnLedger with an over-long ref = %v, want *Error{Code: ErrValidation}", err)
	}
	if len(rec.requests) != 0 {
		t.Fatalf("ref validation must fail before any request is issued, got %s", describe(rec.requests))
	}
}

func describe(requests []captured) string {
	lines := make([]string, 0, len(requests))
	for _, r := range requests {
		lines = append(lines, r.Verb+" "+r.Path)
	}
	return "[" + strings.Join(lines, ", ") + "]"
}

func describeVectors(requests []recordedRequest) string {
	lines := make([]string, 0, len(requests))
	for _, r := range requests {
		lines = append(lines, r.Verb+" "+r.Path)
	}
	return "[" + strings.Join(lines, ", ") + "]"
}

// A transfer proposal raised before the ledger stored its recipient has
// nobody to credit. Refused before anything is sent, with the contract's own
// message.
func TestConfirmOfALegacyTransferProposalIsRefusedBeforeSending(t *testing.T) {
	rec := newRecorder(map[string]string{
		"/console/stream/PROPXFER": `{"requiresTreasury":true,"umid":"UMIDRAISE","entry":"transfer",` +
			`"request":{"$stream":"` + vecIdentity + `","network":"TRX-NILE","token":"#native","amount":"1500000"},` +
			`"proposedBy":"` + strings.Repeat("f", 64) + `","expiresAt":"2099-01-01T00:00:00.000Z"}`,
	})
	c := vectorClient(t, rec)
	_, err := c.ConfirmTransfer(context.Background(), "PROPXFER")
	var verr *Error
	if !errors.As(err, &verr) || verr.Code != ErrValidation ||
		!strings.Contains(verr.Message, "proposal predates recipient storage; void and resubmit") {
		t.Fatalf("want a VALIDATION refusal, got %v", err)
	}
	for _, r := range rec.requests {
		if r.Verb == "POST" {
			t.Fatalf("a confirm was submitted: %s %s", r.Verb, r.Path)
		}
	}
}
