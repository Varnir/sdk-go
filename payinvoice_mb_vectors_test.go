package varnir

// The shared pay-invoice-mb.json vectors: a tenancy member's invoice payment
// with tag-free tenancy fees on (M-B, the held-fee decision for policy members).
// Exact group counts, so a vectors file that changes shape fails here instead
// of being skipped.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type payMBVectors struct {
	Context struct {
		Identity       string `json:"identity"`
		PublicKey      string `json:"publicKey"`
		PrivateKey     string `json:"privateKey"`
		CryptoTransfer string `json:"cryptoTransfer"`
		Namespace      string `json:"namespace"`
	} `json:"context"`
	Approvals []struct {
		Name     string         `json:"name"`
		PayerDoc map[string]any `json:"payerDoc"`
		Key      *struct {
			Stake  int            `json:"stake"`
			Hash   string         `json:"hash"`
			Policy map[string]any `json:"policy"`
		} `json:"key"`
		Tagged         bool           `json:"tagged"`
		TenancyInvoice bool           `json:"tenancyInvoice"`
		TagFreeOn      *bool          `json:"tagFreeOn"`
		Give           AssetAmount    `json:"give"`
		Expected       *payRefusalVec `json:"expected"`
	} `json:"approvals"`
	SwitchReads []struct {
		Name             string                     `json:"name"`
		Nodes            []string                   `json:"nodes"`
		CryptoTransferID string                     `json:"cryptoTransferId"`
		Replies          map[string]json.RawMessage `json:"replies"`
		Expected         bool                       `json:"expected"`
		Asked            []string                   `json:"asked"`
		Body             map[string]any             `json:"body"`
	} `json:"switchReads"`
	Proposals []struct {
		Name     string          `json:"name"`
		ID       string          `json:"id"`
		Doc      json.RawMessage `json:"doc"`
		Expected map[string]any  `json:"expected"`
	} `json:"proposals"`
	Confirms []struct {
		Name       string                     `json:"name"`
		ProposalID string                     `json:"proposalId"`
		Proposal   json.RawMessage            `json:"proposal"`
		Streams    map[string]json.RawMessage `json:"streams"`
		Expected   struct {
			Tx    json.RawMessage `json:"tx"`
			Error *payRefusalVec  `json:"error"`
		} `json:"expected"`
	} `json:"confirms"`
}

func loadPayMBVectors(t *testing.T) payMBVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/pay-invoice-mb.json")
	if err != nil {
		t.Fatalf("reading testdata/pay-invoice-mb.json: %v (run copy-vectors.sh)", err)
	}
	var v payMBVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parsing testdata/pay-invoice-mb.json: %v", err)
	}
	return v
}

func TestPayInvoiceMBVectorCounts(t *testing.T) {
	v := loadPayMBVectors(t)
	got := []int{len(v.Approvals), len(v.SwitchReads), len(v.Proposals), len(v.Confirms)}
	if want := []int{15, 17, 8, 14}; !reflect.DeepEqual(got, want) {
		t.Fatalf("group counts %v, want %v", got, want)
	}
}

func TestPayInvoiceMBVectorApprovals(t *testing.T) {
	for _, c := range loadPayMBVectors(t).Approvals {
		var key *PayInvoiceKey
		if c.Key != nil {
			key = &PayInvoiceKey{Stake: c.Key.Stake, Hash: c.Key.Hash, Policy: c.Key.Policy}
		}
		o := PayInvoiceApprovalOptions{Tagged: c.Tagged, TenancyInvoice: c.TenancyInvoice}
		if c.TagFreeOn != nil {
			o.TagFreeOn = *c.TagFreeOn
		}
		sameRefusal(t, c.Name, PayInvoiceApprovalProblemWith(c.PayerDoc, key, c.Give, o), c.Expected)
	}
}

// switchNodes answers POST <node>/a/stream from a vector's replies.
type switchNodes struct {
	t       *testing.T
	mu      sync.Mutex
	replies map[string]json.RawMessage
	body    map[string]any
	asked   []string
}

func (s *switchNodes) RoundTrip(req *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(req.Body)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil || !reflect.DeepEqual(body, s.body) {
		s.t.Errorf("request body %s, want %v", raw, s.body)
	}
	s.mu.Lock()
	s.asked = append(s.asked, req.URL.String())
	s.mu.Unlock()
	reply := s.replies[req.URL.Scheme+"://"+req.URL.Host]
	var down string
	if reply == nil || json.Unmarshal(reply, &down) == nil {
		return nil, errors.New("ECONNREFUSED")
	}
	var r struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal(reply, &r); err != nil {
		s.t.Fatalf("reply %s: %v", reply, err)
	}
	return &http.Response{StatusCode: r.Status, Body: io.NopCloser(strings.NewReader(r.Body)), Header: http.Header{}, Request: req}, nil
}

func TestPayInvoiceMBVectorSwitchReads(t *testing.T) {
	for _, c := range loadPayMBVectors(t).SwitchReads {
		nodes := &switchNodes{t: t, replies: c.Replies, body: c.Body}
		ClearTagFreeSwitchCache()
		got := ReadTagFreeFeesOnFromNodes(context.Background(), &http.Client{Transport: nodes}, c.Nodes, c.CryptoTransferID, true)
		ClearTagFreeSwitchCache()
		if got != c.Expected {
			t.Errorf("%s: got %v, want %v", c.Name, got, c.Expected)
		}
		asked := append([]string{}, nodes.asked...)
		sort.Strings(asked)
		if want := append([]string{}, c.Asked...); !reflect.DeepEqual(asked, want) && (len(asked) > 0 || len(want) > 0) {
			t.Errorf("%s: asked %v, want %v", c.Name, asked, want)
		}
	}
}

func TestPayInvoiceMBSwitchReadsAreCachedUnlessFresh(t *testing.T) {
	v := loadPayMBVectors(t)
	var on = v.SwitchReads[0]
	if on.Name != "all-four-on" {
		t.Fatalf("first switch read is %s", on.Name)
	}
	nodes := &switchNodes{t: t, replies: on.Replies, body: on.Body}
	httpc := &http.Client{Transport: nodes}
	clock := time.Unix(1000, 0)
	oldNow := tagFreeSwitchNow
	tagFreeSwitchNow = func() time.Time { return clock }
	ClearTagFreeSwitchCache()
	t.Cleanup(func() { tagFreeSwitchNow = oldNow; ClearTagFreeSwitchCache() })
	read := func(fresh bool) bool {
		return ReadTagFreeFeesOnFromNodes(context.Background(), httpc, on.Nodes, on.CryptoTransferID, fresh)
	}
	if !read(false) || !read(false) || len(nodes.asked) != 4 {
		t.Fatalf("the second read is the cached answer: asked %d", len(nodes.asked))
	}
	if !read(true) || len(nodes.asked) != 8 {
		t.Fatalf("fresh asks the nodes again: asked %d", len(nodes.asked))
	}
	clock = clock.Add(TagFreeSwitchCacheTTL + time.Second)
	if !read(false) || len(nodes.asked) != 12 {
		t.Fatalf("an expired answer is read again: asked %d", len(nodes.asked))
	}
	// No node answered: OFF, cached 30 s only.
	down := &switchNodes{t: t, replies: map[string]json.RawMessage{}, body: on.Body}
	readDown := func() bool {
		return ReadTagFreeFeesOnFromNodes(context.Background(), &http.Client{Transport: down}, []string{"https://d1.test"}, on.CryptoTransferID, false)
	}
	if readDown() || readDown() || len(down.asked) != 1 {
		t.Fatalf("a failed read is cached: asked %d", len(down.asked))
	}
	clock = clock.Add(TagFreeSwitchFailedCacheTTL + time.Second)
	if readDown() || len(down.asked) != 2 {
		t.Fatalf("a failed read is cached 30 s only: asked %d", len(down.asked))
	}
}

func TestPayInvoiceMBVectorProposals(t *testing.T) {
	for _, c := range loadPayMBVectors(t).Proposals {
		rec := newRecorder(map[string]string{"/console/stream/" + c.ID: string(c.Doc)})
		p, err := vectorClient(t, rec).GetTransferProposal(context.Background(), c.ID)
		if err != nil || p == nil {
			t.Fatalf("%s: %v %v", c.Name, p, err)
		}
		got := map[string]any{"entry": nil, "recipient": nil, "invoice": nil, "tenantFee": nil}
		if p.Entry != "" {
			got["entry"] = p.Entry
		}
		if r := p.Recipient; r != nil {
			rm := map[string]any{"stream": r.Stream}
			if r.Wallet != "" {
				rm["wallet"] = r.Wallet
			}
			if r.ToAddress != "" {
				rm["toAddress"] = r.ToAddress
			}
			got["recipient"] = rm
		}
		if p.Invoice != nil {
			got["invoice"] = map[string]any{"id": p.Invoice.ID, "wallet": p.Invoice.Wallet}
		}
		if p.TenantFee != nil {
			got["tenantFee"] = p.TenantFee
		}
		if !reflect.DeepEqual(got, c.Expected) {
			t.Errorf("%s: got %v, want %v", c.Name, got, c.Expected)
		}
	}
}

func TestPayInvoiceMBVectorConfirms(t *testing.T) {
	v := loadPayMBVectors(t)
	ctx := v.Context
	for _, c := range v.Confirms {
		t.Run(c.Name, func(t *testing.T) {
			rec := newRecorder(nil)
			client, err := New(Options{
				Identity:         ctx.Identity,
				PrivateKey:       ctx.PrivateKey,
				Nodes:            []string{vecGateway},
				LedgerNodes:      []string{"https://l1.test", "https://l2.test"},
				NodeReadQuorum:   2,
				TransferContract: ctx.CryptoTransfer,
				Namespace:        ctx.Namespace,
			})
			if err != nil {
				t.Fatal(err)
			}
			client.Transport.HTTP = &http.Client{Transport: rec}
			_, onWire, err := OnWirePublicKey(client.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			rec.responses["/console/stream/"+c.ProposalID] = string(c.Proposal)
			rec.responses["/console/stream/"+ctx.Identity+"%3Astream"] = `{"authorities":[{"public":"` + onWire + `","type":"secp256k1","stake":100}]}`
			rec.responses["/console/stream/"+ctx.Identity] = `{"restrictions":{}}`

			// The agreed invoice reads: a document, "unreadable", or not found.
			old := readStreamsFromNodes
			t.Cleanup(func() { readStreamsFromNodes = old })
			readStreamsFromNodes = func(_ context.Context, _ *http.Client, _ []string, ids []string, _ int, _ time.Duration) (map[string]NodeReadResult, error) {
				out := map[string]NodeReadResult{}
				for _, id := range ids {
					raw, ok := c.Streams[id]
					var doc map[string]any
					switch {
					case !ok:
						out[id] = NodeReadResult{OK: true}
					case string(raw) == `"unreadable"`:
						out[id] = NodeReadResult{Reason: "no quorum of nodes answered"}
					default:
						if err := json.Unmarshal(raw, &doc); err != nil {
							t.Fatal(err)
						}
						out[id] = NodeReadResult{OK: true, Doc: doc}
					}
				}
				return out, nil
			}

			_, err = client.ConfirmTransfer(context.Background(), c.ProposalID)
			var posted []captured
			for _, r := range rec.requests {
				if r.Verb == http.MethodPost {
					posted = append(posted, r)
				}
			}
			if want := c.Expected.Error; want != nil {
				var e *Error
				if !errors.As(err, &e) || string(e.Code) != want.Code || e.Message != want.Message {
					t.Fatalf("got %v, want %s %q", err, want.Code, want.Message)
				}
				if len(posted) != 0 {
					t.Fatal("something was signed")
				}
				return
			}
			if err != nil || len(posted) != 1 {
				t.Fatalf("err %v, posted %d", err, len(posted))
			}
			var envelope struct {
				Tx map[string]json.RawMessage `json:"$tx"`
			}
			if err := json.Unmarshal([]byte(posted[0].Body), &envelope); err != nil {
				t.Fatal(err)
			}
			if _, ok := envelope.Tx["$expire"]; !ok {
				t.Fatal("no $expire")
			}
			delete(envelope.Tx, "$expire")
			var gotTx, wantTx map[string]any
			rawTx, _ := json.Marshal(envelope.Tx)
			json.Unmarshal(rawTx, &gotTx)
			json.Unmarshal(c.Expected.Tx, &wantTx)
			if !reflect.DeepEqual(gotTx, wantTx) {
				t.Fatalf("tx\n got %s\nwant %s", rawTx, c.Expected.Tx)
			}
			// Key order is the signed bytes' order: $o names the outputs in the reference's order.
			var wantFields map[string]json.RawMessage
			json.Unmarshal(c.Expected.Tx, &wantFields)
			if got, want := jsonKeys(t, string(envelope.Tx["$o"])), jsonKeys(t, string(wantFields["$o"])); !reflect.DeepEqual(got, want) {
				t.Fatalf("$o order %v, want %v", got, want)
			}
		})
	}
}
