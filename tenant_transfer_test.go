package varnir

// TransferOnLedger with LedgerTransferOptions.Tenant, end to end against
// stubbed ledger nodes and a stubbed gateway: the node reads, the refusals
// before anything is signed, the single sender signature, the entry node, and
// the rule that no gateway is contacted on the read path unless asked.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	tenantMasterID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tenantParentID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	tenantPayee    = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	tenantXferID   = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

// ledgerNode is one stubbed Activeledger node: it answers POST /a/stream from
// docs (id -> state document; "<id>:stream" metas are made up) and records
// every transaction POSTed to "/".
type ledgerNode struct {
	srv *httptest.Server

	mu      sync.Mutex
	docs    map[string]map[string]any
	reads   int
	userAg  []string
	posted  []string
	answers []string // replies to POST /, in order; the last repeats
}

func newLedgerNode(t *testing.T, docs map[string]map[string]any) *ledgerNode {
	t.Helper()
	n := &ledgerNode{docs: docs}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		n.mu.Lock()
		defer n.mu.Unlock()
		if r.Method == http.MethodPost && r.URL.Path == "/a/stream" {
			n.reads++
			n.userAg = append(n.userAg, r.Header.Get("User-Agent"))
			var req struct {
				Streams []string `json:"$streams"`
			}
			json.Unmarshal(raw, &req)
			reply := []any{}
			for _, id := range req.Streams {
				bare := strings.TrimSuffix(id, ":stream")
				doc, ok := n.docs[bare]
				if !ok {
					continue
				}
				if id == bare {
					reply = append(reply, doc)
				} else {
					reply = append(reply, map[string]any{"_id": id, "_rev": "1-meta", "umid": strings.Repeat("u", 64)})
				}
			}
			json.NewEncoder(w).Encode(reply)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/" {
			n.posted = append(n.posted, string(raw))
			reply := `{"$umid":"` + strings.Repeat("e", 64) + `","$summary":{"commit":1},"$streams":{"new":[],"updated":[]}}`
			if len(n.answers) > 0 {
				i := len(n.posted) - 1
				if i >= len(n.answers) {
					i = len(n.answers) - 1
				}
				reply = n.answers[i]
			}
			w.Write([]byte(reply))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(n.srv.Close)
	return n
}

func (n *ledgerNode) postedCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.posted)
}

// stubGateway counts console stream reads (the gateway fallback) and 404s the
// rest, so the best-effort order-book check proceeds.
type stubGateway struct {
	srv *httptest.Server

	mu          sync.Mutex
	streamReads []string
	docs        map[string]map[string]any
	// post, when set, answers a transaction POSTed to "/" (else 404).
	post  func(body string) string
	posts []string
	// book, when set, answers GET /book/orders (else 404).
	book string
}

func newStubGateway(t *testing.T, docs map[string]map[string]any) *stubGateway {
	t.Helper()
	g := &stubGateway{docs: docs}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/console/stream/") {
			id := strings.TrimPrefix(r.URL.Path, "/console/stream/")
			g.mu.Lock()
			g.streamReads = append(g.streamReads, id)
			doc, ok := g.docs[id]
			g.mu.Unlock()
			if ok {
				json.NewEncoder(w).Encode(doc)
				return
			}
			w.Write([]byte(`{"notFound":true}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/book/orders" && g.book != "" {
			w.Write([]byte(g.book))
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/" {
			raw, _ := io.ReadAll(r.Body)
			g.mu.Lock()
			post := g.post
			g.posts = append(g.posts, string(raw))
			g.mu.Unlock()
			if post != nil {
				w.Write([]byte(post(string(raw))))
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *stubGateway) reads() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.streamReads)
}

type tenantHarness struct {
	client  *Client
	nodes   []*ledgerNode
	gateway *stubGateway
	master  map[string]any
	sender  map[string]any
}

// newTenantHarness builds a client whose identity is a member of a tenant with
// the given master fields. nodeDocs is called per node so a test can make one
// node lie.
func newTenantHarness(t *testing.T, masterExtra map[string]any, opts func(*Options), nodeDocs func(i int, docs map[string]map[string]any)) *tenantHarness {
	t.Helper()
	pair, err := GenerateKey(Secp256k1)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := ComputeIdentity(pair.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	master := map[string]any{
		"_id": tenantMasterID, "_rev": "5-0", "kind": "varnir.tenant", "tenantId": tenantMasterID, "suspended": false,
		"signing":   map[string]any{"mode": "membership", "leaseMs": 2592000000.0},
		"feeConfig": map[string]any{"version": 2.0, "shards": 4.0, "rates": map[string]any{"transfer": map[string]any{"bps": 100.0, "flat": "5"}}},
	}
	for k, v := range masterExtra {
		master[k] = v
	}
	now := time.Now().UnixMilli()
	sender := map[string]any{
		"_id": identity, "_rev": "9-0",
		"tm": map[string]any{"h": tenantMemberHash(master, identity), "issued": float64(now - 1000), "expires": float64(now + 86_400_000)},
	}
	h := &tenantHarness{master: master, sender: sender}
	h.gateway = newStubGateway(t, map[string]map[string]any{tenantMasterID: master})
	var urls []string
	for i := 0; i < 4; i++ {
		docs := map[string]map[string]any{tenantMasterID: master, identity: sender}
		if parent, ok := masterExtra["__parent"]; ok {
			docs[tenantParentID] = parent.(map[string]any)
		}
		if nodeDocs != nil {
			nodeDocs(i, docs)
		}
		n := newLedgerNode(t, docs)
		h.nodes = append(h.nodes, n)
		urls = append(urls, n.srv.URL)
	}
	o := Options{
		Identity: identity, PrivateKey: pair.PrivateKey, Nodes: []string{h.gateway.srv.URL},
		TransferContract: tenantXferID, LedgerNodes: urls, NodeReadQuorum: 2, NodeReadTimeout: 500 * time.Millisecond,
	}
	if opts != nil {
		opts(&o)
	}
	h.client, err = New(o)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *tenantHarness) totalPosts() int {
	n := 0
	for _, node := range h.nodes {
		n += node.postedCount()
	}
	return n
}

func codeOf(t *testing.T, err error) ErrorCode {
	t.Helper()
	ve, ok := err.(*Error)
	if !ok {
		t.Fatalf("want a *varnir.Error, got %T %v", err, err)
	}
	return ve.Code
}

func TestTenantTaggedTransferHappyPath(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	res, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: tenantMasterID}})
	if err != nil {
		t.Fatalf("TransferOnLedger: %v", err)
	}
	if !res.Settled || res.UMID == "" {
		t.Fatalf("result = %+v", res)
	}
	// 0.0001 ETH = 100000000000000 wei; fee = 1% + 5.
	if res.Tenant == nil || res.Tenant.Quote.Fee != "1000000000005" || res.Tenant.Quote.Total != "101000000000005" {
		t.Fatalf("tenant = %+v", res.Tenant)
	}

	// Entered at the tenant's rendezvous node, and only there.
	urls := make([]string, len(h.nodes))
	for i, n := range h.nodes {
		urls[i] = n.srv.URL
	}
	entry := EntryNodeOrder(urls, tenantMasterID)[0]
	for _, n := range h.nodes {
		want := 0
		if n.srv.URL == entry {
			want = 1
		}
		if got := n.postedCount(); got != want {
			t.Errorf("node %s received %d transactions, want %d (entry node is %s)", n.srv.URL, got, want, entry)
		}
	}

	// One signature, the sender's own, over exactly the bytes sent.
	var sent string
	for _, n := range h.nodes {
		if len(n.posted) > 0 {
			sent = n.posted[0]
		}
	}
	var env struct {
		Sigs map[string]string `json:"$sigs"`
		Tx   json.RawMessage   `json:"$tx"`
	}
	if err := json.Unmarshal([]byte(sent), &env); err != nil {
		t.Fatal(err)
	}
	if len(env.Sigs) != 1 || env.Sigs[h.client.Identity] == "" {
		t.Fatalf("$sigs = %v, want exactly the sender's identity", env.Sigs)
	}
	tx := orderedFromJSON(t, env.Tx)
	if !VerifyPayload(tx, env.Sigs[h.client.Identity], h.client.PublicKey) {
		t.Fatal("the sender signature does not verify over the $tx that was sent")
	}
	if !strings.Contains(string(env.Tx), `"tenant":{"id":"`+tenantMasterID+`","version":2,"maxFee":"1000000000005"}`) {
		t.Fatalf("tag missing from %s", env.Tx)
	}

	// Every node was asked for the tenant and the identity, none via a gateway.
	for i, n := range h.nodes {
		if n.reads != 1 {
			t.Errorf("node %d read %d times, want 1", i, n.reads)
		}
		for _, ua := range n.userAg {
			if ua == "" || strings.HasPrefix(ua, "Go-http-client") {
				t.Errorf("node %d saw User-Agent %q: Cloudflare refuses a default agent", i, ua)
			}
		}
	}
	if h.gateway.reads() != 0 {
		t.Errorf("the gateway was read %d times on the happy path, want 0", h.gateway.reads())
	}
}

func TestTenantTaggedSubTenantReadsParentAndEntersAtParent(t *testing.T) {
	parent := map[string]any{
		"_id": tenantParentID, "_rev": "3-0", "kind": "varnir.tenant", "tenantId": tenantParentID, "suspended": false,
		"feeConfig": map[string]any{"version": 7.0, "shards": 2.0, "rates": map[string]any{"transfer": map[string]any{"bps": 50.0, "flat": "0"}}},
	}
	// The sub's own tenant id is tenantMasterID; the member's hash names the parent too.
	h := newTenantHarness(t, map[string]any{"parentId": tenantParentID, "__parent": parent,
		"feeConfig": map[string]any{"version": 2.0, "shards": 4.0, "rates": map[string]any{"transfer": map[string]any{"bps": 50.0, "flat": "0"}}, "terms": map[string]any{"baseAdjustBps": 0.0}},
	}, nil, nil)
	// Rebuild the member record now that the master has a parent.
	for _, n := range h.nodes {
		n.docs[h.client.Identity]["tm"] = map[string]any{"h": tenantMemberHash(h.master, h.client.Identity), "issued": float64(time.Now().UnixMilli() - 1000), "expires": float64(time.Now().UnixMilli() + 86_400_000)}
	}
	delete(h.master, "__parent")

	res, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: tenantMasterID}})
	if err != nil {
		t.Fatalf("TransferOnLedger: %v", err)
	}
	if res.Tenant.Quote.Base == "" || res.Tenant.Quote.Overlay == "" {
		t.Fatalf("a sub-tenant quote carries base and overlay: %+v", res.Tenant.Quote)
	}
	urls := make([]string, len(h.nodes))
	for i, n := range h.nodes {
		urls[i] = n.srv.URL
	}
	// The label is the PARENT, not the sub-tenant.
	entry := EntryNodeOrder(urls, tenantParentID)[0]
	for _, n := range h.nodes {
		if (n.srv.URL == entry) != (n.postedCount() == 1) {
			t.Errorf("node %s posted %d, entry node is %s", n.srv.URL, n.postedCount(), entry)
		}
	}
}

func TestTenantReadFailureIsNotAMembershipVerdictAndSendsNothing(t *testing.T) {
	// 2-2 split on the tenant master: no quorum.
	h := newTenantHarness(t, nil, nil, func(i int, docs map[string]map[string]any) {
		if i >= 2 {
			stale := map[string]any{}
			for k, v := range docs[tenantMasterID] {
				stale[k] = v
			}
			stale["_rev"] = "4-stale"
			docs[tenantMasterID] = stale
		}
	})
	_, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: tenantMasterID}})
	if code := codeOf(t, err); code != ErrTenantReadFailed {
		t.Fatalf("code = %s, want TENANT_READ_FAILED (%v)", code, err)
	}
	if !strings.HasPrefix(err.(*Error).Message, "Could not read the tenant master "+tenantMasterID+" from the ledger nodes (") {
		t.Errorf("message = %s", err.(*Error).Message)
	}
	if !err.(*Error).Retryable {
		t.Error("a failed read is retryable")
	}
	if h.totalPosts() != 0 {
		t.Fatal("something was sent after a failed read")
	}
	// Regression: the gateway fallback is OFF by default - nothing was read there.
	if h.gateway.reads() != 0 {
		t.Fatalf("the gateway was read %d times with nodeReadGatewayFallback off", h.gateway.reads())
	}
}

func TestTenantReadOwnStreamFailureWords(t *testing.T) {
	h := newTenantHarness(t, nil, nil, func(i int, docs map[string]map[string]any) {
		for id := range docs {
			if id != tenantMasterID {
				delete(docs, id) // no node holds the identity stream
			}
		}
	})
	_, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: tenantMasterID}})
	if code := codeOf(t, err); code != ErrTenantReadFailed {
		t.Fatalf("code = %s, want TENANT_READ_FAILED (%v)", code, err)
	}
	if !strings.Contains(err.Error(), "Could not read this identity's own stream ("+h.client.Identity+") from the ledger nodes") ||
		!strings.Contains(err.Error(), "so its membership is unknown. Retry shortly.") {
		t.Errorf("message = %s", err.Error())
	}
}

func TestTenantGatewayFallbackOnlyWhenAskedFor(t *testing.T) {
	// Every node returns a different revision of the master: no quorum, so
	// only the opt-in fallback can finish the read.
	split := func(i int, docs map[string]map[string]any) {
		forked := map[string]any{}
		for k, v := range docs[tenantMasterID] {
			forked[k] = v
		}
		forked["_rev"] = "5-fork" + string(rune('a'+i))
		docs[tenantMasterID] = forked
	}
	h := newTenantHarness(t, nil, func(o *Options) { o.NodeReadGatewayFallback = true }, split)
	if _, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: tenantMasterID}}); err != nil {
		t.Fatalf("with the fallback on: %v", err)
	}
	if h.gateway.reads() != 1 {
		t.Errorf("gateway reads = %d, want 1 (just the master)", h.gateway.reads())
	}

	off := newTenantHarness(t, nil, nil, split)
	_, err := off.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: tenantMasterID}})
	if code := codeOf(t, err); code != ErrTenantReadFailed {
		t.Fatalf("fallback off: code = %s, want TENANT_READ_FAILED", code)
	}
}

func TestTenantRefusalsHappenBeforeAnythingIsSent(t *testing.T) {
	now := float64(time.Now().UnixMilli())
	for name, tc := range map[string]struct {
		master map[string]any
		mutate func(h *tenantHarness)
		want   ErrorCode
	}{
		"live tenant":  {map[string]any{"signing": map[string]any{"mode": "live"}}, nil, ErrTenantNeedsGateway},
		"no signing":   {map[string]any{"signing": nil}, nil, ErrTenantNeedsGateway},
		"suspended":    {map[string]any{"suspended": true}, nil, ErrContractRejected},
		"not a member": {nil, func(h *tenantHarness) { delete(h.nodes[0].docs[h.client.Identity], "tm") }, ErrTenantNotMember},
		"revoked":      {map[string]any{"revokedBefore": now + 10_000}, nil, ErrTenantNotMember},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTenantHarness(t, tc.master, nil, nil)
			if tc.mutate != nil {
				tc.mutate(h)
				// Make every node agree on the mutated identity stream.
				for _, n := range h.nodes[1:] {
					n.docs[h.client.Identity] = h.nodes[0].docs[h.client.Identity]
				}
			}
			_, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: tenantMasterID}})
			if code := codeOf(t, err); code != tc.want {
				t.Fatalf("code = %s (%v), want %s", code, err, tc.want)
			}
			if h.totalPosts() != 0 {
				t.Fatal("a refused transfer was sent")
			}
		})
	}
}

// No membership lease (2026-11-30): a record past expires is still a member,
// so the tagged transfer is built and sent, as the ledger accepts it.
func TestTenantMemberPastExpiresIsStillAMember(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	setTM(h, "expires", float64(time.Now().UnixMilli()-86_400_000))
	for _, n := range h.nodes[1:] {
		n.docs[h.client.Identity] = h.nodes[0].docs[h.client.Identity]
	}
	if _, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: tenantMasterID}}); err != nil {
		t.Fatalf("a member past expires was refused: %v", err)
	}
	if h.totalPosts() == 0 {
		t.Fatal("nothing was sent")
	}
}

func setTM(h *tenantHarness, key string, v float64) {
	tm := map[string]any{}
	for k, val := range h.nodes[0].docs[h.client.Identity]["tm"].(map[string]any) {
		tm[k] = val
	}
	tm[key] = v
	doc := map[string]any{}
	for k, val := range h.nodes[0].docs[h.client.Identity] {
		doc[k] = val
	}
	doc["tm"] = tm
	h.nodes[0].docs[h.client.Identity] = doc
}

func TestTenantOptionValidation(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	for name, id := range map[string]string{"short": "abc", "upper": strings.ToUpper(tenantMasterID), "empty": ""} {
		_, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: id}})
		if code := codeOf(t, err); code != ErrValidation {
			t.Errorf("%s: code = %s, want VALIDATION", name, code)
		}
	}
	if h.totalPosts() != 0 || h.nodes[0].reads != 0 {
		t.Error("a bad tenant id reached the network")
	}

	// No ledger nodes configured: refused, naming the option.
	bare := newTenantHarness(t, nil, func(o *Options) { o.LedgerNodes = nil }, nil)
	_, err := bare.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: tenantMasterID}})
	if code := codeOf(t, err); code != ErrValidation || !strings.Contains(err.Error(), "LedgerNodes") {
		t.Errorf("no ledger nodes: %v", err)
	}
}

func TestNodeReadQuorumBelowOneIsRefusedAtConstruction(t *testing.T) {
	pair, _ := GenerateKey(Secp256k1)
	identity, _ := ComputeIdentity(pair.PublicKey)
	for _, q := range []int{-1, -3} {
		_, err := New(Options{Identity: identity, PrivateKey: pair.PrivateKey, Nodes: []string{"http://x"}, NodeReadQuorum: q})
		if code := codeOf(t, err); code != ErrValidation {
			t.Errorf("quorum %d: code = %s, want VALIDATION", q, code)
		}
	}
	c, err := New(Options{Identity: identity, PrivateKey: pair.PrivateKey, Nodes: []string{"http://x"}})
	if err != nil || c.NodeReadQuorum != 1 {
		t.Fatalf("default quorum = %v (%v), want 1", c, err)
	}
}

func TestPlainTransferOnLedgerIsUnchangedWithoutATenant(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	// No Tenant: goes down the gateway path, so the stub gateway (which only
	// serves /console/stream) refuses it and no ledger node is contacted.
	_, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
	if err == nil {
		t.Fatal("expected the stub gateway to fail the untagged transfer")
	}
	// Tag-free fees (B7): it reads this identity's own stream once (a member
	// would be tagged); the record names no tenancy (no tm.m), so nothing is
	// sent to the ledger nodes.
	if h.totalPosts() != 0 || h.nodes[0].reads != 1 {
		t.Errorf("an untagged transfer of a non-member: %d posts, %d reads; want 0 and 1", h.totalPosts(), h.nodes[0].reads)
	}
}
