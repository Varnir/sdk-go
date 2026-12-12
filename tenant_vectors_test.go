package varnir

// Cross-language conformance for tenant-tagged transfers and quorum node
// reads: this SDK must produce the same bytes and the same outcomes as the
// TypeScript reference (chain-client tenant-tag.ts and node-read.ts).
//
// testdata/tenant-tag.json is generated FROM @varnir/chain-client by
// generate-tenant-tag.ts and copied in by
// copy-vectors.sh. Spec: the tenant-tag and node-reads port spec.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

type tenantNodeReadCase struct {
	Name    string `json:"name"`
	Quorum  int    `json:"quorum"`
	IDs     []string
	Answers []failoverAnswer `json:"answers"`

	Expected struct {
		RequestBody json.RawMessage `json:"requestBody"`
		Requests    []struct {
			Node int             `json:"node"`
			Body json.RawMessage `json:"body"`
		} `json:"requests"`
		Result map[string]struct {
			OK  bool            `json:"ok"`
			Doc json.RawMessage `json:"doc"`
		} `json:"result"`
	} `json:"expected"`
}

type tenantBuildCase struct {
	Name     string          `json:"name"`
	Input    json.RawMessage `json:"input"`
	Expected struct {
		Tx          json.RawMessage `json:"tx"`
		CanonicalTx string          `json:"canonicalTx"`
		ShardID     string          `json:"shardId"`
		Quote       map[string]string
		EntryLabel  string `json:"entryLabel"`
		Error       string `json:"error"`
	} `json:"expected"`
}

type tenantVectors struct {
	NodeReads []json.RawMessage `json:"nodeReads"`
	Builds    []json.RawMessage `json:"builds"`
}

func loadTenantVectors(t *testing.T) tenantVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/tenant-tag.json")
	if err != nil {
		t.Fatalf("reading testdata/tenant-tag.json: %v (run copy-vectors.sh)", err)
	}
	var v tenantVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parsing testdata/tenant-tag.json: %v", err)
	}
	return v
}

// orderedFromJSON decodes a JSON object into an *al.Object that keeps the
// order the keys were written in (encoding/json into a map would sort them,
// and key order is part of the signed bytes).
func orderedFromJSON(t *testing.T, raw []byte) *al.Object {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	v := decodeOrderedJSON(t, dec)
	obj, ok := v.(*al.Object)
	if !ok {
		t.Fatalf("expected a JSON object, got %T", v)
	}
	return obj
}

func decodeOrderedJSON(t *testing.T, dec *json.Decoder) any {
	t.Helper()
	tok, err := dec.Token()
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	switch d := tok.(type) {
	case json.Delim:
		if d == '{' {
			obj := al.NewObject()
			for dec.More() {
				k, _ := dec.Token()
				obj.Set(k.(string), decodeOrderedJSON(t, dec))
			}
			dec.Token()
			return obj
		}
		items := []al.Value{}
		for dec.More() {
			items = append(items, decodeOrderedJSON(t, dec))
		}
		dec.Token()
		return items
	case json.Number:
		f, _ := d.Float64()
		return f
	default:
		return tok
	}
}

func buildInputFromVector(t *testing.T, raw json.RawMessage) MembershipTransferInput {
	t.Helper()
	var in struct {
		CryptoTransferID string         `json:"cryptoTransferId"`
		Namespace        string         `json:"namespace"`
		From             string         `json:"from"`
		To               string         `json:"to"`
		Network          string         `json:"network"`
		Token            string         `json:"token"`
		Amount           string         `json:"amount"`
		TenantID         string         `json:"tenantId"`
		Expire           int64          `json:"expire"`
		Now              int64          `json:"now"`
		Master           map[string]any `json:"master"`
		Parent           map[string]any `json:"parent"`
		SenderState      map[string]any `json:"senderState"`
		OwnerExtra       json.RawMessage
		ToExtra          json.RawMessage
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatalf("input: %v", err)
	}
	var extras struct {
		OwnerExtra json.RawMessage `json:"ownerExtra"`
		ToExtra    json.RawMessage `json:"toExtra"`
	}
	json.Unmarshal(raw, &extras)
	out := MembershipTransferInput{
		CryptoTransferID: in.CryptoTransferID, Namespace: in.Namespace, From: in.From, To: in.To,
		Network: in.Network, Token: in.Token, Amount: in.Amount, TenantID: in.TenantID,
		Master: in.Master, Parent: in.Parent, SenderState: in.SenderState, Expire: in.Expire, Now: in.Now,
	}
	if len(extras.OwnerExtra) > 0 {
		out.OwnerExtra = orderedFromJSON(t, extras.OwnerExtra)
	}
	if len(extras.ToExtra) > 0 {
		out.ToExtra = orderedFromJSON(t, extras.ToExtra)
	}
	return out
}

func TestTenantBuildsMatchTypeScript(t *testing.T) {
	vectors := loadTenantVectors(t)
	buildsRun := 0
	defer func() {
		if buildsRun != 28 {
			t.Errorf("drove %d build cases, want 28", buildsRun)
		}
	}()
	if len(vectors.Builds) != 28 {
		t.Fatalf("loaded %d build cases, want exactly 28 - a conformance suite that checks a different number than the vectors hold is worse than none", len(vectors.Builds))
	}
	for _, rawCase := range vectors.Builds {
		buildsRun++
		var c tenantBuildCase
		if err := json.Unmarshal(rawCase, &c); err != nil {
			t.Fatalf("case: %v", err)
		}
		t.Run(c.Name, func(t *testing.T) {
			var expectedQuote struct {
				Quote map[string]string `json:"quote"`
			}
			var whole struct {
				Expected json.RawMessage `json:"expected"`
			}
			json.Unmarshal(rawCase, &whole)
			json.Unmarshal(whole.Expected, &expectedQuote)

			built, err := BuildMembershipTransfer(buildInputFromVector(t, c.Input))
			if c.Expected.Error != "" {
				ve, ok := err.(*Error)
				if !ok {
					t.Fatalf("want error %s, got %v (built %v)", c.Expected.Error, err, built)
				}
				if string(ve.Code) != c.Expected.Error {
					t.Fatalf("code = %s (%s), want %s", ve.Code, ve.Message, c.Expected.Error)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			// Byte-for-byte, in insertion order: this is what gets signed.
			got, err := al.CanonicalJSON(built.Tx)
			if err != nil {
				t.Fatal(err)
			}
			var want bytes.Buffer
			if err := json.Compact(&want, c.Expected.Tx); err != nil {
				t.Fatal(err)
			}
			if got != want.String() {
				t.Fatalf("tx bytes differ\n got: %s\nwant: %s", got, want.String())
			}

			// And the sorted-key canonical form the vectors also pin.
			var decoded any
			json.Unmarshal([]byte(got), &decoded)
			sorted, err := CanonicalJSONSorted(decoded)
			if err != nil {
				t.Fatal(err)
			}
			if sorted != c.Expected.CanonicalTx {
				t.Fatalf("canonicalTx differs\n got: %s\nwant: %s", sorted, c.Expected.CanonicalTx)
			}

			if built.ShardID != c.Expected.ShardID {
				t.Errorf("shardId = %s, want %s", built.ShardID, c.Expected.ShardID)
			}
			if built.EntryLabel != c.Expected.EntryLabel {
				t.Errorf("entryLabel = %s, want %s", built.EntryLabel, c.Expected.EntryLabel)
			}
			q := expectedQuote.Quote
			if built.Quote.Fee != q["fee"] || built.Quote.Total != q["total"] || built.Quote.Base != q["base"] || built.Quote.Overlay != q["overlay"] {
				t.Errorf("quote = %+v, want %v", built.Quote, q)
			}
		})
	}
}

// nodeServerFor serves one scripted node answer to POST /a/stream, recording
// the body the node was sent and the User-Agent it came with.
func nodeReadServer(t *testing.T, a failoverAnswer, node int, rec *askLog, bodies chan<- string, agents chan<- string) string {
	t.Helper()
	switch a.Kind {
	case "transport":
		// Accepts the connection and drops it. The attempt is logged with no
		// body (it is never read).
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				rec.add(node, "")
				conn.Close()
			}
		}()
		t.Cleanup(func() { ln.Close() })
		return "http://" + ln.Addr().String()
	case "timeout":
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The body is read first: the server only notices the client
			// hanging up once it has been consumed.
			raw, _ := io.ReadAll(r.Body)
			rec.add(node, string(raw))
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	status := http.StatusOK
	if a.Status != nil {
		status = *a.Status
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/a/stream" {
			t.Errorf("node read went to %s %s, want POST /a/stream", r.Method, r.URL.Path)
		}
		rec.add(node, string(raw))
		bodies <- string(raw)
		agents <- r.Header.Get("User-Agent")
		w.WriteHeader(status)
		if a.Kind == "raw" {
			// The response text byte for byte: key order, 1.0, 1e0, 1e999.
			w.Write([]byte(*a.Text))
			return
		}
		w.Write(a.Body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// askLog records every request a scripted node received, in arrival order.
type askLog struct {
	mu   sync.Mutex
	rows []askRow
}

type askRow struct {
	node int
	body string
}

func (l *askLog) add(node int, body string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rows = append(l.rows, askRow{node, body})
}

func TestNodeReadsMatchTypeScript(t *testing.T) {
	vectors := loadTenantVectors(t)
	readsRun, singleRun := 0, 0
	defer func() {
		if readsRun != 69 {
			t.Errorf("drove %d node-read cases, want 69", readsRun)
		}
		if singleRun != 20 {
			t.Errorf("drove %d single-node (quorum 1) cases, want 20", singleRun)
		}
	}()
	if len(vectors.NodeReads) != 69 {
		t.Fatalf("loaded %d node-read cases, want exactly 69", len(vectors.NodeReads))
	}
	for _, rawCase := range vectors.NodeReads {
		readsRun++
		var c tenantNodeReadCase
		if err := json.Unmarshal(rawCase, &c); err != nil {
			t.Fatalf("case: %v", err)
		}
		if c.Quorum == 1 {
			singleRun++
		}
		var ids struct {
			IDs []string `json:"ids"`
		}
		json.Unmarshal(rawCase, &ids)
		t.Run(c.Name, func(t *testing.T) {
			bodies := make(chan string, 8)
			agents := make(chan string, 8)
			nodes := make([]string, len(c.Answers))
			rec := &askLog{}
			for i, a := range c.Answers {
				nodes[i] = nodeReadServer(t, a, i+1, rec, bodies, agents)
			}
			// The reference ran its timeout cases with 20 ms.
			got, err := ReadStreamsFromNodes(context.Background(), &http.Client{}, nodes, ids.IDs, c.Quorum, 100*time.Millisecond)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			close(bodies)
			close(agents)

			if c.Expected.Requests != nil {
				// Single-node cases: the exact ordered requests, and no node
				// that is not listed was asked.
				rec.mu.Lock()
				rows := append([]askRow(nil), rec.rows...)
				rec.mu.Unlock()
				for i, w := range c.Expected.Requests {
					if i >= len(rows) {
						break
					}
					if rows[i].node != w.Node || (rows[i].body != "" && rows[i].body != mustCompact(t, w.Body)) {
						t.Errorf("request %d = node %d %s, want node %d %s", i+1, rows[i].node, rows[i].body, w.Node, mustCompact(t, w.Body))
					}
				}
				if len(rows) != len(c.Expected.Requests) {
					t.Errorf("%d requests reached the nodes, want %d: %v", len(rows), len(c.Expected.Requests), rows)
				}
			}

			wantBody, _ := decodeAny(c.Expected.RequestBody)
			wantCanon, _ := CanonicalJSONSorted(wantBody)
			sawBody := false
			for b := range bodies {
				sawBody = true
				if c.Expected.Requests != nil {
					continue
				}
				gotBody, _ := decodeAny(json.RawMessage(b))
				gotCanon, _ := CanonicalJSONSorted(gotBody)
				if gotCanon != wantCanon {
					t.Errorf("request body = %s, want %s", b, c.Expected.RequestBody)
				}
				// The streams must be in the caller's order, each id then its :stream.
				if exact := mustCompact(t, c.Expected.RequestBody); b != exact {
					t.Errorf("request body bytes = %s, want %s", b, exact)
				}
			}
			for ua := range agents {
				if ua == "" || strings.HasPrefix(ua, "Go-http-client") {
					t.Errorf("User-Agent = %q: Cloudflare refuses a default agent (error 1010)", ua)
				}
			}
			answered := false
			for _, a := range c.Answers {
				if a.Kind == "body" || a.Kind == "raw" {
					answered = true
				}
			}
			if answered && !sawBody {
				t.Error("no node was asked")
			}

			if len(got) != len(c.Expected.Result) {
				t.Fatalf("got %d results, want %d", len(got), len(c.Expected.Result))
			}
			for id, want := range c.Expected.Result {
				r, ok := got[id]
				if !ok {
					t.Fatalf("no result for %s", id)
				}
				if r.OK != want.OK {
					t.Fatalf("%s: ok = %v (%s), want %v", id, r.OK, r.Reason, want.OK)
				}
				if !want.OK {
					continue
				}
				wantDoc, _ := decodeAny(want.Doc)
				if wantDoc == nil {
					if r.Doc != nil {
						t.Fatalf("%s: doc = %v, want agreed-absent (nil)", id, r.Doc)
					}
					continue
				}
				gotCanon, _ := CanonicalJSONSorted(r.Doc)
				wantCanon, _ := CanonicalJSONSorted(wantDoc)
				if gotCanon != wantCanon {
					t.Fatalf("%s: doc differs\n got: %s\nwant: %s", id, gotCanon, wantCanon)
				}
			}
		})
	}
}

func decodeAny(raw json.RawMessage) (any, error) {
	// parseNodeJSON, not encoding/json: the standard decoder folds a lone
	// surrogate in the expected document into U+FFFD.
	if len(raw) == 0 {
		return nil, nil
	}
	v, err := parseNodeJSON(raw)
	if err != nil {
		return nil, err
	}
	return numbersToFloat(v, 0)
}

func mustCompact(t *testing.T, raw []byte) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestNodeReadRefusesBadInput(t *testing.T) {
	for name, tc := range map[string]struct {
		quorum int
		ids    []string
	}{
		"negative quorum": {-3, []string{"aa"}},
		"suffix id":       {2, []string{"aa:stream"}},
		"volatile id":     {2, []string{"aa:volatile"}},
		"empty id":        {2, []string{""}},
	} {
		t.Run(name, func(t *testing.T) {
			var asked atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked.Add(1) }))
			defer srv.Close()
			_, err := ReadStreamsFromNodes(context.Background(), &http.Client{}, []string{srv.URL}, tc.ids, tc.quorum, time.Second)
			ve, ok := err.(*Error)
			if !ok || ve.Code != ErrValidation {
				t.Fatalf("err = %v, want VALIDATION", err)
			}
			if asked.Load() != 0 {
				t.Fatal("a node was asked despite the refusal")
			}
		})
	}
}

func TestCanonicalJSONSortedMatchesJSONStringify(t *testing.T) {
	var v any
	json.Unmarshal([]byte(`{"b":[1,{"z":null,"a":"x\"y \n"}],"a":1800000180000,"c":1.5,"d":true}`), &v)
	got, err := CanonicalJSONSorted(v)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"a\":1800000180000,\"b\":[1,{\"a\":\"x\\\"y \\n\",\"z\":null}],\"c\":1.5,\"d\":true}"
	if got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
	_ = fmt.Sprint
}
