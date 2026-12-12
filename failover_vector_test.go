package varnir

// Cross-language conformance for node failover: this SDK's SubmitDetailed
// must reach the same outcome as the TypeScript reference (sendToAnyNode)
// for a scripted sequence of node answers.
//
// testdata/failover.json is generated FROM @varnir/chain-client by
// generate-failover.ts, and copied in by
// copy-vectors.sh. Each case scripts a fake HTTP server per node: a
// "transport" answer closes the connection (a genuine transport failure),
// an "unreadable" answer returns non-JSON text, and a "body" answer returns
// the given JSON at the given HTTP status (default 200) - a node can answer
// with a non-2xx status AND a valid, parseable rejection body, and that must
// still be read as an ANSWER, not a transport failure, or a later node
// would be offered the identical, already-rejected bytes: the replay-crash
// hazard this flag exists to warn callers about.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"

	al "github.com/activeledger/SDK-Golang/v2"
)

type failoverAnswer struct {
	Kind   string          `json:"kind"`
	Body   json.RawMessage `json:"body"`
	Status *int            `json:"status"`
	Text   *string         `json:"text"`
}

type failoverCase struct {
	Name     string           `json:"name"`
	Answers  []failoverAnswer `json:"answers"`
	Expected map[string]any   `json:"expected"`
}

type failoverVectors struct {
	Cases []failoverCase `json:"cases"`
}

// transportFailureServer accepts and immediately closes the TCP connection,
// which is what a real dead node looks like at this level - unlike
// http://127.0.0.1:1, it works even in sandboxes that refuse a connection to
// an unbound port cleanly rather than with ECONNREFUSED.
func transportFailureServer(t *testing.T, calls *atomic.Int32) string {
	t.Helper()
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
			calls.Add(1)
			conn.Close()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return "http://" + ln.Addr().String()
}

func nodeServer(t *testing.T, a failoverAnswer, calls *atomic.Int32) string {
	t.Helper()
	switch a.Kind {
	case "transport":
		return transportFailureServer(t, calls)
	case "unreadable":
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, "<html>502</html>")
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	default: // "body"
		status := http.StatusOK
		if a.Status != nil {
			status = *a.Status
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(status)
			w.Write(a.Body)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
}

func TestFailoverMatchesTypeScript(t *testing.T) {
	raw, err := os.ReadFile("testdata/failover.json")
	if err != nil {
		t.Fatalf("reading testdata/failover.json: %v", err)
	}
	var vectors failoverVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("parsing testdata/failover.json: %v", err)
	}
	if len(vectors.Cases) == 0 {
		t.Fatal("no cases loaded - a conformance suite that checks zero cases is worse than none")
	}

	for _, c := range vectors.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			var calls atomic.Int32
			nodes := make([]string, len(c.Answers))
			for i, a := range c.Answers {
				nodes[i] = nodeServer(t, a, &calls)
			}
			transport := NewTransport(nodes...)

			res, err := transport.SubmitDetailed(context.Background(), al.NewObject().Set("x", 1))

			// Exactly as many node requests as the reference: a rejection
			// stops the loop, so its bytes are never replayed to another node.
			wantCalls, _ := c.Expected["calls"].(float64)
			if got := calls.Load(); int(got) != int(wantCalls) {
				t.Errorf("node calls = %d, want %d", got, int(wantCalls))
			}

			switch c.Expected["outcome"] {
			case "committed":
				if err != nil {
					t.Fatalf("expected a commit, got error: %v", err)
				}
				wantUMID, _ := c.Expected["umid"].(string)
				if res.UMID != wantUMID {
					t.Errorf("umid = %q, want %q", res.UMID, wantUMID)
				}
			case "rejection":
				ve, ok := err.(*Error)
				if !ok {
					t.Fatalf("error is not *Error: %v (%T)", err, err)
				}
				wantCode, _ := c.Expected["code"].(string)
				if string(ve.Code) != wantCode {
					t.Errorf("code = %q, want %q", ve.Code, wantCode)
				}
				wantAfter, _ := c.Expected["afterTransportFailure"].(bool)
				if ve.AfterTransportFailure != wantAfter {
					t.Errorf("AfterTransportFailure = %v, want %v", ve.AfterTransportFailure, wantAfter)
				}
				wantPriorUmid, _ := c.Expected["priorUmid"].(string)
				if ve.PriorUmid != wantPriorUmid {
					t.Errorf("PriorUmid = %q, want %q", ve.PriorUmid, wantPriorUmid)
				}
			default: // "error"
				ve, ok := err.(*Error)
				if !ok {
					t.Fatalf("error is not *Error: %v (%T)", err, err)
				}
				wantCode, _ := c.Expected["code"].(string)
				if string(ve.Code) != wantCode {
					t.Errorf("code = %q, want %q", ve.Code, wantCode)
				}
			}
		})
	}
}
