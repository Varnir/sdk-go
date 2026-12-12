package varnir

// testdata/readback.json is generated FROM @varnir/chain-client by
// generate-readback.ts (the Python SDK's tests/vectors). It pins how a send
// reads back the streams its committed transaction created, through lagging
// and failing gateways (Activeledger v5 read-after-write, audit
// the Activeledger v5 testnet notes §4.2 #1): a proposal
// behind a lagging read is still held, and a stream that never appears is
// ErrOutcomeUnknown carrying the committed umid - never ErrNotFound, which a
// caller would read as "nothing happened" and resend.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type readbackAnswer struct {
	Kind string          `json:"kind"`
	Body json.RawMessage `json:"body"`
}

type readbackCase struct {
	Name     string                      `json:"name"`
	Created  []string                    `json:"created"`
	Answers  map[string][]readbackAnswer `json:"answers"`
	Gateways int                         `json:"gateways"`
	UMID     string                      `json:"umid"`
	Expected struct {
		Outcome       string           `json:"outcome"`
		ProposalID    string           `json:"proposalId"`
		CommittedUmid string           `json:"committedUmid"`
		Reads         map[string]int   `json:"reads"`
		ReadGateways  map[string][]int `json:"readGateways"`
	} `json:"expected"`
}

var readbackStream = regexp.MustCompile(`^http://gate(\d)\.invalid/console/stream/([^/?]+)$`)

// readbackTransport answers each stream read from that stream's queue,
// whichever gateway is asked; a "transport" answer fails that gateway so the
// real walk moves to the next one.
type readbackTransport struct {
	mu           sync.Mutex
	c            readbackCase
	queues       map[string][]readbackAnswer
	readGateways map[string][]int
	sent         int
}

func (r *readbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	reply := func(body string) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Request:    req,
		}, nil
	}
	if req.Method == http.MethodPost {
		raw, _ := io.ReadAll(req.Body)
		if strings.Contains(string(raw), "$tx") {
			r.sent++
			created := make([]map[string]string, 0, len(r.c.Created))
			for _, id := range r.c.Created {
				created = append(created, map[string]string{"id": id})
			}
			body, _ := json.Marshal(map[string]any{
				"$umid": r.c.UMID, "$summary": map[string]any{"commit": 1},
				"$streams": map[string]any{"new": created},
			})
			return reply(string(body))
		}
	}
	if m := readbackStream.FindStringSubmatch(req.URL.String()); m != nil {
		gateway, _ := strconv.Atoi(m[1])
		id := m[2]
		r.readGateways[id] = append(r.readGateways[id], gateway)
		queue := r.queues[id]
		answer := readbackAnswer{Kind: "notFound"}
		if len(queue) > 1 {
			answer, r.queues[id] = queue[0], queue[1:]
		} else if len(queue) == 1 {
			answer = queue[0]
		}
		switch answer.Kind {
		case "transport":
			return nil, fmt.Errorf("connection refused (simulated)")
		case "doc":
			return reply(string(answer.Body))
		default:
			return reply(`{"error":"Stream not found"}`)
		}
	}
	return reply(`{"tokens":{}}`)
}

func TestReadbackMatchesTheReference(t *testing.T) {
	raw, err := os.ReadFile("testdata/readback.json")
	if err != nil {
		t.Fatalf("reading testdata/readback.json (run ./copy-vectors.sh): %v", err)
	}
	var file struct {
		Cases []readbackCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("readback.json has no cases")
	}

	saved := createdStreamRetryDelays
	createdStreamRetryDelays = make([]time.Duration, 5)
	t.Cleanup(func() { createdStreamRetryDelays = saved })

	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			rt := &readbackTransport{c: c, queues: map[string][]readbackAnswer{}, readGateways: map[string][]int{}}
			for id, q := range c.Answers {
				rt.queues[id] = append([]readbackAnswer(nil), q...)
			}
			client := vectorClient(t, newRecorder(nil))
			client.Transport.Nodes = nil
			for i := 0; i < c.Gateways; i++ {
				client.Transport.Nodes = append(client.Transport.Nodes, fmt.Sprintf("http://gate%d.invalid", i))
			}
			client.Transport.HTTP = &http.Client{Transport: rt}

			res, err := client.TransferOnLedger(context.Background(), "niles", strings.Repeat("f", 64), "1.5", "")

			switch c.Expected.Outcome {
			case "OUTCOME_UNKNOWN":
				var ve *Error
				if res != nil || !errors.As(err, &ve) || ve.Code != ErrOutcomeUnknown {
					t.Fatalf("got %+v, %v; want ErrOutcomeUnknown", res, err)
				}
				if ve.CommittedUmid != c.Expected.CommittedUmid || ve.Retryable {
					t.Errorf("CommittedUmid=%q Retryable=%v", ve.CommittedUmid, ve.Retryable)
				}
			default:
				if err != nil {
					t.Fatalf("Send: %v", err)
				}
				held := c.Expected.Outcome == "held"
				if res.Held != held || res.Settled == held || res.ProposalID != c.Expected.ProposalID {
					t.Errorf("Held=%v Settled=%v ProposalID=%q, want outcome %s %q",
						res.Held, res.Settled, res.ProposalID, c.Expected.Outcome, c.Expected.ProposalID)
				}
			}
			for id, n := range c.Expected.Reads {
				if got := len(rt.readGateways[id]); got != n {
					t.Errorf("stream %s read %d times, want %d", id[:4], got, n)
				}
			}
			for id, want := range c.Expected.ReadGateways {
				if fmt.Sprint(rt.readGateways[id]) != fmt.Sprint(want) {
					t.Errorf("stream %s read on gateways %v, want %v", id[:4], rt.readGateways[id], want)
				}
			}
			if rt.sent != 1 {
				t.Errorf("%d transactions sent, want exactly 1", rt.sent)
			}
		})
	}
}

// A caller's deadline that expires during the read-back must still end in
// ErrOutcomeUnknown with the committed umid - never a bare
// context.DeadlineExceeded, which reads as a timeout to retry and would pay
// twice. Driven from the vector case whose proposal lags, with the production
// backoff lengthened so the deadline lands mid-read-back.
func TestReadbackDeadlineIsOutcomeUnknownNotATimeout(t *testing.T) {
	raw, err := os.ReadFile("testdata/readback.json")
	if err != nil {
		t.Fatalf("reading testdata/readback.json (run ./copy-vectors.sh): %v", err)
	}
	var file struct {
		Cases []readbackCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	var c readbackCase
	for _, candidate := range file.Cases {
		if candidate.Name == "held-behind-two-lagging-reads" {
			c = candidate
		}
	}
	if c.Name == "" {
		t.Fatal("vector case held-behind-two-lagging-reads missing")
	}

	saved := createdStreamRetryDelays
	createdStreamRetryDelays = []time.Duration{time.Hour, time.Hour, time.Hour, time.Hour, time.Hour}
	t.Cleanup(func() { createdStreamRetryDelays = saved })

	rt := &readbackTransport{c: c, queues: map[string][]readbackAnswer{}, readGateways: map[string][]int{}}
	for id, q := range c.Answers {
		rt.queues[id] = append([]readbackAnswer(nil), q...)
	}
	client := vectorClient(t, newRecorder(nil))
	client.Transport.Nodes = []string{"http://gate0.invalid", "http://gate1.invalid"}
	client.Transport.HTTP = &http.Client{Transport: rt}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	res, err := client.TransferOnLedger(ctx, "niles", strings.Repeat("f", 64), "1.5", "")

	var ve *Error
	if res != nil || !errors.As(err, &ve) || ve.Code != ErrOutcomeUnknown {
		t.Fatalf("got %+v, %v; want ErrOutcomeUnknown", res, err)
	}
	if ve.CommittedUmid != c.UMID || ve.Retryable {
		t.Errorf("CommittedUmid=%q Retryable=%v", ve.CommittedUmid, ve.Retryable)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the deadline is not reachable through Unwrap: %v", err)
	}
	if rt.sent != 1 {
		t.Errorf("%d transactions sent, want exactly 1", rt.sent)
	}
}
