package varnir

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// Decision D3 + review M2 (chain-client speedUpTransfer): while a hold's
// tenantFee is "held", the release names that shard as $o.tenant and enters at
// the tenancy family's node (the parent's for a sub-tenancy, from the shard's
// copy); a settled fee names nothing and goes to any node as before.

type hostRecorder struct {
	mu    sync.Mutex
	inner http.RoundTripper
	hosts []string
}

func (h *hostRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Scheme + "://" + req.URL.Host
	for _, node := range testnetLedgerNodes {
		if req.Method == http.MethodPost && strings.HasPrefix(node, host) {
			h.mu.Lock()
			h.hosts = append(h.hosts, host)
			h.mu.Unlock()
		}
	}
	return h.inner.RoundTrip(req)
}

// pickID is an id whose entry node is none of avoid: the routing check then
// cannot pass by coincidence.
func pickID(nodes []string, avoid ...string) string {
	for _, ch := range "123456789abcdef" {
		id := strings.Repeat(string(ch), 64)
		node := EntryNodeOrder(nodes, TenantEntryLabel(id))[0]
		clash := false
		for _, a := range avoid {
			if strings.HasPrefix(node, a) || strings.HasPrefix(a, node) {
				clash = true
			}
		}
		if !clash {
			return id
		}
	}
	panic("no id routes away from the avoided nodes")
}

func TestSpeedingUpAHoldHoldingItsTenancyFeeNamesTheShardAndEntersAtTheTenancy(t *testing.T) {
	nodes := testnetLedgerNodes
	first := nodes[0]
	tenant := pickID(nodes, first)
	parent := pickID(nodes, first, EntryNodeOrder(nodes, TenantEntryLabel(tenant))[0])
	shard := strings.Repeat("7", 64)
	holdDoc := func(state string) string {
		return `{"to":"` + vecOther + `","tenantFee":{"state":"` + state + `","tenantId":"` + tenant + `","shard":"` + shard +
			`","fee":"105","asset":"sep:#native"},"hold":{"id":"HOLDL2","kind":"l2","reason":"new-address","state":"held","until":"2099-01-01T00:00:00.000Z","failedAttempts":0}}`
	}
	released := `{"$umid":"U","$summary":{"commit":1},"$responses":[{"hold":{"id":"HOLDL2","kind":"l2","state":"released-early","until":"2099-01-01T00:00:00.000Z","failedAttempts":0}}]}`
	for _, tc := range []struct {
		name, state, shardDoc, wantNode string
		named                           bool
	}{
		{"top-level", "held", `{"kind":"varnir.tenant.shard","tenantId":"` + tenant + `"}`, EntryNodeOrder(nodes, tenant)[0], true},
		{"sub-tenancy", "held", `{"kind":"varnir.tenant.shard","tenantId":"` + tenant + `","copy":{"parentId":"` + parent + `"}}`, EntryNodeOrder(nodes, parent)[0], true},
		{"settled", "paid", ``, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := map[string][]resultAnswer{"/console/stream/HOLDL2": {ok200(holdDoc(tc.state))}}
			if tc.shardDoc != "" {
				reads["/console/stream/"+shard] = []resultAnswer{ok200(tc.shardDoc)}
			}
			c, fake := ownerClient(t, reads, released)
			rec := &hostRecorder{inner: fake}
			c.Transport.HTTP = &http.Client{Transport: rec}
			if _, err := c.SpeedUpTransfer(context.Background(), "HOLDL2", "ABCDEFGHJKMNPQRS"); err != nil {
				t.Fatalf("SpeedUpTransfer: %v (%s)", err, describe(fake.requests))
			}
			var tx struct {
				Tx struct {
					O map[string]any `json:"$o"`
				} `json:"$tx"`
			}
			var ledger captured
			for _, r := range fake.requests {
				if r.Base == "ledger" {
					ledger = r
				}
			}
			if err := json.Unmarshal([]byte(ledger.Body), &tx); err != nil {
				t.Fatal(err)
			}
			_, named := tx.Tx.O["tenant"]
			if named != tc.named {
				t.Fatalf("$o = %v, want tenant named %v", tx.Tx.O, tc.named)
			}
			if tc.named {
				if got := tx.Tx.O["tenant"].(map[string]any)["$stream"]; got != shard {
					t.Fatalf("$o.tenant = %v, want %s", got, shard)
				}
			}
			if tc.named && (len(rec.hosts) == 0 || !strings.HasPrefix(tc.wantNode, rec.hosts[len(rec.hosts)-1])) {
				t.Fatalf("entered at %v, want %s", rec.hosts, tc.wantNode)
			}
		})
	}
}
