package varnir

// Whether tag-free tenancy fees (`tenantFeeFromIdentity` on
// Varnir.CryptoTransfer) are on, read from the public ledger nodes. Port of
// chain-client's tag-free-switch.ts (shared vectors pay-invoice-mb.json
// `switchReads`).
//
// The switch is contract data: each node serves `<CryptoTransfer id>:data` to
// POST /a/stream, the switch at data.tenantFeeFromIdentity; the contract reads
// it as on only when `enabled` is exactly true. Contract data is node-local and
// the ledger decides by majority, so this answers ON only when MORE THAN HALF
// of the configured nodes each serve a document with enabled == true. Anything
// else is OFF: a node that does not answer, times out, answers too much, serves
// no such document, or reads off; no nodes configured; a contract id that is
// not 64 lower-case hex. A node listed twice (the same URL) is asked and
// counted once.
//
// Never fails. Answers are cached per (contract id, node list) for
// TagFreeSwitchCacheTTL, in memory only; a read no node answered is OFF, cached
// for TagFreeSwitchFailedCacheTTL only. fresh skips the cached answer and asks
// the nodes now (a signer's last check before signing); it still fails closed
// and still stores what it read.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// TagFreeSwitchCacheTTL is how long an answer (ON or OFF) is reused before
	// the nodes are asked again.
	TagFreeSwitchCacheTTL = 2 * time.Minute
	// TagFreeSwitchFailedCacheTTL is how long a read that no node answered
	// (OFF) is reused: short, so a recovered node set is read again soon.
	TagFreeSwitchFailedCacheTTL = 30 * time.Second
	// TagFreeSwitchTimeout is the per-node wait for the switch read; the nodes
	// are asked at once, so this bounds the whole read.
	TagFreeSwitchTimeout = 5 * time.Second
)

type tagFreeSwitchEntry struct {
	on    bool
	until time.Time
}

var (
	tagFreeSwitchMu    sync.Mutex
	tagFreeSwitchCache = map[string]tagFreeSwitchEntry{}
	// tagFreeSwitchNow is the cache's clock; a variable only so tests can move
	// it. Not public API.
	tagFreeSwitchNow = time.Now
)

// ClearTagFreeSwitchCache forgets every cached answer (tests, or a caller that
// must read afresh).
func ClearTagFreeSwitchCache() {
	tagFreeSwitchMu.Lock()
	defer tagFreeSwitchMu.Unlock()
	tagFreeSwitchCache = map[string]tagFreeSwitchEntry{}
}

// tagFreeReadsOn says whether one node's reply serves the :data document with
// the switch exactly on.
func tagFreeReadsOn(reply []any, dataID string) bool {
	for _, d := range reply {
		doc, ok := d.(map[string]any)
		if !ok || doc["_id"] != dataID {
			continue
		}
		data, _ := doc["data"].(map[string]any)
		sw, _ := data["tenantFeeFromIdentity"].(map[string]any)
		return sw["enabled"] == true
	}
	return false
}

// ReadTagFreeFeesOnFromNodes is true only when more than half of nodes serve
// `<cryptoTransferID>:data` with tenantFeeFromIdentity.enabled == true (see the
// comment at the top of this file). httpc nil uses http.DefaultClient. Cached;
// never fails; anything it cannot read is false (OFF).
func ReadTagFreeFeesOnFromNodes(ctx context.Context, httpc *http.Client, nodes []string, cryptoTransferID string, fresh bool) (on bool) {
	defer func() {
		if recover() != nil {
			on = false
		}
	}()
	// One vote per node: the same URL listed twice is asked once and counted once.
	seen := map[string]bool{}
	unique := []string{}
	for _, n := range nodes {
		if !seen[n] {
			seen[n] = true
			unique = append(unique, n)
		}
	}
	if !reHex64.MatchString(cryptoTransferID) || len(unique) == 0 {
		return false
	}
	key := cryptoTransferID + "|" + strings.Join(unique, ",")
	if !fresh {
		tagFreeSwitchMu.Lock()
		hit, ok := tagFreeSwitchCache[key]
		tagFreeSwitchMu.Unlock()
		if ok && tagFreeSwitchNow().Before(hit.until) {
			return hit.on
		}
	}
	if httpc == nil {
		httpc = http.DefaultClient
	}
	dataID := cryptoTransferID + ":data"
	body, err := json.Marshal(map[string]any{"$streams": []string{dataID}})
	if err != nil {
		return false
	}
	replies := make([][]any, len(unique))
	reasons := make([]string, len(unique))
	var wg sync.WaitGroup
	for i, node := range unique {
		wg.Add(1)
		go func(i int, node string) {
			defer wg.Done()
			defer func() {
				if recover() != nil {
					replies[i], reasons[i] = nil, "failed"
				}
			}()
			replies[i], reasons[i] = askNode(ctx, httpc, node, body, TagFreeSwitchTimeout)
		}(i, node)
	}
	wg.Wait()
	answered, votes := 0, 0
	for i := range unique {
		if reasons[i] != "" {
			continue
		}
		answered++
		if tagFreeReadsOn(replies[i], dataID) {
			votes++
		}
	}
	ttl := TagFreeSwitchCacheTTL
	if answered == 0 {
		// No node answered at all: OFF, remembered only briefly.
		ttl = TagFreeSwitchFailedCacheTTL
	}
	on = votes*2 > len(unique)
	tagFreeSwitchMu.Lock()
	tagFreeSwitchCache[key] = tagFreeSwitchEntry{on: on, until: tagFreeSwitchNow().Add(ttl)}
	tagFreeSwitchMu.Unlock()
	return on
}

// ReadTagFreeFeesOn says whether tag-free tenancy fees (tenantFeeFromIdentity)
// are on, as more than half of this client's LedgerNodes serve
// Varnir.CryptoTransfer's (Options.TransferContract) contract data
// (ReadTagFreeFeesOnFromNodes). Cached a few minutes; never fails; anything it
// cannot read is false (OFF). fresh asks the nodes now (the last check before
// signing); it still fails closed. Reads only; signs nothing.
func (c *Client) ReadTagFreeFeesOn(ctx context.Context, fresh bool) bool {
	return ReadTagFreeFeesOnFromNodes(ctx, c.Transport.HTTP, c.LedgerNodes, c.TransferContract, fresh)
}
