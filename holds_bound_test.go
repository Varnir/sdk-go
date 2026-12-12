package varnir

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The client's memory of holds stays bounded for a long-running client:
// released entries go, entries older than a hold go on insert, a hard cap
// evicts the oldest, and forgetHold is a direct lookup.

func boundHold(id string) TransferHold {
	return TransferHold{ID: id, Until: "2099-01-01T00:00:00.000Z", State: HoldStateHeld, Kind: "l1", AttemptsLeft: 5}
}

func hex64(n int) string { return fmt.Sprintf("%064x", n) }

func holdL1DocIn(state string) string {
	return strings.Replace(vecHoldL1Doc, `"state":"held"`, `"state":"`+state+`"`, 1)
}

func (c *Client) knownHoldCount() (int, int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.knownHolds), len(c.knownHoldUmids), c.knownHoldOrder.Len()
}

func (c *Client) hasHoldUmid(holdID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.knownHoldUmids[holdID]
	return ok
}

func TestACancelledKnownHoldIsKeptAndAReleasedOneDropped(t *testing.T) {
	ctx := context.Background()
	cancelled := ok200(holdL1DocIn(HoldStateCancelled))
	c, fake := scriptedClient(t, vecPrivateKey, map[string][]resultAnswer{
		"/console/stream/" + vecHoldL1: {cancelled, cancelled, ok200(holdL1DocIn(HoldStateReleased))},
		"/receipt/U1":                  {ok200(`{"success":true,"umid":"U1"}`)},
	})
	c.rememberHold("U1", boundHold(vecHoldL1))
	for i := 0; i < 2; i++ { // a repeat wait still rejects at once
		_, err := c.WaitForTransfer(ctx, "U1", WaitOptions{Interval: time.Millisecond})
		if errCode(err) != ErrContractRejected {
			t.Fatalf("wait %d on a cancelled hold = %v, want CONTRACT_REJECTED", i, err)
		}
	}
	for _, r := range fake.requests {
		if strings.Contains(r.Path, "/receipt/") {
			t.Fatal("a cancelled hold polled the receipt")
		}
	}
	if c.knownHold("U1") == nil {
		t.Fatal("a cancelled entry must be kept")
	}
	if _, err := c.WaitForTransfer(ctx, "U1", WaitOptions{Interval: time.Millisecond}); err != nil {
		t.Fatalf("a released hold must poll the receipt: %v", err)
	}
	if c.knownHold("U1") != nil || c.hasHoldUmid(vecHoldL1) {
		t.Fatal("released must remove both the entry and its reverse key")
	}
}

func TestKnownHoldsOlderThanAHoldAreEvictedOnInsert(t *testing.T) {
	c, _ := scriptedClient(t, vecPrivateKey, nil)
	t0 := int64(1_000_000_000_000)
	c.rememberHoldAt(hex64(1), boundHold(hex64(101)), t0)
	c.rememberHoldAt(hex64(2), boundHold(hex64(102)), t0+60_000)
	c.rememberHoldAt(hex64(3), boundHold(hex64(103)), t0+HoldMS) // exactly 24 h after the first
	if c.knownHold(hex64(1)) != nil || c.hasHoldUmid(hex64(101)) {
		t.Fatal("an entry 24 h old must be evicted on insert")
	}
	if n, _, _ := c.knownHoldCount(); n != 2 || c.knownHold(hex64(2)) == nil || c.knownHold(hex64(3)) == nil {
		t.Fatal("younger entries must stay")
	}
}

func TestKnownHoldsAreCappedOldestFirst(t *testing.T) {
	c, _ := scriptedClient(t, vecPrivateKey, nil)
	now := time.Now().UnixMilli()
	for i := 0; i < 1_005; i++ {
		c.rememberHoldAt(hex64(i), boundHold(hex64(10_000+i)), now+int64(i))
	}
	if n, r, o := c.knownHoldCount(); n != 1_000 || r != 1_000 || o != 1_000 {
		t.Fatalf("capped at %d/%d/%d, want 1000", n, r, o)
	}
	for i := 0; i < 5; i++ {
		if c.knownHold(hex64(i)) != nil {
			t.Fatalf("entry %d should have gone first", i)
		}
	}
	if c.knownHold(hex64(5)) == nil || c.knownHold(hex64(1_004)) == nil {
		t.Fatal("the newer entries must stay")
	}
	// Re-remembering an existing umid refreshes it to newest rather than duplicating.
	c.rememberHoldAt(hex64(5), boundHold(hex64(10_005)), now+2_000)
	c.rememberHoldAt(hex64(2_000), boundHold(hex64(12_000)), now+2_001)
	if n, _, _ := c.knownHoldCount(); c.knownHold(hex64(5)) == nil || c.knownHold(hex64(6)) != nil || n != 1_000 {
		t.Fatal("a re-remembered umid must move to newest (not be evicted next)")
	}
}

func TestForgetHoldIsADirectLookup(t *testing.T) {
	c, _ := scriptedClient(t, vecPrivateKey, nil)
	now := time.Now().UnixMilli()
	for i := 0; i < 1_000; i++ {
		c.rememberHoldAt(hex64(i), boundHold(hex64(10_000+i)), now)
	}
	c.forgetHold(hex64(10_500))
	if n, r, o := c.knownHoldCount(); c.knownHold(hex64(500)) != nil || c.hasHoldUmid(hex64(10_500)) || n != 999 || r != 999 || o != 999 {
		t.Fatal("forgetHold must remove exactly that hold")
	}
	c.forgetHold(strings.Repeat("0", 63) + "z")
	if n, _, _ := c.knownHoldCount(); n != 999 {
		t.Fatal("forgetting an unknown hold must be a no-op")
	}
}
