package varnir

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"math/rand"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// One entry node per shared stream - the port of chain-client's entry-node.ts.
//
// When several transactions that write the SAME stream enter through
// DIFFERENT ledger nodes at once, none commits: each node locks the stream
// for its own entry transaction and votes the others down, and the stream
// stays locked for about 70 s. Through one node the same load runs in order.
// So a tenant-tagged transfer (it writes the tenant's shard) goes in through
// the node chosen from the tenant family's label - the same node the tenant
// gateway and the minigates choose.
//
// The choice is rendezvous hashing over the POSITIONS of the nodes, not
// their URLs: different services name the same node differently. Every
// caller must therefore list the same nodes in the same order (node1, node2,
// node3, node4). The shared vectors live in the tenant gateway's test/
// entry-node.test.ts and are repeated in entrynode_test.go.

// TenantEntryLabel is the ONE label every tenant-scoped write is routed by:
// the tenant id, lower case.
func TenantEntryLabel(tenantID string) string { return strings.ToLower(tenantID) }

// EntryNodeOrder returns nodes in rendezvous order for label: the first is
// the label's entry node, and each next one is where every client goes when
// the ones before it are unreachable. Ordered by sha256(label + "#" +
// position) as hex, descending; ties (impossible in practice) fall back to
// position.
func EntryNodeOrder(nodes []string, label string) []string {
	type scored struct {
		node  string
		i     int
		score string
	}
	s := make([]scored, len(nodes))
	for i, n := range nodes {
		sum := sha256.Sum256([]byte(label + "#" + strconv.Itoa(i)))
		s[i] = scored{n, i, hex.EncodeToString(sum[:])}
	}
	sort.SliceStable(s, func(a, b int) bool {
		if s[a].score != s[b].score {
			return s[a].score > s[b].score
		}
		return s[a].i < s[b].i
	})
	out := make([]string, len(s))
	for i, v := range s {
		out[i] = v.node
	}
	return out
}

var reLockRefusal = regexp.MustCompile(`Busy Locks|IBL01`)

// isLockRefusal: a refusal because the stream was locked by another
// transaction ("Busy Locks", status 100, or a peer's IBL01).
func isLockRefusal(message string) bool { return reLockRefusal.MatchString(message) }

// lockRetryDelay is the wait before retry `attempt` (1-based) after a lock
// refusal: doubling from base, jittered to 50-100%.
func lockRetryDelay(attempt int, base time.Duration, random func() float64) time.Duration {
	d := float64(base) * math.Pow(2, float64(attempt-1)) * (0.5 + random()/2)
	return time.Duration(math.Round(d))
}

const (
	streamSendAttempts  = 4
	streamSendBaseDelay = 250 * time.Millisecond
)

// SubmitToStreamNode submits a signed envelope, entering at the node chosen
// by label (EntryNodeOrder over nodes). Failover is SubmitDetailed's own:
// only a node that did not answer moves on, here to the next node in the
// label's order. A lock refusal is the one rejection retried: the identical
// signed envelope is sent again after a jittered wait, at most four sends
// in all, then the refusal is returned as it is. Resending is safe - a
// refused transaction did not commit, and the ledger dedupes a resend of one
// that did by umid ("Transaction Exists"). A refusal after a transport
// failure is never retried (the earlier node may have committed it).
//
// On a resend, "Transaction Exists" means an earlier send of these exact
// bytes is on the ledger and may have committed after all: it comes back
// with AfterTransportFailure set, never as a clean refusal the caller may
// edit and send again (that could pay twice).
func (t *Transport) SubmitToStreamNode(ctx context.Context, nodes []string, label string, envelope *al.Object) (*SubmitResult, error) {
	ordered := EntryNodeOrder(nodes, label)
	random := t.random
	if random == nil {
		random = rand.Float64
	}
	sleep := t.sleep
	if sleep == nil {
		sleep = sleepContext
	}
	for attempt := 1; ; attempt++ {
		res, err := t.submitVia(ctx, ordered, envelope)
		if err == nil {
			return res, nil
		}
		rej, isErr := err.(*Error)
		if attempt > 1 && isErr && strings.Contains(rej.Message, "Transaction Exists") {
			rej.AfterTransportFailure = true
			return nil, rej
		}
		retry := isErr && rej.Code != ErrNodeUnreachable && !rej.AfterTransportFailure &&
			isLockRefusal(rej.Message) && attempt < streamSendAttempts
		if !retry {
			return nil, err
		}
		if err := sleep(ctx, lockRetryDelay(attempt, streamSendBaseDelay, random)); err != nil {
			return nil, err
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
