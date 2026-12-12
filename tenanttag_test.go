package varnir

import (
	"strings"
	"testing"

	al "github.com/activeledger/SDK-Golang/v2"
)

// subTenantInput is a sub-tenant member's transfer, built from values that
// need no vector: the master and parent are small documents written here.
func subTenantInput(masterExtra map[string]any) MembershipTransferInput {
	sub := strings.Repeat("e", 64)
	parentID := strings.Repeat("a", 64)
	from := strings.Repeat("1", 64)
	master := map[string]any{
		"kind": "varnir.tenant", "tenantId": sub, "parentId": parentID, "suspended": false,
		"signing":   map[string]any{"mode": "membership"},
		"feeConfig": map[string]any{"version": 7.0, "shards": 2.0, "rates": map[string]any{"transfer": map[string]any{"bps": 50.0, "flat": "0"}}},
	}
	for k, v := range masterExtra {
		master[k] = v
	}
	return MembershipTransferInput{
		CryptoTransferID: strings.Repeat("d", 64), Namespace: "varnir", From: from, To: strings.Repeat("c", 64),
		Network: "SEP", Token: "#native", Amount: "10000", TenantID: sub, Expire: 1800000180000, Now: 1800000000000,
		Master: master,
		Parent: map[string]any{
			"kind": "varnir.tenant", "tenantId": parentID, "suspended": false,
			"feeConfig": map[string]any{"version": 2.0, "shards": 4.0, "rates": map[string]any{"transfer": map[string]any{"bps": 100.0, "flat": "5"}}},
		},
		SenderState: map[string]any{"tm": map[string]any{
			"h":      tenantMemberHash(master, from),
			"issued": 1799999999000.0, "expires": 1800086400000.0,
		}},
	}
}

func keysOfObject(t *testing.T, v any) []string {
	t.Helper()
	obj, ok := v.(*al.Object)
	if !ok {
		t.Fatalf("want an *al.Object, got %T", v)
	}
	return obj.Keys()
}

// A sub-tenant whose shards all hold the current copy has $r.tenant dropped,
// and $r is then re-added with only the parent - AFTER $expire, because the
// tenant gateway builds it that way and the key order is part of what the
// sender signs. No vector pins this shape, so it is pinned here.
func TestSyncedSubTenantReAddsRAfterExpire(t *testing.T) {
	synced := subTenantInput(map[string]any{
		"copySeq": 1.0, "copyEpoch": 1.0, "copyValidUntil": 1800000000000.0 + 3_600_000,
		"shardsCreated": 2.0, "copySynced": []any{0.0, 1.0},
	})
	built, err := BuildMembershipTransfer(synced)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(keysOfObject(t, built.Tx), ","); got != "$contract,$namespace,$entry,$i,$o,$expire,$r" {
		t.Fatalf("key order = %s", got)
	}
	r, _ := built.Tx.Get("$r")
	if got := strings.Join(keysOfObject(t, r), ","); got != "parent" {
		t.Fatalf("$r keys = %s, want only parent", got)
	}

	// Not synced: $r keeps its place before $expire, with tenant then parent.
	unsynced, err := BuildMembershipTransfer(subTenantInput(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(keysOfObject(t, unsynced.Tx), ","); got != "$contract,$namespace,$entry,$i,$o,$r,$expire" {
		t.Fatalf("unsynced key order = %s", got)
	}
	r, _ = unsynced.Tx.Get("$r")
	if got := strings.Join(keysOfObject(t, r), ","); got != "tenant,parent" {
		t.Fatalf("unsynced $r keys = %s, want tenant,parent", got)
	}
}

// The copy lease is trusted only while it outlasts a prepared transfer: within
// 15 minutes of its end, and the master is read instead ($r.tenant stays).
func TestShardCopyNearLeaseEndIsNotTrusted(t *testing.T) {
	master := map[string]any{
		"copySeq": 1.0, "copyEpoch": 1.0, "shardsCreated": 2.0, "copySynced": []any{0.0, 1.0},
		"copyValidUntil": 1000.0 + 15*60_000,
	}
	if shardsSynced(master, 1000) {
		t.Error("a lease ending exactly 15 minutes out must not be trusted")
	}
	master["copyValidUntil"] = 1000.0 + 15*60_000 + 1
	if !shardsSynced(master, 1000) {
		t.Error("a lease ending past the margin is trusted")
	}
	master["copyEpoch"] = 2.0
	if shardsSynced(master, 1000) {
		t.Error("a copy of another epoch must not be trusted")
	}
	master["copyEpoch"] = 1.0
	master["reservedCreated"] = 1.0 // shard 256 exists but is not in copySynced
	if shardsSynced(master, 1000) {
		t.Error("every reserved shard must be listed too")
	}
}
