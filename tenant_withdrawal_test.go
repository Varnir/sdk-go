package varnir

// W2, the member-paid L1 withdrawal, and QuoteTenantFee. Ported from
// chain-client test/tenant-tag.test.ts (the W2 block) and Python's
// tests/test_member_withdrawal.py. A member of a tenancy names its shard
// UNSIGNED in $o.tenant with the fee bound $i.owner.tenant = {version,
// [parentVersion,] [maxFee]}: never an id, never $r.tenant.
//
// The expected values are computed here, independently of the SDK: shard id =
// sha256(tenantId + "tenant.shard." + index), index = the priority map's
// entry else the first 8 hex of sha256(sender id) mod shards; fee =
// floor(amount * bps / 10000) + flat; a sub-tenancy pays the parent's base
// plus its own overlay.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	wSender  = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
	wSubID   = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	wL1To    = "0xabababababababababababababababababababab"
	wCT      = "0000000000000000000000000000000000000000000000000000000000000000"
	wExpire  = int64(1_800_000_000_000)
	wOff     = "Tenants - a shard named without a tenant id needs tag-free fees (tenantFeeFromIdentity), which are not on"
	wNameIt  = "Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)"
	wTiny    = "0.00000000000001" // 10000 raw of an 18-decimals native coin
	wFeeText = "This identity's tenancy now charges a fee of 207 on this withdrawal, above the %s agreed. Nothing was signed; review the fee and send again."
)

func wSha(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func wShard(tenantID, sender string, shards uint64) string {
	n, err := strconv.ParseUint(wSha(sender)[:8], 16, 64)
	if err != nil {
		panic(err)
	}
	return wSha(tenantID + "tenant.shard." + strconv.FormatUint(n%shards, 10))
}

func wRates() map[string]any {
	return map[string]any{
		"transfer":   map[string]any{"bps": 100.0, "flat": "5"},
		"withdrawal": map[string]any{"bps": 200.0, "flat": "7"},
	}
}

func wMaster(id string, extra map[string]any) map[string]any {
	m := map[string]any{
		"_id": id, "_rev": "5-0", "kind": "varnir.tenant", "tenantId": id, "suspended": false,
		"signing":   map[string]any{"mode": "membership"},
		"feeConfig": map[string]any{"version": 2.0, "shards": 4.0, "rates": wRates()},
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func wSub(extra map[string]any) map[string]any {
	e := map[string]any{
		"parentId":  tenantMasterID,
		"feeConfig": map[string]any{"version": 7.0, "shards": 2.0, "rates": map[string]any{"withdrawal": map[string]any{"bps": 30.0, "flat": "1"}}},
	}
	for k, v := range extra {
		e[k] = v
	}
	return wMaster(wSubID, e)
}

func wMember(master map[string]any, sender string) map[string]any {
	return map[string]any{"_id": sender, "_rev": "9-0", "tm": map[string]any{
		"h": tenantMemberHash(master, sender), "issued": 1.0, "m": master["tenantId"],
	}}
}

func wPlain() string {
	return `{"$contract":"` + wCT + `","$namespace":"varnir","$entry":"sign","$i":{"owner":{"$stream":"` + wSender +
		`","network":"SEP","token":"#native","amount":"10000","to":"` + wL1To + `"}},"$r":{},"$expire":1800000000000}`
}

func wBuild(t *testing.T, edit func(*MemberWithdrawalInput)) (*MemberWithdrawal, error) {
	t.Helper()
	master := wMaster(tenantMasterID, nil)
	in := MemberWithdrawalInput{
		Tx: Send(SendArgs{Identity: wSender, Network: "SEP", Token: "#native", Amount: "10000", To: wL1To,
			Contract: wCT, Namespace: "varnir", Expire: wExpire}),
		From: wSender, Amount: "10000", TenantID: tenantMasterID, Master: master, SenderState: wMember(master, wSender),
	}
	if edit != nil {
		edit(&in)
	}
	return BuildMemberWithdrawal(in)
}

func mustCanonical(t *testing.T, built *MemberWithdrawal) string {
	t.Helper()
	s, err := Canonical(built.Tx)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wantRefusal(t *testing.T, err error, code ErrorCode, message string) {
	t.Helper()
	var ve *Error
	if !errors.As(err, &ve) || ve.Code != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
	if message != "" && ve.Message != message {
		t.Fatalf("message = %q, want %q", ve.Message, message)
	}
}

// ---- the builder ----

func TestMemberWithdrawalNamesTheShardUnsignedWithABoundAndNoID(t *testing.T) {
	var input MemberWithdrawalInput
	built, err := wBuild(t, func(in *MemberWithdrawalInput) { input = *in })
	if err != nil {
		t.Fatal(err)
	}
	shard := wShard(tenantMasterID, wSender, 4)
	// Key order is the signed bytes: tenant last in owner, $o after $r, $expire last.
	want := `{"$contract":"` + wCT + `","$namespace":"varnir","$entry":"sign","$i":{"owner":{"$stream":"` + wSender +
		`","network":"SEP","token":"#native","amount":"10000","to":"` + wL1To + `","tenant":{"version":2}}},` +
		`"$r":{},"$o":{"tenant":{"$stream":"` + shard + `"}},"$expire":1800000000000}`
	if got := mustCanonical(t, built); got != want {
		t.Fatalf("tx\n got %s\nwant %s", got, want)
	}
	// rates.withdrawal: floor(10000 * 200 / 10000) + 7 = 207, not the transfer rate's 105.
	if built.Quote != (TenantQuote{Fee: "207", Total: "10207"}) {
		t.Fatalf("quote = %+v", built.Quote)
	}
	if built.ShardID != shard || built.EntryLabel != tenantMasterID {
		t.Fatalf("shard %s, entry %s", built.ShardID, built.EntryLabel)
	}
	if plain, _ := Canonical(input.Tx); plain != wPlain() {
		t.Fatalf("the input tx was changed: %s", plain)
	}
}

func TestMemberWithdrawalFeeRoundsDownAndAPriorityShardIsUsed(t *testing.T) {
	master := wMaster(tenantMasterID, map[string]any{"feeConfig": map[string]any{"version": 3.0, "shards": 4.0,
		"priority": map[string]any{wSender: 257.0}, "rates": map[string]any{"withdrawal": map[string]any{"bps": 33.0, "flat": "2"}}}})
	built, err := wBuild(t, func(in *MemberWithdrawalInput) {
		in.Amount, in.Master, in.SenderState = "12345", master, wMember(master, wSender)
	})
	if err != nil {
		t.Fatal(err)
	}
	// floor(12345 * 33 / 10000) = floor(40.7385) = 40, + 2 flat.
	if built.Quote != (TenantQuote{Fee: "42", Total: "12387"}) {
		t.Fatalf("quote = %+v", built.Quote)
	}
	if built.ShardID != wSha(tenantMasterID+"tenant.shard.257") {
		t.Fatalf("shard = %s, want the priority shard 257", built.ShardID)
	}
	if !strings.Contains(mustCanonical(t, built), `"tenant":{"version":3}}}`) {
		t.Fatalf("tag: %s", mustCanonical(t, built))
	}
}

func TestMemberWithdrawalCapIsSignedAndOneBelowOrMalformedIsRefused(t *testing.T) {
	built, err := wBuild(t, func(in *MemberWithdrawalInput) { in.MaxFee = "207" })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mustCanonical(t, built), `"tenant":{"version":2,"maxFee":"207"}}}`) {
		t.Fatalf("cap not signed: %s", mustCanonical(t, built))
	}
	_, err = wBuild(t, func(in *MemberWithdrawalInput) { in.MaxFee = "206" })
	wantRefusal(t, err, ErrValidation, strings.Replace(wFeeText, "%s", "206", 1))
	_, err = wBuild(t, func(in *MemberWithdrawalInput) { in.MaxFee = "2.5" })
	wantRefusal(t, err, ErrValidation, "MaxTenantFee must be a whole-number string in the asset's smallest unit")
}

func TestMemberWithdrawalNoWithdrawalRateIsFeeZeroAndACapOfZeroIsValid(t *testing.T) {
	master := wMaster(tenantMasterID, map[string]any{"feeConfig": map[string]any{"version": 2.0, "shards": 4.0,
		"rates": map[string]any{"transfer": map[string]any{"bps": 100.0, "flat": "5"}}}})
	free, err := wBuild(t, func(in *MemberWithdrawalInput) { in.Master, in.SenderState = master, wMember(master, wSender) })
	if err != nil {
		t.Fatal(err)
	}
	if free.Quote != (TenantQuote{Fee: "0", Total: "10000"}) {
		t.Fatalf("quote = %+v", free.Quote)
	}
	if !strings.Contains(mustCanonical(t, free), `"$o":{"tenant":{"$stream":"`+wShard(tenantMasterID, wSender, 4)+`"}}`) {
		t.Fatal("the shard must still be named at fee 0")
	}
	zero, err := wBuild(t, func(in *MemberWithdrawalInput) {
		in.Master, in.SenderState, in.MaxFee = master, wMember(master, wSender), "0"
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mustCanonical(t, zero), `"tenant":{"version":2,"maxFee":"0"}}}`) {
		t.Fatalf("cap 0 not signed: %s", mustCanonical(t, zero))
	}
	_, err = wBuild(t, func(in *MemberWithdrawalInput) { in.MaxFee = "0" })
	wantRefusal(t, err, ErrValidation, strings.Replace(wFeeText, "%s", "0", 1))
}

func TestMemberWithdrawalSubSignsParentVersionAndRParentAndPaysBasePlusOverlay(t *testing.T) {
	sub := wSub(nil)
	built, err := wBuild(t, func(in *MemberWithdrawalInput) {
		in.TenantID, in.Master, in.Parent, in.SenderState = wSubID, sub, wMaster(tenantMasterID, nil), wMember(sub, wSender)
	})
	if err != nil {
		t.Fatal(err)
	}
	shard := wShard(wSubID, wSender, 2)
	want := `{"$contract":"` + wCT + `","$namespace":"varnir","$entry":"sign","$i":{"owner":{"$stream":"` + wSender +
		`","network":"SEP","token":"#native","amount":"10000","to":"` + wL1To + `","tenant":{"version":7,"parentVersion":2}}},` +
		`"$r":{"parent":"` + tenantMasterID + `"},"$o":{"tenant":{"$stream":"` + shard + `"}},"$expire":1800000000000}`
	if got := mustCanonical(t, built); got != want {
		t.Fatalf("tx\n got %s\nwant %s", got, want)
	}
	// base: the parent's withdrawal rate, 200 bps of 10000 + 7 = 207; overlay: 30 bps of 10000 + 1 = 31.
	if built.Quote != (TenantQuote{Base: "207", Overlay: "31", Fee: "238", Total: "10238"}) {
		t.Fatalf("quote = %+v", built.Quote)
	}
	if built.ShardID != shard || built.EntryLabel != tenantMasterID {
		t.Fatalf("shard %s, entry %s", built.ShardID, built.EntryLabel)
	}
}

func TestMemberWithdrawalRefusals(t *testing.T) {
	sub := wSub(nil)
	_, err := wBuild(t, func(in *MemberWithdrawalInput) {
		in.TenantID, in.Master, in.SenderState = wSubID, sub, wMember(sub, wSender)
	})
	wantRefusal(t, err, ErrNotFound, "The sub-tenant's parent master could not be read.")
	_, err = wBuild(t, func(in *MemberWithdrawalInput) {
		in.Master = wMaster(tenantMasterID, map[string]any{"signing": map[string]any{"mode": "live"}})
	})
	wantRefusal(t, err, ErrTenantNeedsGateway, "This tenant signs every operation (signing live): withdraw through the tenant gateway.")
	_, err = wBuild(t, func(in *MemberWithdrawalInput) { in.SenderState = map[string]any{} })
	wantRefusal(t, err, ErrTenantNotMember, "")
	_, err = wBuild(t, func(in *MemberWithdrawalInput) {
		in.Master = wMaster(tenantMasterID, map[string]any{"revokedBefore": 5.0})
	})
	wantRefusal(t, err, ErrTenantNotMember, "")
	_, err = wBuild(t, func(in *MemberWithdrawalInput) { in.Amount = "0" })
	wantRefusal(t, err, ErrValidation, "amount must be a positive whole-number string")
	_, err = wBuild(t, func(in *MemberWithdrawalInput) { in.TenantID = "nope" })
	wantRefusal(t, err, ErrValidation, "the tenancy id must be the 64-character hex id of a tenant master")
	_, err = wBuild(t, func(in *MemberWithdrawalInput) { in.Master = wMaster(tenantMasterID, map[string]any{"kind": "other"}) })
	wantRefusal(t, err, ErrNotFound, tenantMasterID+" is not a tenant stream")
	_, err = wBuild(t, func(in *MemberWithdrawalInput) { in.Master = wMaster(tenantMasterID, map[string]any{"feeConfig": nil}) })
	wantRefusal(t, err, ErrValidation, "The tenant has no usable fee config.")
}

func TestQuoteMemberFeePricesEitherOp(t *testing.T) {
	for _, c := range []struct {
		master, parent map[string]any
		op             string
		want           MemberFee
	}{
		{wMaster(tenantMasterID, nil), nil, "transfer", MemberFee{Fee: "105"}},
		{wMaster(tenantMasterID, nil), nil, "withdrawal", MemberFee{Fee: "207"}},
		{wSub(nil), wMaster(tenantMasterID, nil), "withdrawal", MemberFee{Base: "207", Overlay: "31", Fee: "238"}},
	} {
		got, err := QuoteMemberFee(c.master, c.parent, c.op, "10000")
		if err != nil || got != c.want {
			t.Errorf("%s: %+v, %v; want %+v", c.op, got, err, c.want)
		}
	}
}

// ---- Send to L1 against stubbed ledger nodes and a stubbed gateway ----

// newW2Harness is a client whose own record (with m) makes it a member of
// the tenancy, which charges rates.withdrawal 200 bps + 7. The gateway
// commits plain withdrawals; the nodes commit the member one.
func newW2Harness(t *testing.T, nodeDocs func(i int, docs map[string]map[string]any)) *tenantHarness {
	t.Helper()
	h := newTenantHarness(t, map[string]any{"feeConfig": map[string]any{"version": 2.0, "shards": 4.0, "rates": wRates()}}, nil, nodeDocs)
	withM(h, nil)
	h.gateway.post = func(string) string { return okReply }
	return h
}

func (h *tenantHarness) withdraw(opts SendOptions) (*SendResult, error) {
	opts.Settlement = SettlementL1
	return h.client.SendWithOptions(context.Background(), "sep", wL1To, wTiny, "", opts)
}

func (h *tenantHarness) entryNode() *ledgerNode {
	urls := make([]string, len(h.nodes))
	for i, n := range h.nodes {
		urls[i] = n.srv.URL
	}
	entry := EntryNodeOrder(urls, tenantMasterID)[0]
	for _, n := range h.nodes {
		if n.srv.URL == entry {
			return n
		}
	}
	return nil
}

func TestW2AMemberNamesItsShardAtTheTenantNodeAndReportsTheQuote(t *testing.T) {
	h := newW2Harness(t, nil)
	res, err := h.withdraw(SendOptions{})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if h.totalPosts() != 1 || h.entryNode().postedCount() != 1 || len(h.gateway.posts) != 0 {
		t.Fatalf("posts: %d at nodes (%d at the entry node), %d at the gateway; want one, at the entry node",
			h.totalPosts(), h.entryNode().postedCount(), len(h.gateway.posts))
	}
	shard := wShard(tenantMasterID, h.client.Identity, 4)
	body := sentTxs(h)[0]
	for _, want := range []string{
		`"$entry":"sign"`,
		`"amount":"10000","to":"` + wL1To + `","tenant":{"version":2}}}`,
		`"$r":{},"$o":{"tenant":{"$stream":"` + shard + `"}},"$expire":`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("sent %s lacks %s", body, want)
		}
	}
	if strings.Contains(body, `"id":"`+tenantMasterID) || strings.Contains(body, `"maxFee"`) {
		t.Errorf("sent %s names the tenancy id or a cap", body)
	}
	if res.Tenant == nil || res.Tenant.ShardID != shard || res.Tenant.Quote != (TenantQuote{Fee: "207", Total: "10207"}) {
		t.Fatalf("tenant = %+v", res.Tenant)
	}
	if res.SettledOn != "l1" || !res.Settled {
		t.Fatalf("result = %+v", res)
	}
}

func TestW2TheAdvisoryBalanceCheckCountsTheTenancyFee(t *testing.T) {
	cfg, _ := ChainConfig("sep")
	setup := func(h *tenantHarness) {
		// Total 11100, 1000 reserved by an open order: 10100 available. The
		// plain 10000 fits; 10000 + 207 does not.
		h.gateway.book = `[{"order":{"maker":"` + h.client.Identity + `","give":{"network":"` + cfg.LedgerCode +
			`","token":"#native","amount":"1000"}},"orderHash":"o1"}]`
		h.gateway.docs[h.client.Identity] = map[string]any{"layer2": map[string]any{
			cfg.LedgerCode: map[string]any{"#native": map[string]any{"balance": "11100"}}}}
	}
	h := newW2Harness(t, nil)
	setup(h)
	_, err := h.withdraw(SendOptions{})
	wantRefusal(t, err, ErrInsufficientBalance, "")
	if !strings.Contains(err.Error(), "amount 10207 exceeds the available balance of 10100") {
		t.Fatalf("err = %v, want the check on amount + fee", err)
	}
	if h.totalPosts() != 0 || len(h.gateway.posts) != 0 {
		t.Fatal("something was sent")
	}

	hub := newTenantHarness(t, nil, nil, nil) // no m: not a member, nothing to add
	hub.gateway.post = func(string) string { return okReply }
	setup(hub)
	if _, err := hub.withdraw(SendOptions{}); err != nil {
		t.Fatalf("the plain 10000 is within the 10100 available: %v", err)
	}
}

func TestW2MaxTenantFeeBoundsTheWithdrawalFee(t *testing.T) {
	h := newW2Harness(t, nil)
	if _, err := h.withdraw(SendOptions{MaxTenantFee: "300"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if body := sentTxs(h)[0]; !strings.Contains(body, `"tenant":{"version":2,"maxFee":"300"}}}`) {
		t.Fatalf("the cap is not signed as maxFee (and no id): %s", body)
	}
	// 105 is the transfer quote: it does not cover this withdrawal's 207.
	_, err := h.withdraw(SendOptions{MaxTenantFee: "105"})
	wantRefusal(t, err, ErrValidation, strings.Replace(wFeeText, "%s", "105", 1))
	_, err = h.withdraw(SendOptions{MaxTenantFee: "1e3"})
	wantRefusal(t, err, ErrValidation, "MaxTenantFee must be a whole-number string in the asset's smallest unit")
	if h.totalPosts() != 1 || len(h.gateway.posts) != 0 {
		t.Fatal("something was signed or sent after the first")
	}
}

func TestW2NotAMemberTheLedgerCountsSendsThePlainWithdrawal(t *testing.T) {
	for name, edit := range map[string]func(docs map[string]map[string]any, identity string){
		"no record": func(d map[string]map[string]any, id string) { d[id] = map[string]any{"_id": id, "_rev": "9-0"} },
		"no m": func(d map[string]map[string]any, id string) {
			d[id] = map[string]any{"_id": id, "_rev": "9-0", "tm": map[string]any{"h": tenantMemberHash(d[tenantMasterID], id), "issued": 1.0}}
		},
		"stopped": func(d map[string]map[string]any, _ string) {
			d[tenantMasterID] = wMaster(tenantMasterID, map[string]any{"suspended": true})
		},
		"live": func(d map[string]map[string]any, _ string) {
			d[tenantMasterID] = wMaster(tenantMasterID, map[string]any{"signing": map[string]any{"mode": "live"}})
		},
		"own stream absent": func(d map[string]map[string]any, id string) { delete(d, id) },
	} {
		h := newW2Harness(t, nil)
		for _, n := range h.nodes {
			edit(n.docs, h.client.Identity)
		}
		res, err := h.withdraw(SendOptions{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if h.totalPosts() != 0 || len(h.gateway.posts) != 1 {
			t.Fatalf("%s: %d node posts, %d gateway posts; want the plain one at the gateway", name, h.totalPosts(), len(h.gateway.posts))
		}
		if body := h.gateway.posts[0]; strings.Contains(body, `"$o"`) || strings.Contains(body, `"tenant"`) {
			t.Fatalf("%s: the plain withdrawal names a shard: %s", name, body)
		}
		if res.Tenant != nil {
			t.Fatalf("%s: Tenant = %+v", name, res.Tenant)
		}
	}
}

func TestW2AHubUsersCapIsIgnored(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil) // no m
	h.gateway.post = func(string) string { return okReply }
	res, err := h.withdraw(SendOptions{MaxTenantFee: "0"})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(h.gateway.posts) != 1 || strings.Contains(h.gateway.posts[0], `"$o"`) || res.Tenant != nil {
		t.Fatalf("posts %v, tenant %+v", h.gateway.posts, res.Tenant)
	}
}

func TestW2SwitchOffPlainOnceThenRememberedThenSwitchOnRebuildsWithTheShard(t *testing.T) {
	h := newW2Harness(t, nil)
	for _, n := range h.nodes {
		n.answers = []string{rejectReply(wOff)}
	}
	first, err := h.withdraw(SendOptions{})
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	if h.totalPosts() != 1 || len(h.gateway.posts) != 1 {
		t.Fatalf("first: %d shard-naming, %d plain posts; want 1 and 1", h.totalPosts(), len(h.gateway.posts))
	}
	if !strings.Contains(sentTxs(h)[0], `"$o":{"tenant"`) || strings.Contains(h.gateway.posts[0], `"$o"`) {
		t.Fatal("first: want the shard-naming one, then the plain one")
	}
	if first.Tenant != nil {
		t.Fatal("first: no tenancy fee was charged")
	}
	if !h.client.tagFreeOffActive(mustTmKey(t, h)) {
		t.Fatal("first: the switch-off was not remembered")
	}

	// Remembered: plain, and only this identity's own stream is read.
	readsBefore := h.nodes[0].reads
	if _, err := h.withdraw(SendOptions{}); err != nil {
		t.Fatalf("second: %v", err)
	}
	if h.totalPosts() != 1 || len(h.gateway.posts) != 2 || strings.Contains(h.gateway.posts[1], `"$o"`) {
		t.Fatalf("second: %d shard-naming, %d plain posts; want only a plain one more", h.totalPosts(), len(h.gateway.posts))
	}
	if h.nodes[0].reads != readsBefore+1 {
		t.Fatalf("second: reads %d -> %d: want only its own stream", readsBefore, h.nodes[0].reads)
	}

	// The switch then turned on: the plain one is refused "name its shard",
	// the memory cleared, and the withdrawal rebuilt with the shard in the
	// same call.
	for _, n := range h.nodes {
		n.mu.Lock()
		n.answers = nil
		n.mu.Unlock()
	}
	h.gateway.post = func(string) string { return rejectReply(wNameIt) }
	third, err := h.withdraw(SendOptions{})
	if err != nil {
		t.Fatalf("third: %v", err)
	}
	if len(h.gateway.posts) != 3 || h.totalPosts() != 2 || !strings.Contains(sentTxs(h)[1], `"$o":{"tenant"`) {
		t.Fatalf("third: %d plain, %d shard-naming posts; want one plain refused then one naming the shard", len(h.gateway.posts), h.totalPosts())
	}
	if third.Tenant == nil || third.Tenant.Quote.Fee != "207" {
		t.Fatalf("third: Tenant = %+v", third.Tenant)
	}
	if h.client.tagFreeOffActive(mustTmKey(t, h)) {
		t.Fatal("third: the memory was not cleared")
	}
}

func TestW2ACapDoesNotSkipTheWithdrawalMemory(t *testing.T) {
	// Unlike a transfer, the capped withdrawal names no id either.
	h := newW2Harness(t, nil)
	h.client.rememberTagFreeOff(mustTmKey(t, h))
	res, err := h.withdraw(SendOptions{MaxTenantFee: "300"})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if h.totalPosts() != 0 || len(h.gateway.posts) != 1 || strings.Contains(h.gateway.posts[0], `"$o"`) || res.Tenant != nil {
		t.Fatalf("%d shard-naming, %d plain posts: want the plain one only", h.totalPosts(), len(h.gateway.posts))
	}
}

func TestW2SwitchOnRefusingThePlainRetryReturnsTheFirstRefusal(t *testing.T) {
	h := newW2Harness(t, nil)
	for _, n := range h.nodes {
		n.answers = []string{rejectReply(wOff)}
	}
	h.gateway.post = func(string) string { return rejectReply(wNameIt) }
	_, err := h.withdraw(SendOptions{})
	if err == nil || !strings.Contains(err.Error(), "needs tag-free fees") {
		t.Fatalf("err = %v, want the first refusal", err)
	}
	if h.totalPosts() != 1 || len(h.gateway.posts) != 1 {
		t.Fatalf("%d shard-naming, %d plain posts; want 1 and 1", h.totalPosts(), len(h.gateway.posts))
	}
}

func TestW2AnyOtherRefusalIsNotRetried(t *testing.T) {
	h := newW2Harness(t, nil)
	for _, n := range h.nodes {
		n.answers = []string{rejectReply("Part-Balance to low : 1 < 2")}
	}
	if _, err := h.withdraw(SendOptions{}); err == nil || !strings.Contains(err.Error(), "Part-Balance") {
		t.Fatalf("err = %v", err)
	}
	if h.totalPosts() != 1 || len(h.gateway.posts) != 0 {
		t.Fatalf("%d shard-naming, %d plain posts; want one write only", h.totalPosts(), len(h.gateway.posts))
	}
}

func TestW2AfterATransportFailureThereIsNeverAPlainRetry(t *testing.T) {
	h := newW2Harness(t, nil)
	entry := h.entryNode()
	for _, n := range h.nodes {
		if n == entry {
			n.srv.Close() // the entry node drops the send: it may have committed
		} else {
			n.answers = []string{rejectReply(wOff)}
		}
	}
	_, err := h.withdraw(SendOptions{})
	var rej *Error
	if !errors.As(err, &rej) || !rej.AfterTransportFailure {
		t.Fatalf("err = %v, want the rejection flagged AfterTransportFailure", err)
	}
	if len(h.gateway.posts) != 0 {
		t.Fatalf("a plain withdrawal was sent after a transport failure: %v", h.gateway.posts)
	}
	for _, body := range sentTxs(h) {
		if !strings.Contains(body, `"$o":{"tenant"`) {
			t.Fatalf("a node got a plain withdrawal: %s", body)
		}
	}
}

func TestW2AStaleMemoryWithNoTenancyOnTheFreshReadReturnsTheRefusal(t *testing.T) {
	h := newW2Harness(t, nil)
	h.client.rememberTagFreeOff(mustTmKey(t, h))
	h.gateway.post = func(string) string {
		// The member left meanwhile: its record no longer names a tenancy.
		for _, n := range h.nodes {
			n.mu.Lock()
			delete(n.docs[h.client.Identity]["tm"].(map[string]any), "m")
			n.mu.Unlock()
		}
		return rejectReply(wNameIt)
	}
	res, err := h.withdraw(SendOptions{})
	if err == nil || res != nil || !strings.Contains(err.Error(), "name its shard") {
		t.Fatalf("res, err = %v, %v: want the refusal", res, err)
	}
	if len(h.gateway.posts) != 1 || h.totalPosts() != 0 {
		t.Fatalf("%d plain, %d shard-naming posts: want no second send", len(h.gateway.posts), h.totalPosts())
	}
	if h.client.tagFreeOffTm != "" {
		t.Fatal("the memory was not cleared")
	}
}

func TestW2AnUnreadableTenancyIsAReadFailureNamingTheWithdrawal(t *testing.T) {
	// 2-2 split on the tenant master: no quorum.
	h := newW2Harness(t, func(i int, docs map[string]map[string]any) {
		if i >= 2 {
			stale := map[string]any{}
			for k, v := range docs[tenantMasterID] {
				stale[k] = v
			}
			stale["_rev"] = "4-stale"
			docs[tenantMasterID] = stale
		}
	})
	_, err := h.withdraw(SendOptions{})
	wantRefusal(t, err, ErrTenantReadFailed, "")
	if !strings.Contains(err.Error(), "so whether this withdrawal carries its tenancy fee is unknown. Nothing was signed.") {
		t.Fatalf("err = %v", err)
	}
	if h.totalPosts() != 0 || len(h.gateway.posts) != 0 {
		t.Fatal("something was sent")
	}
}

// ---- QuoteTenantFee ----

func TestQuoteTenantFeeQuotesBothOpsForAMemberAndNilForAHubSender(t *testing.T) {
	h := newW2Harness(t, nil)
	ctx := context.Background()
	id := h.client.Identity
	q, err := h.client.QuoteTenantFee(ctx, "10000")
	if err != nil {
		t.Fatal(err)
	}
	want := TenantFeeQuote{TenantID: tenantMasterID, ShardID: wShard(tenantMasterID, id, 4),
		Transfer: MemberFee{Fee: "105"}, Withdrawal: MemberFee{Fee: "207"}}
	if q == nil || *q != want {
		t.Fatalf("quote = %+v, want %+v", q, want)
	}

	// A member of a sub with a transfer rate only, under that parent.
	sub := wSub(map[string]any{"feeConfig": map[string]any{"version": 7.0, "shards": 2.0,
		"rates": map[string]any{"transfer": map[string]any{"bps": 30.0, "flat": "1"}}}})
	for _, n := range h.nodes {
		n.mu.Lock()
		n.docs[wSubID] = sub
		n.docs[id] = map[string]any{"_id": id, "_rev": "9-1", "tm": map[string]any{
			"h": tenantMemberHash(sub, id), "issued": float64(time.Now().UnixMilli() - 1000), "m": wSubID}}
		n.mu.Unlock()
	}
	q, err = h.client.QuoteTenantFee(ctx, "10000")
	if err != nil {
		t.Fatal(err)
	}
	want = TenantFeeQuote{TenantID: wSubID, ShardID: wShard(wSubID, id, 2),
		Transfer:   MemberFee{Base: "105", Overlay: "31", Fee: "136"},
		Withdrawal: MemberFee{Base: "207", Overlay: "0", Fee: "207"}}
	if q == nil || *q != want {
		t.Fatalf("sub quote = %+v, want %+v", q, want)
	}

	for _, n := range h.nodes {
		n.mu.Lock()
		n.docs[id] = map[string]any{"_id": id, "_rev": "9-2"}
		n.mu.Unlock()
	}
	if q, err := h.client.QuoteTenantFee(ctx, "10000"); q != nil || err != nil {
		t.Fatalf("no tm: %+v, %v; want nil, nil", q, err)
	}
	_, err = h.client.QuoteTenantFee(ctx, "1.5")
	wantRefusal(t, err, ErrValidation, "amountRaw must be a whole-number string in the smallest unit of the asset sent.")
	if h.totalPosts() != 0 || len(h.gateway.posts) != 0 {
		t.Fatal("quoting signed or sent something")
	}
}

func TestQuoteTenantFeeIgnoresTheSwitchOffMemory(t *testing.T) {
	h := newW2Harness(t, nil)
	h.client.rememberTagFreeOff(mustTmKey(t, h))
	q, err := h.client.QuoteTenantFee(context.Background(), "10000")
	if err != nil || q == nil || q.Withdrawal != (MemberFee{Fee: "207"}) {
		t.Fatalf("quote = %+v, %v", q, err)
	}
}

func TestQuoteTenantFeeAnUnusableFeeConfigIsAValidationError(t *testing.T) {
	h := newW2Harness(t, nil)
	for _, n := range h.nodes {
		n.docs[tenantMasterID]["feeConfig"] = map[string]any{"version": 2.0, "shards": 4.0,
			"rates": map[string]any{"withdrawal": map[string]any{"bps": 200.0, "flat": "x"}}}
	}
	_, err := h.client.QuoteTenantFee(context.Background(), "10000")
	wantRefusal(t, err, ErrValidation, "")
	if !strings.HasPrefix(err.(*Error).Message, "This identity's tenancy fee cannot be quoted: ") {
		t.Fatalf("err = %v", err)
	}
}
