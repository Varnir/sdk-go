package varnir

// Tag-free tenancy fees, client side (plan B7; review M3/M4/R2 in
// the backlog): the shared identityTenancy / switchOffRefusals /
// escrowShards vectors, the TransferOnLedger auto path (no Tenant) and the
// confirm naming an escrowed fee's shard.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

type tenantFeeVectors struct {
	IdentityTenancy []struct {
		Name  string `json:"name"`
		Input struct {
			SenderID    string         `json:"senderId"`
			SenderState map[string]any `json:"senderState"`
			Master      map[string]any `json:"master"`
			Parent      map[string]any `json:"parent"`
		} `json:"input"`
		Expected struct {
			MembershipTenancyID *string `json:"membershipTenancyId"`
			TenantID            *string `json:"tenantId"`
		} `json:"expected"`
	} `json:"identityTenancy"`
	SwitchOffRefusals []struct {
		Message  string `json:"message"`
		Expected bool   `json:"expected"`
	} `json:"switchOffRefusals"`
	FeeShapes []struct {
		Name     string `json:"name"`
		Build    string `json:"build"`
		QuoteFee string `json:"quoteFee"`
		MaxFee   string `json:"maxFee"`
		Expected struct {
			Tx          json.RawMessage `json:"tx"`
			CanonicalTx string          `json:"canonicalTx"`
			Error       string          `json:"error"`
		} `json:"expected"`
	} `json:"feeShapes"`
	Builds []struct {
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	} `json:"builds"`
	EscrowShards []struct {
		Name     string         `json:"name"`
		Proposal map[string]any `json:"proposal"`
		Expected *string        `json:"expected"`
	} `json:"escrowShards"`
}

func strOrEmpty(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestTenantFeeVectorsMatchTheReference(t *testing.T) {
	raw, err := os.ReadFile("testdata/tenant-tag.json")
	if err != nil {
		t.Fatalf("reading testdata/tenant-tag.json: %v (run copy-vectors.sh)", err)
	}
	var v tenantFeeVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.IdentityTenancy) != 28 || len(v.SwitchOffRefusals) != 8 || len(v.EscrowShards) != 7 || len(v.FeeShapes) != 13 {
		t.Fatalf("vector counts %d/%d/%d/%d, want 28/8/7/13", len(v.IdentityTenancy), len(v.SwitchOffRefusals), len(v.EscrowShards), len(v.FeeShapes))
	}
	for _, c := range v.FeeShapes {
		var input json.RawMessage
		for _, b := range v.Builds {
			if b.Name == c.Build {
				input = b.Input
			}
		}
		built, err := BuildMembershipTransfer(buildInputFromVector(t, input))
		if err != nil {
			t.Fatalf("%s: build: %v", c.Name, err)
		}
		shaped, err := FeeBoundShape(built.Tx, c.QuoteFee, c.MaxFee)
		if c.Expected.Error != "" {
			if err == nil || string(codeOf(t, err)) != c.Expected.Error {
				t.Errorf("%s: want %s, got %v", c.Name, c.Expected.Error, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		got, _ := al.CanonicalJSON(shaped)
		var want bytes.Buffer
		json.Compact(&want, c.Expected.Tx)
		if got != want.String() {
			t.Errorf("%s: tx bytes differ\n got: %s\nwant: %s", c.Name, got, want.String())
		}
		var decoded any
		json.Unmarshal([]byte(got), &decoded)
		if sorted, _ := CanonicalJSONSorted(decoded); sorted != c.Expected.CanonicalTx {
			t.Errorf("%s: canonicalTx differs", c.Name)
		}
	}
	tagged := 0
	for _, c := range v.IdentityTenancy {
		if got := MembershipTenancyID(c.Input.SenderState); got != strOrEmpty(c.Expected.MembershipTenancyID) {
			t.Errorf("%s: MembershipTenancyID = %q, want %q", c.Name, got, strOrEmpty(c.Expected.MembershipTenancyID))
		}
		got := IdentityTenancy(c.Input.SenderID, c.Input.SenderState, c.Input.Master, c.Input.Parent)
		if got != strOrEmpty(c.Expected.TenantID) {
			t.Errorf("%s: IdentityTenancy = %q, want %q", c.Name, got, strOrEmpty(c.Expected.TenantID))
		}
		if got != "" {
			tagged++
		}
	}
	if tagged != 4 {
		t.Errorf("%d tagging cases, want 4", tagged)
	}
	for _, c := range v.SwitchOffRefusals {
		if IsSwitchOffTagRefusal(c.Message) != c.Expected {
			t.Errorf("IsSwitchOffTagRefusal(%q) != %v", c.Message, c.Expected)
		}
	}
	for _, c := range v.EscrowShards {
		if got := ProposalEscrowShard(c.Proposal); got != strOrEmpty(c.Expected) {
			t.Errorf("%s: ProposalEscrowShard = %q", c.Name, got)
		}
	}
}

// withM gives the harness member's record the tenancy id (tm.m) on every node.
func withM(h *tenantHarness, extra map[string]any) {
	for _, n := range h.nodes {
		tm := n.docs[h.client.Identity]["tm"].(map[string]any)
		tm["m"] = tenantMasterID
		for k, v := range extra {
			tm[k] = v
		}
	}
}

func sentTxs(h *tenantHarness) []string {
	var out []string
	for _, n := range h.nodes {
		out = append(out, n.posted...)
	}
	return out
}

func TestNoTenantAMemberWithNoCapSendsTheTagFreeForm(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	withM(h, nil)
	res, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
	if err != nil {
		t.Fatalf("TransferOnLedger: %v", err)
	}
	if res.Tenant == nil || res.Tenant.Quote.Fee != "1000000000005" {
		t.Fatalf("tenant = %+v", res.Tenant)
	}
	sent := sentTxs(h)
	if len(sent) != 1 {
		t.Fatalf("%d posts, want 1", len(sent))
	}
	// No cap: no id and no bound filled in (the ledger refuses a fee above 3% of the amount), no $r.tenant.
	for _, want := range []string{
		`"tenant":{"version":2}`,
		`"tenant":{"$stream":"` + res.Tenant.ShardID + `"}`,
	} {
		if !strings.Contains(sent[0], want) {
			t.Errorf("sent %s lacks %s", sent[0], want)
		}
	}
	if strings.Contains(sent[0], `"$r"`) || strings.Contains(sent[0], `"maxFee"`) {
		t.Errorf("sent %s carries $r or maxFee", sent[0])
	}
}

func TestNoTenantNonMembersSendUntaggedAsBefore(t *testing.T) {
	for name, setup := range map[string]struct {
		master map[string]any
		tm     map[string]any
		noM    bool
	}{
		"no m":     {noM: true},
		"revoked":  {master: map[string]any{"revokedBefore": float64(time.Now().UnixMilli())}},
		"stopped":  {master: map[string]any{"suspended": true}},
		"live":     {master: map[string]any{"signing": map[string]any{"mode": "live"}}},
		"bad hash": {tm: map[string]any{"h": strings.Repeat("f", 64)}},
	} {
		h := newTenantHarness(t, setup.master, nil, nil)
		if !setup.noM {
			withM(h, setup.tm)
		}
		// Untagged goes to the gateway, which the stub refuses: nothing reaches a node.
		res, _ := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
		if h.totalPosts() != 0 || (res != nil && res.Tenant != nil) {
			t.Errorf("%s: a tagged transfer was sent", name)
		}
	}
}

func TestNoTenantAFeeAboveTheOneShownIsRefusedBeforeSigning(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	withM(h, nil)
	_, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{MaxTenantFee: "1000000000004"})
	if codeOf(t, err) != ErrValidation || h.totalPosts() != 0 {
		t.Fatalf("err = %v, posts = %d", err, h.totalPosts())
	}
	if _, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{MaxTenantFee: "2000000000000"}); err != nil {
		t.Fatalf("a cap above the fee: %v", err)
	}
	// A cap goes through as maxFee, in the tagged form (id, $r.tenant while copies are not all current).
	sent := sentTxs(h)
	for _, want := range []string{
		`"tenant":{"id":"` + tenantMasterID + `","version":2,"maxFee":"2000000000000"}`,
		`"$r":{"tenant":"` + tenantMasterID + `"}`,
	} {
		if !strings.Contains(sent[0], want) {
			t.Errorf("sent %s lacks %s", sent[0], want)
		}
	}
}

func rejectReply(message string) string {
	b, _ := json.Marshal(map[string]any{"$umid": strings.Repeat("e", 64), "$summary": map[string]any{"commit": 0, "errors": []string{message}}})
	return string(b)
}

func TestNoTenantASwitchOffRefusalIsRetriedUntaggedOnce(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	withM(h, nil)
	for _, n := range h.nodes {
		n.answers = []string{rejectReply("Tenants - a key with a spending policy cannot send a tenant-tagged transfer")}
	}
	_, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
	// The untagged retry goes to the gateway (the stub refuses it): the error is
	// that one, not the switch-off refusal, and only one tagged post was made.
	if err == nil || strings.Contains(err.Error(), "spending policy") {
		t.Fatalf("err = %v, want the untagged retry's own failure", err)
	}
	if h.totalPosts() != 1 {
		t.Fatalf("%d tagged posts, want 1", h.totalPosts())
	}
	// A tenancy the caller named is never retried: the refusal comes back as is.
	_, err = h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{Tenant: &TenantRef{ID: tenantMasterID}})
	if err == nil || !strings.Contains(err.Error(), "spending policy") {
		t.Fatalf("named tenancy: err = %v", err)
	}
}

func TestConfirmNamesTheEscrowedTenancyFeeShard(t *testing.T) {
	shard := strings.Repeat("5", 64)
	for state, named := range map[string]bool{"held": true, "paid": false} {
		rec := newRecorder(map[string]string{
			"/console/stream/PROPXFER": `{"requiresTreasury":true,"umid":"UMIDRAISE","entry":"transfer",` +
				`"request":{"$stream":"` + vecIdentity + `","network":"TRX-NILE","token":"#native","amount":"1500000"},` +
				`"recipient":{"stream":"` + vecOther + `"},"tenantFee":{"state":"` + state + `","shard":"` + shard + `","fee":"12"},` +
				`"proposedBy":"` + strings.Repeat("f", 64) + `","expiresAt":"2099-01-01T00:00:00.000Z"}`,
			"/console/stream/" + vecIdentity + "%3Astream": `{"authorities":[{"public":"` + vecOwnWireKey +
				`","type":"secp256k1","stake":80,"label":"treasury"}]}`,
			"/console/stream/" + vecIdentity: `{"restrictions":{}}`,
		})
		c := vectorClient(t, rec)
		if _, err := c.ConfirmTransfer(context.Background(), "PROPXFER"); err != nil {
			t.Fatalf("%s: %v", state, err)
		}
		var body string
		for _, r := range rec.requests {
			if r.Verb == "POST" && strings.Contains(r.Body, `"approved"`) {
				body = r.Body
			}
		}
		want := `"$o":{"approved":{"$stream":"PROPXFER"},"to":{"$stream":"` + vecOther + `"}`
		if named {
			want += `,"tenant":{"$stream":"` + shard + `"}}`
		} else {
			want += `}`
		}
		if !strings.Contains(body, want) {
			t.Errorf("%s: confirm %s lacks %s", state, body, want)
		}
	}
}

func TestNoTenantASwitchOffRefusalAfterATransportFailureIsNeverRetriedUntagged(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	withM(h, nil)
	urls := make([]string, len(h.nodes))
	for i, n := range h.nodes {
		urls[i] = n.srv.URL
	}
	entry := EntryNodeOrder(urls, tenantMasterID)[0]
	for _, n := range h.nodes {
		if n.srv.URL == entry {
			n.srv.Close() // the entry node drops the tagged send: it may have committed
		} else {
			n.answers = []string{rejectReply("Tenants - a key with a spending policy cannot send a tenant-tagged transfer")}
		}
	}
	_, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{MaxTenantFee: "2000000000000"})
	var rej *Error
	if !errors.As(err, &rej) || !rej.AfterTransportFailure {
		t.Fatalf("err = %v, want the rejection flagged AfterTransportFailure", err)
	}
	for _, body := range sentTxs(h) {
		if !strings.Contains(body, `"tenant":{"id"`) {
			t.Fatalf("an untagged retry was sent after a transport failure: %s", body)
		}
	}
}

func TestNoTenantASwitchOffRefusalIsRememberedForTheSameTm(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	withM(h, nil)
	for _, n := range h.nodes {
		n.answers = []string{rejectReply("Tenants - a shard named without a tenant id needs tag-free fees (tenantFeeFromIdentity), which are not on")}
	}
	// The retry goes to the gateway, which the stub refuses: the memory is set only when the untagged send succeeds.
	_, _ = h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
	if h.client.tagFreeOffActive(h.client.tagFreeOffTm) {
		t.Fatal("remembered although the untagged retry failed")
	}
	h.client.rememberTagFreeOff(mustTmKey(t, h))
	before := h.totalPosts()
	readsBefore := h.nodes[0].reads
	_, _ = h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
	if h.totalPosts() != before {
		t.Fatal("a tagged send was made while the switch-off refusal is remembered")
	}
	if h.nodes[0].reads != readsBefore+1 {
		t.Fatalf("reads %d -> %d: want only its own stream", readsBefore, h.nodes[0].reads)
	}
	// A changed membership record ends it: tagged again.
	withM(h, map[string]any{"issued": float64(7)})
	_, _ = h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
	if h.totalPosts() == before {
		t.Fatal("a changed tm should end the memory and tag again")
	}
}

const okReply = `{"$umid":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","$summary":{"commit":1},"$streams":{"new":[],"updated":[]}}`

func TestNoTenantASuccessfulUntaggedRetrySetsTheMemory(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	withM(h, nil)
	for _, n := range h.nodes {
		n.answers = []string{rejectReply("Tenants - a shard named without a tenant id needs tag-free fees (tenantFeeFromIdentity), which are not on")}
	}
	h.gateway.post = func(string) string { return okReply }
	if _, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", ""); err != nil {
		t.Fatalf("TransferOnLedger: %v", err)
	}
	if h.totalPosts() != 1 || len(h.gateway.posts) != 1 {
		t.Fatalf("posts: %d tagged, %d untagged; want 1 and 1", h.totalPosts(), len(h.gateway.posts))
	}
	readsBefore := h.nodes[0].reads
	if _, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", ""); err != nil {
		t.Fatalf("second TransferOnLedger: %v", err)
	}
	if h.totalPosts() != 1 {
		t.Fatal("a tagged send was made after a successful untagged retry: the memory was not set")
	}
	if h.nodes[0].reads != readsBefore+1 {
		t.Fatalf("reads %d -> %d: want only its own stream", readsBefore, h.nodes[0].reads)
	}
	if len(h.gateway.posts) != 2 {
		t.Fatalf("%d untagged posts, want 2", len(h.gateway.posts))
	}
}

func TestNoTenantTheSwitchTurnedOnDuringTheMemoryIsSentTaggedInTheSameCall(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	withM(h, nil)
	h.client.rememberTagFreeOff(mustTmKey(t, h))
	h.gateway.post = func(string) string {
		return rejectReply("Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)")
	}
	res, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
	if err != nil {
		t.Fatalf("TransferOnLedger: %v", err)
	}
	if len(h.gateway.posts) != 1 || h.totalPosts() != 1 {
		t.Fatalf("posts: %d untagged, %d tagged; want the untagged refusal then one tagged send", len(h.gateway.posts), h.totalPosts())
	}
	if body := sentTxs(h)[0]; !strings.Contains(body, `"tenant":{"$stream"`) {
		t.Fatalf("the in-call retry is not tagged: %s", body)
	}
	if res.Tenant == nil {
		t.Fatal("the tenancy fee is not reported")
	}
	if h.client.tagFreeOffActive(mustTmKey(t, h)) {
		t.Fatal("the memory was not cleared")
	}
	if _, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", ""); err != nil {
		t.Fatalf("next TransferOnLedger: %v", err)
	}
	if h.totalPosts() != 2 || len(h.gateway.posts) != 1 {
		t.Fatalf("next send: %d tagged, %d untagged; want it tagged straight away", h.totalPosts(), len(h.gateway.posts))
	}
}

func TestNoTenantACapSkipsTheSwitchOffMemory(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	withM(h, nil)
	h.client.rememberTagFreeOff(mustTmKey(t, h))
	res, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "", LedgerTransferOptions{MaxTenantFee: "2000000000000"})
	if err != nil {
		t.Fatalf("TransferOnLedger: %v", err)
	}
	if h.totalPosts() != 1 || len(h.gateway.posts) != 0 || res.Tenant == nil {
		t.Fatalf("%d tagged, %d untagged posts: want the capped send tagged", h.totalPosts(), len(h.gateway.posts))
	}
	if body := sentTxs(h)[0]; !strings.Contains(body, `"tenant":{"id"`) {
		t.Fatalf("not the capped form: %s", body)
	}
}

func TestNoTenantTheDoubleSendGuardUnderTheMemory(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	h := newTenantHarness(t, nil, nil, nil)
	h.client.Transport.Nodes = []string{dead.URL, h.gateway.srv.URL}
	withM(h, nil)
	h.client.rememberTagFreeOff(mustTmKey(t, h))
	h.gateway.post = func(string) string {
		return rejectReply("Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)")
	}
	_, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
	var rej *Error
	if !errors.As(err, &rej) || !rej.AfterTransportFailure || !strings.Contains(rej.Message, "name its shard") {
		t.Fatalf("err = %v, want the refusal flagged AfterTransportFailure", err)
	}
	if len(h.gateway.posts) != 1 || h.totalPosts() != 0 {
		t.Fatalf("%d untagged, %d tagged posts: want one untagged and no tagged", len(h.gateway.posts), h.totalPosts())
	}
	if h.client.tagFreeOffActive(mustTmKey(t, h)) {
		t.Fatal("the memory was not cleared")
	}
}

func TestNoTenantTheFreshReadFindingNoTenancyReturnsTheRefusal(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	withM(h, nil)
	h.client.rememberTagFreeOff(mustTmKey(t, h))
	h.gateway.post = func(string) string {
		// The member left meanwhile: its record no longer names a tenancy.
		for _, n := range h.nodes {
			n.mu.Lock()
			delete(n.docs[h.client.Identity]["tm"].(map[string]any), "m")
			n.mu.Unlock()
		}
		return rejectReply("Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)")
	}
	res, err := h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
	if err == nil || res != nil || !strings.Contains(err.Error(), "name its shard") {
		t.Fatalf("res, err = %v, %v: want the refusal, not nil, nil", res, err)
	}
	if len(h.gateway.posts) != 1 || h.totalPosts() != 0 {
		t.Fatalf("%d untagged, %d tagged posts: want no second send", len(h.gateway.posts), h.totalPosts())
	}
}

func mustTmKey(t *testing.T, h *tenantHarness) string {
	t.Helper()
	key, err := CanonicalJSONSorted(h.nodes[0].docs[h.client.Identity]["tm"])
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestNoTenantAnUnbuildableTenancyConfigIsSentUntagged(t *testing.T) {
	h := newTenantHarness(t, nil, nil, nil)
	withM(h, nil)
	for _, n := range h.nodes {
		n.docs[tenantMasterID]["feeConfig"] = map[string]any{"version": 2.0, "shards": 4.0,
			"priority": map[string]any{h.client.Identity: 3.0}, "rates": map[string]any{"transfer": map[string]any{"bps": 100.0, "flat": "5"}}}
	}
	_, _ = h.client.TransferOnLedger(context.Background(), "sep", tenantPayee, "0.0001", "")
	if h.totalPosts() != 0 {
		t.Fatal("a tagged send was made for an unbuildable tenancy config")
	}
}
