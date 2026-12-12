package varnir

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// What requests.json CANNOT pin, tested here instead so the gap is covered
// rather than merely acknowledged.
//
// The recorder stubs fetch and throws, so any request a method would make
// AFTER its first one was never recorded. Three writes fall in that hole -
// the confirm, the void, and the ownership claim - and all three move money
// or ownership. They are transcribed from the reference, so these tests are
// weaker evidence than a vector: they prove this port does what was
// transcribed, not that the transcription is right. That is exactly why they
// carry the field order literally rather than rebuilding it.

func TestConfirmAndVoidShapesMatchTheReference(t *testing.T) {
	const contract = "088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f@1"
	request := ProposalRequest{Network: "TRX-NILE", Token: "#native", Amount: "1500000", To: vecAddress}

	confirm, err := Canonical(ConfirmTransferTx(vecIdentity, "PROP123", request, "", contract, "varnir", vecExpire))
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	// $entry is "sign", not "confirm" - the contract overwrites it from the
	// proposal's own stored entry. The terms are restated and then ignored;
	// $o.approved is the slot the confirm machinery reads.
	wantConfirm := `{"$contract":"` + contract + `","$namespace":"varnir","$entry":"sign","$i":{"owner":` +
		`{"$stream":"` + vecIdentity + `","network":"TRX-NILE","token":"#native","amount":"1500000","to":"` + vecAddress + `"}},` +
		`"$o":{"approved":{"$stream":"PROP123"}},"$r":{},"$expire":1800000000000}`
	if confirm != wantConfirm {
		t.Errorf("the confirm shape has drifted from the reference:\n got  %s\n want %s", confirm, wantConfirm)
	}

	void, err := Canonical(VoidTransferTx(vecIdentity, "PROP123", contract, "varnir", vecExpire))
	if err != nil {
		t.Fatalf("void: %v", err)
	}
	// $o.proposal, NOT $o.approved, and no amount/network/token/to at all: a
	// void moves no money and must not be readable as a confirm.
	wantVoid := `{"$contract":"` + contract + `","$namespace":"varnir","$entry":"void","$i":{"owner":` +
		`{"$stream":"` + vecIdentity + `"}},"$o":{"proposal":{"$stream":"PROP123"}},"$r":{},"$expire":1800000000000}`
	if void != wantVoid {
		t.Errorf("the void shape has drifted from the reference:\n got  %s\n want %s", void, wantVoid)
	}
	if strings.Contains(void, "approved") {
		t.Error("the void names $o.approved, which is the confirm machinery's own slot")
	}
}

// A claimed wallet that is never assigned is a wallet nobody owns. The
// recorder's claim came back empty, so requests.json pins the claim alone -
// this covers the write that follows a claim that succeeds.
func TestCreateWalletAssignsOwnershipItself(t *testing.T) {
	vectors := loadRequests(t)
	rec := newRecorder(map[string]string{
		"/pregen-pool/claim": `{"id":"W1","address":"` + vecAddress + `","key_method":"standard"}`,
	})
	client := vectorClient(t, rec)

	wallet, err := client.CreateWallet(context.Background(), "niles", "")
	if err != nil {
		t.Fatalf("CreateWallet: %v", err)
	}
	if wallet.ID != "W1" || wallet.Address != vecAddress || wallet.Chain != "niles" {
		t.Errorf("wallet = %+v", *wallet)
	}
	if len(rec.requests) != 2 {
		t.Fatalf("a successful claim made %d requests, want the claim and the assignment: %s",
			len(rec.requests), describe(rec.requests))
	}
	if got := rec.requests[0].Path; got != "/pregen-pool/claim/niles/trx/standard?identity="+vecIdentity {
		t.Errorf("claimed from %q", got)
	}

	// The owner is an INPUT: AssignOwner's vote() reads $i.owner, so the
	// owner's own signature is what establishes ownership. Nothing
	// server-side decides who owns what.
	want := `{"$sigs":{"{identity}":"{sig}"},"$tx":{"$contract":"` + vecAssignContract + `@1","$namespace":"varnir",` +
		`"$i":{"owner":{"$stream":"{identity}","personal":true}},"$o":{"wallet":{"$stream":"W1"}},"$expire":"{expire}"}}`
	if got := normaliseBody(t, rec.requests[1].Body, vectors); got != want {
		t.Errorf("the ownership assignment has drifted from the reference:\n got  %s\n want %s", got, want)
	}
}

// A :volatile document holds key-share material. The gateway blocks these
// too, but refusing here means a bug that feeds one into a read never puts a
// key share on the wire at all - so the test is that NO REQUEST IS MADE, not
// merely that an error comes back.
func TestAVolatileStreamIsNeverRead(t *testing.T) {
	rec := newRecorder(nil)
	client := vectorClient(t, rec)

	_, err := client.GetTransferProposal(context.Background(), vecIdentity+":volatile.minigate")
	if err == nil {
		t.Fatal("a volatile stream id was read")
	}
	if !strings.Contains(err.Error(), "key-share") {
		t.Errorf("the refusal does not say why:\n%v", err)
	}
	if len(rec.requests) != 0 {
		t.Errorf("the volatile id still reached the network: %s", describe(rec.requests))
	}
}

// A client with no API base must REFUSE the /api methods by name, not
// dereference an empty origin into a request against "/api/..." aimed at
// whichever gateway answered first.
func TestApiMethodsRefuseWithoutAnApiBaseUrl(t *testing.T) {
	rec := newRecorder(nil)
	client, err := New(Options{
		Identity:   vecIdentity,
		PrivateKey: vecPrivateKey,
		Nodes:      []string{vecGateway},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client.Transport.HTTP = &http.Client{Transport: rec}

	// ListInvoices, not ListWallets: wallets moved to the gateway and
	// no longer need the API base at all.
	if _, err := client.ListInvoices(context.Background()); err == nil {
		t.Fatal("ListInvoices ran without an API base URL")
	} else if !strings.Contains(err.Error(), "ApiBaseUrl") {
		t.Errorf("the refusal does not name the option to set:\n%v", err)
	}
	if len(rec.requests) != 0 {
		t.Errorf("a request went out anyway: %s", describe(rec.requests))
	}
}

// Submitting an unsigned swap puts an empty $sigs on the wire - a well-formed
// transaction that authorises nothing, and a ledger refusal that says nothing
// about the missing signature. Forgetting SignSwap is the easy mistake, so it
// is caught before the request rather than after it.
func TestSubmitSwapRefusesAnUnsignedSwap(t *testing.T) {
	rec := newRecorder(nil)
	client := vectorClient(t, rec)
	maker, taker := vecSwapSides()

	swap, err := client.BuildSwap(context.Background(), maker, taker)
	if err != nil {
		t.Fatalf("BuildSwap: %v", err)
	}
	rec.reset()

	if _, err := client.SubmitSwap(context.Background(), swap); err == nil {
		t.Fatal("an unsigned swap was submitted")
	}
	if len(rec.requests) != 0 {
		t.Errorf("the unsigned swap still reached a node: %s", describe(rec.requests))
	}

	if err := client.SignSwap(swap); err != nil {
		t.Fatalf("SignSwap: %v", err)
	}
	if _, err := client.SubmitSwap(context.Background(), swap); err != nil {
		t.Fatalf("a signed swap was refused: %v", err)
	}
}

// The token registry is PER DEPLOYMENT. A hardcoded id would not fail on
// another network - it would read a real document full of the wrong decimals,
// on the money path - so the absence of one is a refusal naming the option.
func TestListTokensRefusesWithoutARegistryStream(t *testing.T) {
	rec := newRecorder(nil)
	client, err := New(Options{
		Identity:   vecIdentity,
		PrivateKey: vecPrivateKey,
		Nodes:      []string{vecGateway},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client.Transport.HTTP = &http.Client{Transport: rec}

	if _, err := client.ListTokens(context.Background()); err == nil {
		t.Fatal("ListTokens read a registry this client was never given")
	} else if !strings.Contains(err.Error(), "TokenRegistryStream") {
		t.Errorf("the refusal does not name the option to set:\n%v", err)
	}
	if len(rec.requests) != 0 {
		t.Errorf("it guessed a stream and read it: %s", describe(rec.requests))
	}
}

// The per-asset threshold is not in requests.json either: the recorder drives
// the single-string form, which is what the reference's own default does.
//
// Order is the point of this test. The threshold object is inside the signed
// message, so writing the rules in the caller's order - and NOT in Go's
// randomised map order - is what makes the same policy sign identically
// twice. Building it from a map would pass a round-trip test and still
// produce a different signature on every call.
func TestPerAssetThresholdKeepsTheCallersOrder(t *testing.T) {
	const contract = "b6270b7200a7deefdd568a2cb174f5658af5756b021adc67a6dd7e958e8994c1@1"

	build := func(rules []AssetThreshold) string {
		out, err := Canonical(SetApprovalThresholdObjectTx(
			vecIdentity, thresholdObject(rules), contract, "varnir", vecExpire))
		if err != nil {
			t.Fatalf("canonical: %v", err)
		}
		return out
	}

	forward := build([]AssetThreshold{{"TRX-NILE", "1000000"}, {"SEP", "-1"}})
	want := `{"$contract":"` + contract + `","$namespace":"varnir","$i":{"owner":` +
		`{"$stream":"` + vecIdentity + `","treasury":{"TRX-NILE":"1000000","SEP":"-1"}}},"$expire":1800000000000}`
	if forward != want {
		t.Errorf("per-asset threshold shape:\n got  %s\n want %s", forward, want)
	}

	// Same rules, written the other way round: a DIFFERENT signed message,
	// which is correct and is why the API takes a slice.
	reversed := build([]AssetThreshold{{"SEP", "-1"}, {"TRX-NILE", "1000000"}})
	if reversed == forward {
		t.Error("reordering the rules produced identical bytes - the threshold object is not order-preserving")
	}

	// Stable across repeated builds, which a map would not be.
	for i := 0; i < 20; i++ {
		if build([]AssetThreshold{{"TRX-NILE", "1000000"}, {"SEP", "-1"}}) != forward {
			t.Fatal("the same rules serialised differently on a repeat build")
		}
	}
}

// A HELD transfer must never report as settled.
//
// This is the double-send trap, and this port had it. A treasury-gated
// transfer COMMITS - same success, same umid as a real send - and writes the
// request to a new stream instead of moving money. Reading the umid alone
// reports a payment that has not happened, and the obvious next move is to
// send it again.
//
// Nothing caught it because every test drove the ordinary path: the fake
// ledger answered with a commit and no `$streams.new`, which is what a real
// settled send looks like. `Settled` was true for the right reason in every
// case and for the wrong reason in the only one that mattered.
func TestAHeldTransferIsNotReportedAsSettled(t *testing.T) {
	const proposalStream = "PROPOSAL-STREAM-1"

	rec := newRecorder(map[string]string{
		// The ledger committed AND named the stream it created. This is the
		// shape a treasury-gated send actually comes back as.
		"/": `{"$summary":{"commit":1,"errors":[]},"$umid":"UMID-HELD",` +
			`"$streams":{"new":[{"id":"` + proposalStream + `"}]}}`,
		// That stream, read back, IS a proposal.
		"/console/stream/" + proposalStream: `{"requiresTreasury":true,"umid":"UMID-HELD",` +
			`"request":{"network":"TRX-NILE","token":"#native","amount":"1500000","to":"` + vecAddress + `"},` +
			`"expiresAt":"2099-01-01T00:00:00Z"}`,
	})
	client := vectorClient(t, rec)

	res, err := client.Send(context.Background(), "niles", vecAddress, "1.5", "")
	if err != nil {
		t.Fatalf("a held send is not an error: %v", err)
	}

	if res.Settled {
		t.Error("a transfer holding for a co-signature reported Settled - no money has moved")
	}
	if !res.Held {
		t.Error("Held is false on a transfer the ledger recorded as a proposal")
	}
	if res.ProposalID != proposalStream {
		t.Errorf("ProposalID is %q, want %q - the field is documented as identifying the held proposal",
			res.ProposalID, proposalStream)
	}
	// The umid is still returned, and that is the trap: a real transaction
	// id for a transaction that moved nothing.
	if res.UMID != "UMID-HELD" {
		t.Errorf("UMID is %q; a held transfer still has one", res.UMID)
	}
}

// The ordinary path, asserted alongside, so the test above cannot be passed
// by reporting everything as held.
func TestAnOrdinarySendIsSettledEvenThoughItCreatesStreams(t *testing.T) {
	rec := newRecorder(map[string]string{
		"/": `{"$summary":{"commit":1,"errors":[]},"$umid":"UMID-SENT",` +
			`"$streams":{"new":[{"id":"ORDINARY-STREAM"}]}}`,
		// Created, but not a proposal - the normal case, because an ordinary
		// send creates streams of its own.
		"/console/stream/ORDINARY-STREAM": `{"requiresTreasury":false}`,
	})
	client := vectorClient(t, rec)

	res, err := client.Send(context.Background(), "niles", vecAddress, "1.5", "")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if !res.Settled || res.Held {
		t.Errorf("an ordinary send reported Settled=%v Held=%v", res.Settled, res.Held)
	}
}

// A plan refusal is the account's, not one gateway's, so the claim stops at
// the first gateway with the gateway's own message rather than asking the next.
func TestCreateWalletPlanLimitStopsAtTheFirstGateway(t *testing.T) {
	const message = "The Free plan allows 1 Standard wallet on NILES, and this account has 2."
	rec := newRecorder(map[string]string{
		"/pregen-pool/claim": `{"code":"plan_limit","limit":"standardWallets","over":true,"error":"` + message + `"}`,
	})
	client := vectorClient(t, rec)
	client.Transport.Nodes = []string{vecGateway, vecGateway}

	_, err := client.CreateWallet(context.Background(), "niles", "")
	var ve *Error
	if !errors.As(err, &ve) || ve.Code != ErrPlanLimit || ve.Message != message {
		t.Fatalf("err = %v, want ErrPlanLimit carrying the gateway's message", err)
	}
	if len(rec.requests) != 1 {
		t.Fatalf("a plan refusal made %d requests, want the one claim: %s", len(rec.requests), describe(rec.requests))
	}
}
