package varnir

import (
	"strings"
	"testing"

	"github.com/activeledger/SDK-Golang/v2/eckeys"
	"github.com/activeledger/SDK-Golang/v2/pqkeys"
)

func TestSecp256k1RoundTrips(t *testing.T) {
	pair, err := eckeys.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	// eckeys.Generate gives both halves; Varnir's private encoding for a
	// classical key is the plain hex, as it always has been.
	priv, err := pair.PrivateKey()
	if err != nil {
		t.Fatalf("private key: %v", err)
	}
	pub := pair.PublicKey()

	payload := map[string]any{"onboard": "probe", "nonce": 7}
	sig, err := SignPayload(payload, priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !VerifyPayload(payload, sig, pub) {
		t.Error("a signature this SDK produced does not verify")
	}
	if VerifyPayload(map[string]any{"onboard": "probe", "nonce": 8}, sig, pub) {
		t.Error("a tampered payload verified")
	}
}

func TestMLDSARoundTrips(t *testing.T) {
	pair, err := pqkeys.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	// Varnir's tagged encoding: "<type>:<b64 sk>:<b64 pk>".
	secret, err := pair.PrivateKeyB64()
	if err != nil {
		t.Fatalf("private key: %v", err)
	}
	priv := MLDSA65 + ":" + secret + ":" + pair.PublicKey()
	pub := MLDSA65 + ":" + pair.PublicKey()

	payload := map[string]any{"transfer": "probe", "nonce": 11}
	sig, err := SignPayload(payload, priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !VerifyPayload(payload, sig, pub) {
		t.Error("a post-quantum signature this SDK produced does not verify")
	}
	if VerifyPayload(map[string]any{"transfer": "probe", "nonce": 12}, sig, pub) {
		t.Error("a tampered post-quantum payload verified")
	}
}

// TestFalconIsRefusedWithAnExplanation is the constraint this port ships with.
//
// Varnir onboards with Falcon-512 by default and Activeledger's Go SDK cannot
// sign with it. Refusing at the call with a message naming the way forward is
// the whole mitigation - the alternative is a signature the ledger rejects,
// which says nothing about which of several causes applied.
func TestFalconIsRefusedWithAnExplanation(t *testing.T) {
	falconPriv := Falcon512 + ":c2VjcmV0:cHVibGlj"

	_, err := SignPayload(map[string]any{"x": 1}, falconPriv)
	if err == nil {
		t.Fatal("signing with a falcon-512 key succeeded - this SDK cannot do that")
	}
	msg := err.Error()
	for _, want := range []string{"falcon-512", "ml-dsa-65", "OWNER"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not mention %q, so it does not tell the caller what to do:\n%s", want, msg)
		}
	}

	if VerifyPayload(map[string]any{"x": 1}, "AAAA", Falcon512+":cHVibGlj") {
		t.Error("verification with a falcon-512 key returned true")
	}
}

// A derived key must be accepted UNCHANGED by the rest of the SDK - a correct
// key in a shape SignPayload rejects would be useless.
func TestTaggedEncodingIsAcceptedUnchanged(t *testing.T) {
	pair, err := pqkeys.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	pub := MLDSA65 + ":" + pair.PublicKey()

	if got := KeyTypeOf(pub); got != MLDSA65 {
		t.Errorf("KeyTypeOf = %q, want %q", got, MLDSA65)
	}
	_, onWire, err := OnWirePublicKey(pub)
	if err != nil {
		t.Fatalf("OnWirePublicKey: %v", err)
	}
	if strings.Contains(onWire, ":") {
		t.Errorf("the on-wire public key is still tagged: %q", onWire)
	}
	if _, err := ComputeIdentity(pub); err != nil {
		t.Errorf("ComputeIdentity on a tagged key: %v", err)
	}
}
