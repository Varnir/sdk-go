package varnir

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	al "github.com/activeledger/SDK-Golang/v2"
	"github.com/activeledger/SDK-Golang/v2/pqkeys"
	"github.com/activeledger/SDK-Golang/v2/recovery"
)

// Key generation, onboarding and phrase recovery - the three things this port
// claimed it could not do, and could.
//
// The claim was written from memory and was wrong: Falcon-512 is the default
// Varnir's OTHER clients pick, not something the ledger requires. These tests
// exist so the correction is evidence rather than a second assertion.

// The BIP-39 test phrase every port checks against, and the seeds the
// TypeScript client derives from it. Copied from sdk-python's own
// test_recovery.py, which took them from @varnir/chain-client - so a
// divergence in our HKDF, our info string or our output length shows up here
// as a cross-language failure rather than as a Go port agreeing with itself.
const phraseM1 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// activeledger-seed-v1: HKDF-SHA512(bip39Seed, info "activeledger-seed-v1:ml-dsa-65", 32).
const mldsaSeedM1 = "7db7d85d62ef7ba64259174ee791626db05d53de7aaed04e4a462a6a0950d0a6"

// The secp256k1 key the SAME phrase gives, in every SDK. Not
// activeledger-seed-v1: for this curve upstream takes the BIP-32 MASTER
// scalar, HMAC-SHA512("Bitcoin seed", bip39Seed)[:32], which is also what
// @varnir/signing derives now that its extra m/44'/1'/0'/0/0 child step is
// gone. These three values come from upstream's Go SDK and the TypeScript
// reference agreeing, so a port agreeing with itself cannot satisfy them.
const (
	secpPrivateM1  = "0x1837c1be8e2995ec11cda2b066151be2cfb48adf9e47b151d46adab3a21cdf67"
	secpPublicM1   = "0x03d902f35f560e0470c63313c7369168d9d7df2d49bf295fd9fb7cb109ccee0494"
	secpIdentityM1 = "e2fdb1930d5d880ba71c26049004762ea4e49856b2e43e50ebb9b4b49640098f"
)

// What Varnir's OWN retired browser-wallet scheme gave for the same phrase
// (HKDF-SHA256, info "varnir/pq-keygen/v1:ml-dsa-65"). Deleted from the
// reference along with the secp256k1 child step; here only so a test can
// assert this port does NOT reproduce it.
const legacyMldsaSeedM1 = "bd49c16faf003a9bee0b9f7c4dba699f6d95b2d5705c08952d097a5dfee8ccc0"

func TestGenerateKeyDefaultsToMLDSA(t *testing.T) {
	pair, err := GenerateKey("")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	// NOT Falcon, unlike the TypeScript and Kotlin SDKs. Defaulting to a type
	// this SDK cannot sign with would hand back a key it then refuses.
	if pair.Type != MLDSA65 {
		t.Errorf("default type = %q, want %q", pair.Type, MLDSA65)
	}
	if !strings.HasPrefix(pair.PrivateKey, MLDSA65+":") || !strings.HasPrefix(pair.PublicKey, MLDSA65+":") {
		t.Errorf("the encoding is not Varnir's tagged form:\n private %.24s...\n public  %.24s...", pair.PrivateKey, pair.PublicKey)
	}
	// BOTH halves in the private string - a post-quantum public key is not
	// cheaply re-derivable from the secret, so a client has to be rebuildable
	// from the private string alone.
	if len(strings.Split(pair.PrivateKey, ":")) != 3 {
		t.Error("the private key does not carry both halves")
	}
}

func TestGenerateKeyRefusesFalconByName(t *testing.T) {
	_, err := GenerateKey(Falcon512)
	if err == nil {
		t.Fatal("a falcon-512 key was generated - every signature with it would then fail")
	}
	// Refused by name rather than quietly downgraded: a caller who asked for
	// Falcon and silently got ML-DSA has a different identity from the one
	// they meant.
	if !strings.Contains(err.Error(), MLDSA65) {
		t.Errorf("the refusal does not name the alternative:\n%v", err)
	}
}

// Generate, derive the identity, sign, verify - for both types this SDK can
// mint. The round trip is the test, never a byte comparison of signatures.
func TestAGeneratedKeyRoundTrips(t *testing.T) {
	for _, keyType := range []string{MLDSA65, Secp256k1} {
		t.Run(keyType, func(t *testing.T) {
			pair, err := GenerateKey(keyType)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}

			// The public half read back out of the private string must be the
			// one handed over, or a client rebuilt from the private key alone
			// would act for a different identity.
			public, err := PublicKeyFor(pair.PrivateKey)
			if err != nil {
				t.Fatalf("PublicKeyFor: %v", err)
			}
			if public != pair.PublicKey {
				t.Fatalf("public key = %q, want %q", public, pair.PublicKey)
			}

			identity, err := ComputeIdentity(pair.PublicKey)
			if err != nil {
				t.Fatalf("ComputeIdentity: %v", err)
			}
			if len(identity) != 64 {
				t.Errorf("identity is not a sha256 hex digest: %q", identity)
			}

			signature, err := SignPayload("a message", pair.PrivateKey)
			if err != nil {
				t.Fatalf("SignPayload: %v", err)
			}
			if !VerifyPayload("a message", signature, pair.PublicKey) {
				t.Error("a freshly generated key could not verify its own signature")
			}

			// And the client accepts it, which is the point of generating one.
			client, err := New(Options{Identity: identity, PrivateKey: pair.PrivateKey, Nodes: []string{"http://example.invalid"}})
			if err != nil {
				t.Fatalf("New refused a key this package generated: %v", err)
			}
			if client.PublicKey != pair.PublicKey {
				t.Errorf("client public key = %q, want %q", client.PublicKey, pair.PublicKey)
			}
		})
	}
}

// ML-DSA SIGNING IS DETERMINISTIC IN GO, and that is worth pinning because
// it is NOT true of every Varnir SDK.
//
// FIPS 204 offers both; upstream calls mldsa65.SignTo with randomized=false,
// so the per-signature nonce is a block of zeros and the same key over the
// same bytes gives the same signature. The TypeScript reference assumes the
// hedged variant and says post-quantum identities cannot use the
// same-$expire retry trick for umid idempotency - here they can, because
// re-signing reproduces the bytes.
//
// What this must NOT become is a cross-language signature comparison: a port
// that hedges produces different bytes for the same key and message, and both
// are valid. Verification is the portable check.
func TestPostQuantumSigningIsDeterministicHere(t *testing.T) {
	pair, err := GenerateKey(MLDSA65)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	first, err := SignPayload("same message", pair.PrivateKey)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	second, err := SignPayload("same message", pair.PrivateKey)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	if first != second {
		t.Error("ml-dsa-65 signing became non-deterministic - upstream has switched to the hedged variant, " +
			"and anything relying on a re-signed transaction reproducing its umid is now wrong")
	}
	if !VerifyPayload("same message", first, pair.PublicKey) {
		t.Error("a signature did not verify against its own key")
	}
	// Different key, same message: the signature must differ, or the test
	// above would pass on a signer that ignores the key entirely.
	other, err := GenerateKey(MLDSA65)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherSig, err := SignPayload("same message", other.PrivateKey)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	if otherSig == first {
		t.Fatal("two different keys signed one message identically")
	}
	if VerifyPayload("same message", otherSig, pair.PublicKey) {
		t.Error("one key's signature verified against another key")
	}
}

// The derivation is upstream's, and upstream's is the scheme every
// Activeledger SDK shares - checked against the seed the TypeScript client
// produces for the same phrase, not against this port's own output.
func TestPhraseRecoveryUsesTheSharedScheme(t *testing.T) {
	bip39Seed, err := recovery.ToSeed(phraseM1, "")
	if err != nil {
		t.Fatalf("ToSeed: %v", err)
	}
	seed, err := recovery.DeriveSeed(al.KeyTypeMLDSA65, bip39Seed)
	if err != nil {
		t.Fatalf("DeriveSeed: %v", err)
	}
	if got := hex.EncodeToString(seed); got != mldsaSeedM1 {
		t.Fatalf("the ml-dsa-65 seed does not match the TypeScript reference:\n got  %s\n want %s", got, mldsaSeedM1)
	}

	// THE SAME TWELVE WORDS, A DIFFERENT IDENTITY. The retired scheme has
	// no reader left anywhere, deliberately - keeping one is how a scheme
	// survives long enough to be depended on again - so the guard is that
	// this port never derives it by accident.
	if hex.EncodeToString(seed) == legacyMldsaSeedM1 {
		t.Fatal("this port reproduced Varnir's legacy browser-wallet seed - the two schemes have been conflated")
	}

	// And what DeriveKeyPairFromPhrase hands back is that same seed's key.
	fromSeed, err := pqkeys.FromSeed(seed)
	if err != nil {
		t.Fatalf("FromSeed: %v", err)
	}
	derived, err := DeriveKeyPairFromPhrase(phraseM1, MLDSA65)
	if err != nil {
		t.Fatalf("DeriveKeyPairFromPhrase: %v", err)
	}
	if derived.PublicKey != MLDSA65+":"+fromSeed.PublicKey() {
		t.Errorf("phrase recovery did not land on the shared scheme's key:\n got  %s\n want %s",
			derived.PublicKey, MLDSA65+":"+fromSeed.PublicKey())
	}

	// Deterministic, which is the whole point of a recovery phrase.
	again, err := DeriveKeyPairFromPhrase(phraseM1, "")
	if err != nil {
		t.Fatalf("DeriveKeyPairFromPhrase: %v", err)
	}
	if again.PrivateKey != derived.PrivateKey {
		t.Error("the same phrase derived two different keys")
	}
}

// secp256k1 recovery, gated on the value upstream's own Go SDK and the
// TypeScript reference both produce - not on this port agreeing with itself.
// It was refused here until @varnir/signing dropped the extra BIP-32 child
// step that made Varnir's answer differ from everybody else's.
func TestSecp256k1PhraseRecoveryMatchesEverySDK(t *testing.T) {
	pair, err := DeriveKeyPairFromPhrase(phraseM1, Secp256k1)
	if err != nil {
		t.Fatalf("DeriveKeyPairFromPhrase: %v", err)
	}
	if pair.Type != Secp256k1 {
		t.Errorf("type = %q, want %q", pair.Type, Secp256k1)
	}
	if pair.PrivateKey != secpPrivateM1 {
		t.Errorf("private key does not match the cross-language value:\n got  %s\n want %s",
			pair.PrivateKey, secpPrivateM1)
	}
	// Compressed, which is what the ledger stores and what GenerateKey
	// emits. The uncompressed point is the same key and a DIFFERENT
	// identity, because the identity hashes the public string.
	if pair.PublicKey != secpPublicM1 {
		t.Errorf("public key does not match the cross-language value:\n got  %s\n want %s",
			pair.PublicKey, secpPublicM1)
	}

	identity, err := ComputeIdentity(pair.PublicKey)
	if err != nil {
		t.Fatalf("ComputeIdentity: %v", err)
	}
	if identity != secpIdentityM1 {
		t.Errorf("identity = %s, want %s", identity, secpIdentityM1)
	}

	// And it is a usable key, not just the right hex.
	signature, err := SignPayload("a message", pair.PrivateKey)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	if !VerifyPayload("a message", signature, pair.PublicKey) {
		t.Error("the recovered key could not verify its own signature")
	}
}

func TestPhraseRecoveryRefusesWhatItCannotDoHonestly(t *testing.T) {
	if _, err := DeriveKeyPairFromPhrase(phraseM1, Falcon512); err == nil {
		t.Error("falcon-512 phrase recovery was accepted")
	}

	// The CHECKSUM is verified, not just the wordlist. A mistyped phrase that
	// is not checked derives a perfectly valid key for an identity nobody
	// owns, and the only symptom is the ledger not recognising it. Both key
	// types go through it - secp256k1 reaches it by a different construction.
	typo := strings.Repeat("abandon ", 11) + "abandon"
	for _, keyType := range []string{MLDSA65, Secp256k1} {
		if _, err := DeriveKeyPairFromPhrase(typo, keyType); err == nil {
			t.Errorf("a %s phrase with a bad checksum was accepted", keyType)
		}
	}
}

// Onboarding, end to end against a fake node: the shape on the wire is the
// part a port gets wrong silently.
func TestOnboardSubmitsASelfSignedTransaction(t *testing.T) {
	pair, err := GenerateKey(MLDSA65)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	var paths []string
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			body = string(raw)
			w.Write([]byte(`{"$summary":{"commit":1,"errors":[]},"$umid":"UMID-ONBOARD"}`))
			return
		}
		w.Write([]byte(`{"exists":false}`))
	}))
	defer server.Close()

	client, err := Onboard(context.Background(), Options{
		PrivateKey:      pair.PrivateKey,
		Nodes:           []string{server.URL},
		OnboardContract: "onboardcontract",
	})
	if err != nil {
		t.Fatalf("Onboard: %v", err)
	}

	identity, err := ComputeIdentity(pair.PublicKey)
	if err != nil {
		t.Fatalf("ComputeIdentity: %v", err)
	}
	if client.Identity != identity {
		t.Errorf("client identity = %q, want the computed %q", client.Identity, identity)
	}
	if len(paths) != 2 || !strings.HasPrefix(paths[0], "GET /identity/") || paths[1] != "POST /" {
		t.Fatalf("requests = %v, want the existence check then the submission", paths)
	}

	var envelope map[string]any
	if err := json.Unmarshal([]byte(body), &envelope); err != nil {
		t.Fatalf("the envelope is not JSON: %v\n%s", err, body)
	}
	// $selfsign, because nothing on the ledger vouches for this key yet.
	// Without it the node looks for a stream that does not exist.
	if envelope["$selfsign"] != true {
		t.Error("the onboard envelope is not self-signed")
	}
	// Keyed "otk", not by a stream id: there is no stream id yet. This is the
	// one exception to the keying rule every other transaction follows.
	sigs, _ := envelope["$sigs"].(map[string]any)
	if _, ok := sigs["otk"]; !ok || len(sigs) != 1 {
		t.Errorf("$sigs is %v, want exactly one entry keyed \"otk\"", sigs)
	}
	tx, _ := envelope["$tx"].(map[string]any)
	if _, present := tx["$entry"]; present {
		t.Error("the onboard transaction carries $entry, which it must omit entirely")
	}
	// The key type travels in the transaction - which is the whole reason Go
	// can onboard at all.
	otk, _ := tx["$i"].(map[string]any)["otk"].(map[string]any)
	if otk["type"] != MLDSA65 {
		t.Errorf("$i.otk.type = %v, want %q", otk["type"], MLDSA65)
	}
	_, onWire, err := OnWirePublicKey(pair.PublicKey)
	if err != nil {
		t.Fatalf("OnWirePublicKey: %v", err)
	}
	if otk["publicKey"] != onWire {
		t.Error("$i.otk.publicKey is not the untagged on-wire key the identity is hashed from")
	}

	// And the signature really is over the transaction bytes, not over the
	// envelope: an envelope-covering signature would be individually
	// well-formed and universally rejected.
	signed, err := al.CanonicalJSON(buildOnboardTxFrom(t, tx))
	if err != nil {
		t.Fatalf("re-serialising: %v", err)
	}
	if !VerifyPayload(signed, sigs["otk"].(string), pair.PublicKey) {
		t.Error("the onboard signature does not verify against the transaction that was sent")
	}
}

// buildOnboardTxFrom rebuilds the sent transaction through this package's own
// builder, so the comparison above is against the bytes the ledger would
// verify rather than against a re-marshalled map (whose key order Go
// randomises).
func buildOnboardTxFrom(t *testing.T, tx map[string]any) *al.Object {
	t.Helper()
	otk, _ := tx["$i"].(map[string]any)["otk"].(map[string]any)
	expire, ok := tx["$expire"].(float64)
	if !ok {
		t.Fatalf("$expire is not a number: %v", tx["$expire"])
	}
	return OnboardTx(
		otk["publicKey"].(string),
		otk["type"].(string),
		tx["$contract"].(string),
		tx["$namespace"].(string),
		int64(expire),
	)
}

// Onboarding is idempotent because the identity id is a pure function of the
// key: an identity that already exists costs one read and no transaction.
func TestOnboardSubmitsNothingForAnExistingIdentity(t *testing.T) {
	pair, err := GenerateKey(Secp256k1)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
		}
		w.Write([]byte(`{"exists":true}`))
	}))
	defer server.Close()

	client, err := Onboard(context.Background(), Options{
		PrivateKey:      pair.PrivateKey,
		Nodes:           []string{server.URL},
		OnboardContract: "onboardcontract",
	})
	if err != nil {
		t.Fatalf("Onboard: %v", err)
	}
	if posts != 0 {
		t.Errorf("re-onboarding an existing identity submitted %d transactions", posts)
	}
	identity, _ := ComputeIdentity(pair.PublicKey)
	if client.Identity != identity {
		t.Errorf("client identity = %q, want %q", client.Identity, identity)
	}
}

func TestOnboardRefusesASuppliedIdentity(t *testing.T) {
	pair, err := GenerateKey(MLDSA65)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, err = Onboard(context.Background(), Options{
		Identity:        vecIdentity,
		PrivateKey:      pair.PrivateKey,
		Nodes:           []string{"http://example.invalid"},
		OnboardContract: "onboardcontract",
	})
	if err == nil {
		t.Fatal("Onboard accepted an identity that is not the key's own")
	}
	if !strings.Contains(err.Error(), "Options.Identity") {
		t.Errorf("the refusal does not say what to change:\n%v", err)
	}
}

// A Falcon key cannot be onboarded HERE - not because the ledger refuses one,
// but because this SDK could never then sign for the identity it minted.
func TestOnboardRefusesAFalconKey(t *testing.T) {
	_, err := Onboard(context.Background(), Options{
		PrivateKey:      Falcon512 + ":c2VjcmV0:cHVibGlj",
		Nodes:           []string{"http://example.invalid"},
		OnboardContract: "onboardcontract",
	})
	if err == nil {
		t.Fatal("a falcon-512 identity was onboarded that this SDK could never act for")
	}
	if !strings.Contains(err.Error(), MLDSA65) {
		t.Errorf("the refusal does not name the alternative:\n%v", err)
	}
}
