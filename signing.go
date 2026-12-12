package varnir

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	al "github.com/activeledger/SDK-Golang/v2"
	"github.com/activeledger/SDK-Golang/v2/eckeys"
	"github.com/activeledger/SDK-Golang/v2/pqkeys"
)

// Signer is what this SDK needs from a key, and both upstream key types
// already satisfy it. Declared here so the client can hold either without
// this package knowing which.
type Signer interface {
	Sign(message []byte) ([]byte, error)
	Verify(message, signature []byte) bool
	PublicKey() string
}

// SignPayload signs a payload the way the ledger verifies it: the message is
// the canonical JSON of the value (or the string itself), and the signature is
// base64.
//
// This SDK implements no signing. It dispatches on the key's own tag and hands
// the work to Activeledger's eckeys or pqkeys - the same code path whose
// signatures the nodes verify. A caller never chooses an algorithm.
func SignPayload(payload any, privateKey string) (string, error) {
	message, err := payloadBytes(payload)
	if err != nil {
		return "", err
	}
	signer, err := signerFor(privateKey)
	if err != nil {
		return "", err
	}
	sig, err := signer.Sign(message)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyPayload checks a signature against a public key.
//
// PERMISSIVE ABOUT HIGH-S, and that is deliberate rather than lax. The ledger
// verifies through OpenSSL, which accepts either form, and it PRODUCES high-S
// signatures freely - so a stricter check here would refuse signatures the
// chain itself honours, and would do it for only about half of a given
// caller's requests. Intermittent auth failure is the worst presentation of a
// signature-format mismatch, and @varnir/chain-client shipped exactly that bug
// once. Upstream's Verify is permissive; upstream also exposes eckeys.IsHighS
// if a caller ever wants to inspect rather than reject.
func VerifyPayload(payload any, signatureBase64, publicKey string) bool {
	message, err := payloadBytes(payload)
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(signatureBase64)
	if err != nil {
		return false
	}
	verifier, err := verifierFor(publicKey)
	if err != nil {
		// An exception is never a valid auth result, and an unhandled one on
		// the auth path would surface as a 500 rather than a clean rejection.
		return false
	}
	return verifier.Verify(message, sig)
}

// signerFor builds a signer from a Varnir private key string.
func signerFor(privateKey string) (Signer, error) {
	switch keyType := KeyTypeOf(privateKey); keyType {
	case Falcon512:
		return nil, ErrFalconUnsupported("SignPayload")
	case MLDSA65:
		secret, public, err := pqHalves(privateKey, keyType)
		if err != nil {
			return nil, err
		}
		return pqkeys.FromKeys(public, secret)
	default:
		public, err := publicFromPrivate(privateKey)
		if err != nil {
			return nil, err
		}
		return eckeys.FromKeys(public, privateKey)
	}
}

func verifierFor(publicKey string) (Signer, error) {
	switch keyType := KeyTypeOf(publicKey); keyType {
	case Falcon512:
		return nil, ErrFalconUnsupported("VerifyPayload")
	case MLDSA65:
		_, onWire, err := OnWirePublicKey(publicKey)
		if err != nil {
			return nil, err
		}
		return pqkeys.FromPublic(onWire)
	default:
		return eckeys.FromPublicKey(publicKey)
	}
}

// pqHalves splits Varnir's "<type>:<b64 sk>:<b64 pk>" private encoding.
//
// Both halves are carried in the private string because a post-quantum public
// key is not cheaply re-derivable from its secret the way a secp256k1 one is -
// so a client can be rebuilt from the private string alone.
func pqHalves(privateKey, keyType string) (secret, public string, err error) {
	parts := strings.Split(strings.TrimPrefix(privateKey, keyType+":"), ":")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf(
			"a %s private key must be encoded %q - got a value carrying only one half, "+
				"which may be a public key or an older encoding", keyType, keyType+":<base64 secretKey>:<base64 publicKey>")
	}
	return parts[0], parts[1], nil
}

// publicFromPrivate derives a compressed secp256k1 public key.
//
// Upstream does this one too, which is worth noting: the .NET and Kotlin ports
// each keep their own derivation, because FromKeys there wants both halves and
// offers nothing else. Go has eckeys.FromSeed, and for secp256k1 the seed IS
// the private scalar - so even the point multiply is upstream's, and this SDK
// implements no cryptography whatsoever.
func publicFromPrivate(privateKey string) (string, error) {
	hexKey := strings.TrimPrefix(strings.TrimSpace(privateKey), "0x")
	scalar, err := hex.DecodeString(hexKey)
	if err != nil {
		return "", fmt.Errorf("a secp256k1 private key must be hex: %w", err)
	}
	pair, err := eckeys.FromSeed(scalar, true)
	if err != nil {
		return "", fmt.Errorf("deriving the public key: %w", err)
	}
	return pair.PublicKey(), nil
}

// payloadBytes is the exact message the ledger hashes: a string is signed as
// itself, anything else as its JSON. Serialise ONCE and sign those bytes -
// re-serialising is not guaranteed to reproduce them.
//
// An *al.Object goes through al.CanonicalBytes, NEVER encoding/json. Its
// fields are unexported, so json.Marshal returns "{}" - and here that would
// not be an empty transaction the ledger shrugs at, it would be a valid
// signature over the wrong two bytes, on every order this SDK signs. The same
// mistake already shipped once as a "{}" envelope on the submit path.
func payloadBytes(payload any) ([]byte, error) {
	switch v := payload.(type) {
	case string:
		return []byte(v), nil
	case *al.Object:
		return al.CanonicalBytes(v)
	}
	return json.Marshal(payload)
}
