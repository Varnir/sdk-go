package varnir

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Key types, as the ledger stores and verifies them.
const (
	Secp256k1 = "secp256k1"
	Falcon512 = "falcon-512"
	MLDSA65   = "ml-dsa-65"
)

// identityStreamName is the suffix hashed with a public key to name an
// identity stream. Mirrors Activeledger's Activity stream naming.
const identityStreamName = "identity"

// KeyTypeOf returns the primitive a Varnir key string encodes.
//
// Post-quantum keys are tagged "<type>:..."; anything untagged is secp256k1 by
// definition, which is what keeps every pre-existing 0x-hex key resolving
// correctly. Works on a private or a public key string.
func KeyTypeOf(key string) string {
	for _, t := range []string{Falcon512, MLDSA65} {
		if strings.HasPrefix(key, t+":") {
			return t
		}
	}
	return Secp256k1
}

// OnWirePublicKey strips Varnir's type tag, returning the untagged value the
// ledger stores in meta.authorities[].public plus the type for the sibling
// field. A secp256k1 key is returned unchanged.
func OnWirePublicKey(key string) (keyType string, publicKey string, err error) {
	keyType = KeyTypeOf(key)
	if keyType == Secp256k1 {
		return keyType, key, nil
	}
	parts := strings.Split(strings.TrimPrefix(key, keyType+":"), ":")
	// Private key: "<type>:<sk>:<pk>" -> pk is parts[1].
	// Public key:  "<type>:<pk>"      -> pk is parts[0].
	if len(parts) >= 2 {
		publicKey = parts[1]
	} else {
		publicKey = parts[0]
	}
	if publicKey == "" {
		return "", "", fmt.Errorf(
			"a %s key string is missing its public half: expected %q or %q",
			keyType, keyType+":<base64 publicKey>", keyType+":<base64 secretKey>:<base64 publicKey>")
	}
	return keyType, publicKey, nil
}

// PublicKeyFor returns the public half of a Varnir private key string, in
// Varnir's own encoding - tagged "<type>:<base64>" for a post-quantum key,
// plain "0x"-hex for secp256k1.
//
// A post-quantum public key is READ OUT of the private string rather than
// derived from the secret, which is exactly why Varnir's encoding carries
// both halves: deriving one is not cheap the way a secp256k1 point multiply
// is.
func PublicKeyFor(privateKey string) (string, error) {
	switch keyType := KeyTypeOf(privateKey); keyType {
	case Falcon512:
		return "", ErrFalconUnsupported("PublicKeyFor")
	case MLDSA65:
		_, public, err := pqHalves(privateKey, keyType)
		if err != nil {
			return "", err
		}
		return keyType + ":" + public, nil
	default:
		return publicFromPrivate(privateKey)
	}
}

// ComputeIdentity derives an identity stream id from a public key.
//
// This is a VARNIR contract, not an Activeledger default, and that is why it
// lives here rather than being delegated with everything else. Activeledger
// deliberately does not fix a public-key-to-identity map: doing so would
// pigeonhole the multi-key support it advertises. Varnir picks one -
// sha256(onWirePublicKey + "identity") - and owns it.
//
// No network call: the identity of a key is computable offline, which is what
// lets a caller check an authority against a stream id without a round trip.
func ComputeIdentity(publicKey string) (string, error) {
	_, onWire, err := OnWirePublicKey(publicKey)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(onWire + identityStreamName))
	return hex.EncodeToString(sum[:]), nil
}

// ErrFalconUnsupported explains the one key type this SDK cannot use.
//
// Varnir onboards with Falcon-512 by default and Activeledger's Go SDK cannot
// sign with it. Refused here, at the call, rather than later as a signature
// the ledger rejects - a rejected signature says nothing about which of the
// several possible causes applied.
func ErrFalconUnsupported(where string) error {
	return fmt.Errorf(
		"%s: falcon-512 is not supported by Activeledger's Go SDK, which handles all signing here "+
			"(it supports ml-dsa-65 and secp256k1). Varnir onboards identities with falcon-512 by "+
			"default, so this SDK cannot act for a typical identity's OWNER key. Mint the agent key as "+
			"ml-dsa-65 or secp256k1 and use that - a scoped key's type is chosen when you add it. A "+
			"falcon-512 SEED can still be derived here for another SDK to consume", where)
}
