package varnir

import (
	"fmt"

	"github.com/activeledger/SDK-Golang/v2/eckeys"
	"github.com/activeledger/SDK-Golang/v2/pqkeys"
)

// KeyPair is a Varnir key in Varnir's own string encoding - the same strings
// Options.PrivateKey takes and the ledger stores.
//
// A post-quantum PrivateKey carries BOTH halves, "<type>:<base64 secret>:
// <base64 public>", because a post-quantum public key is not cheaply
// re-derivable from its secret the way a secp256k1 one is. That is what lets
// a client be rebuilt from the private string alone. A secp256k1 private key
// is plain "0x"-hex, unchanged from every earlier Varnir key.
type KeyPair struct {
	// Type is "ml-dsa-65" or "secp256k1".
	Type string
	// PrivateKey is what you keep, and the only thing that can ever sign for
	// the identity it mints. Nothing can hand it back later.
	PrivateKey string
	// PublicKey is tagged "<type>:<base64>" for a post-quantum key and plain
	// "0x"-hex for secp256k1. OnWirePublicKey strips the tag to the untagged
	// value the ledger actually stores.
	PublicKey string
}

// GenerateKey mints a fresh key pair.
//
// DEFAULTS TO ML-DSA-65, which differs from the TypeScript and Kotlin SDKs -
// they default to Falcon-512, Varnir's own onboarding default. Defaulting to
// it here would hand back a key this SDK then refuses at every signature,
// because Activeledger's Go SDK implements ML-DSA-65 and secp256k1 only. So
// the default is the post-quantum type Go can actually use. Pass
// "secp256k1" for a classical key.
//
// FALCON-512 IS REFUSED BY NAME rather than quietly downgraded: a caller who
// asked for Falcon and silently got ML-DSA would have a different identity
// from the one they meant, and nothing would say so.
//
// No recovery phrase is generated - no Activeledger SDK generates one, in any
// language. Keep the private string. DeriveKeyPairFromPhrase recovers a key
// from a phrase made elsewhere.
func GenerateKey(keyType string) (*KeyPair, error) {
	switch keyType {
	case "", MLDSA65:
		pair, err := pqkeys.Generate()
		if err != nil {
			return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("generating an ml-dsa-65 key: %v", err)}
		}
		return varnirPQKeyPair(pair)
	case Secp256k1:
		pair, err := eckeys.Generate()
		if err != nil {
			return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("generating a secp256k1 key: %v", err)}
		}
		private, err := pair.PrivateKey()
		if err != nil {
			return nil, &Error{Code: ErrValidation, Message: err.Error()}
		}
		return &KeyPair{Type: Secp256k1, PrivateKey: private, PublicKey: pair.PublicKey()}, nil
	case Falcon512:
		return nil, ErrFalconUnsupported("GenerateKey")
	default:
		return nil, &Error{
			Code:    ErrValidation,
			Message: fmt.Sprintf("unknown key type %q - this SDK mints %q (the default) or %q", keyType, MLDSA65, Secp256k1),
		}
	}
}

// DeriveKeyPairFromPhrase recovers a key pair from a 12-word BIP-39 phrase.
//
// ENTIRELY VIA UPSTREAM, for both key types this SDK can use: this package
// carries no key derivation of its own, deliberately. The phrase becomes a
// BIP-39 seed (PBKDF2-HMAC-SHA512), and that seed becomes the algorithm's
// own seed - HKDF-SHA512 with info "activeledger-seed-v1:ml-dsa-65" for the
// post-quantum key, and HMAC-SHA512("Bitcoin seed", seed)[:32], the BIP-32
// MASTER scalar, for secp256k1. The two constructions differ upstream and
// always have: secp256k1 phrases predate the post-quantum types, so that
// half carries the older construction rather than the domain-separated one.
//
// SECP256K1 USED TO BE REFUSED HERE. Varnir's own clients took one further
// BIP-32 step, to the child at m/44'/1'/0'/0/0, so the same twelve words
// opened a different identity in Go than in the wallet with nothing thrown
// either way. That step has been deleted from @varnir/signing rather than
// reimplemented in each port: upstream's derivation is now Varnir's, and
// eckeys.FromPhrase is the right call rather than a trap. The cost, paid
// once and while nothing was live: a phrase issued before that change opens
// a DIFFERENT identity now. Anyone holding a private key is unaffected -
// only a words-only backup is.
//
// The checksum is verified, not just the wordlist. A mistyped phrase that is
// not checked does not fail: it derives a perfectly valid key for an identity
// nobody owns, and the only symptom is the ledger not recognising it.
func DeriveKeyPairFromPhrase(phrase, keyType string) (*KeyPair, error) {
	switch keyType {
	case "", MLDSA65:
		pair, err := pqkeys.FromPhrase(phrase, "")
		if err != nil {
			return nil, &Error{Code: ErrValidation, Message: err.Error()}
		}
		return varnirPQKeyPair(pair)
	case Falcon512:
		return nil, ErrFalconUnsupported("DeriveKeyPairFromPhrase")
	case Secp256k1:
		// Compressed, matching GenerateKey and what the ledger stores: 33
		// bytes rather than 65, and this key goes onto an identity stream
		// permanently. The public half is part of the identity hash, so the
		// two forms are two identities - not a display choice.
		pair, err := eckeys.FromPhrase(phrase, "", true)
		if err != nil {
			return nil, &Error{Code: ErrValidation, Message: err.Error()}
		}
		private, err := pair.PrivateKey()
		if err != nil {
			return nil, &Error{Code: ErrValidation, Message: err.Error()}
		}
		return &KeyPair{Type: Secp256k1, PrivateKey: private, PublicKey: pair.PublicKey()}, nil
	default:
		return nil, &Error{
			Code: ErrValidation,
			Message: fmt.Sprintf("unknown key type %q - phrase recovery here covers %q and %q",
				keyType, MLDSA65, Secp256k1),
		}
	}
}

// varnirPQKeyPair re-encodes an upstream post-quantum pair into Varnir's own
// tagged strings.
func varnirPQKeyPair(pair *pqkeys.KeyPair) (*KeyPair, error) {
	secret, err := pair.PrivateKeyB64()
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	public := pair.PublicKey()
	return &KeyPair{
		Type:       MLDSA65,
		PrivateKey: MLDSA65 + ":" + secret + ":" + public,
		PublicKey:  MLDSA65 + ":" + public,
	}, nil
}
