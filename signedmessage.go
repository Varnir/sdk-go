package varnir

import (
	"fmt"
	"strconv"
	"strings"
)

// Signed messages: a person signs a short text with one of their identity's
// keys, off-ledger, to prove they hold it. Modelled on EIP-191's
// personal_sign ("\x19Ethereum Signed Message:\n" + length + message), with
// Varnir's name in the prefix. The prefix is the point: nothing signed as a
// message can also parse as a ledger transaction (canonical JSON, starting
// with '{') or as an API request (starting with an HTTP verb), so such a
// signature cannot be replayed as either.
//
// The length is the message's UTF-8 BYTE length, as EIP-191's is. Signing
// goes through SignPayload, so it is Activeledger's own SDK that signs.

// SignedMessagePrefix starts every signed message's text.
const SignedMessagePrefix = "\x19Varnir Signed Message:\n"

// MaxSignedMessageBytes bounds a message: something a person reads before
// signing.
const MaxSignedMessageBytes = 2048

// SignedMessageText is the exact text a signed message's signature covers.
func SignedMessageText(message string) string {
	return SignedMessagePrefix + strconv.Itoa(len(message)) + message
}

// SignedMessageProblem says why a message cannot be signed, or "" when it
// can.
func SignedMessageProblem(message string) string {
	if strings.TrimFunc(message, isJSWhitespace) == "" {
		return "Enter a message to sign."
	}
	if len(message) > MaxSignedMessageBytes {
		return fmt.Sprintf("A signed message can be at most %d bytes.", MaxSignedMessageBytes)
	}
	return ""
}

// SignMessage signs message as a Varnir signed message and returns the
// base64 signature. A message SignedMessageProblem refuses is a VALIDATION
// error.
func SignMessage(message, privateKey string) (string, error) {
	if problem := SignedMessageProblem(message); problem != "" {
		return "", &Error{Code: ErrValidation, Message: problem}
	}
	return SignPayload(SignedMessageText(message), privateKey)
}

// VerifyMessage reports whether signatureBase64 is a Varnir signed-message
// signature over message by publicKey (0x-hex for secp256k1,
// "<type>:<base64>" for post-quantum). Never panics: anything malformed is
// false. It says the key signed the message, nothing more; which identity the
// key belongs to is a ledger question.
func VerifyMessage(message, signatureBase64, publicKey string) bool {
	if SignedMessageProblem(message) != "" {
		return false
	}
	return VerifyPayload(SignedMessageText(message), strings.TrimFunc(signatureBase64, isJSWhitespace),
		strings.TrimFunc(publicKey, isJSWhitespace))
}
