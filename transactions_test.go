package varnir

import "testing"

// The identity and values the shared vectors were generated with.
const (
	vecIdentity = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
	vecExpire   = int64(1800000000000)
)

// TestTxShapesAreByteIdenticalToTheReference is the test this whole package
// exists to pass.
//
// The signature is over the exact bytes, so "close enough" is a payment the
// ledger refuses with a message about signatures rather than about field
// order. Comparing to the TypeScript-generated vector is the only way to know
// this port agrees with the thing the nodes were built against.
func TestTxShapesAreByteIdenticalToTheReference(t *testing.T) {
	v := load(t)
	want := map[string]string{}
	for _, s := range v.TxShapes {
		want[s.Name] = s.Canonical
	}

	built := map[string]func() (string, error){
		"onboard": func() (string, error) {
			return Canonical(OnboardTx("0xabc", Secp256k1, "onboardcontract", "varnir", vecExpire))
		},
		"send-with-to": func() (string, error) {
			return Canonical(Send(SendArgs{
				Identity: vecIdentity, Network: "TRX-NILE", Token: "#native",
				Amount: "1000000", To: "TSC9KBw",
				Contract: "transfercontract", Namespace: "varnir", Expire: vecExpire,
			}))
		},
		"send-without-to": func() (string, error) {
			return Canonical(Send(SendArgs{
				Identity: vecIdentity, Network: "TRX-NILE", Token: "#native",
				Amount:   "1000000", // To omitted - absent, not empty
				Contract: "transfercontract", Namespace: "varnir", Expire: vecExpire,
			}))
		},
		"transfer-on-ledger": func() (string, error) {
			return Canonical(TransferOnLedger(TransferArgs{
				Identity: vecIdentity, To: "deadbeef", Network: "TRX-NILE",
				Token: "#native", Amount: "1000000",
				Contract: "transfercontract", Namespace: "varnir", Expire: vecExpire,
			}))
		},
		"transfer-on-ledger-with-wallet": func() (string, error) {
			return Canonical(TransferOnLedger(TransferArgs{
				Identity: vecIdentity, To: "deadbeef", Network: "TRX-NILE",
				Token: "#native", Amount: "1000000",
				Wallet: "W", ToAddress: "0xresolvable",
				Contract: "transfercontract", Namespace: "varnir", Expire: vecExpire,
			}))
		},
		"key-change": func() (string, error) {
			return Canonical(AddKey(vecIdentity, "0xabc", Secp256k1, "keyscontract", "varnir", vecExpire))
		},
	}

	for name, build := range built {
		expected, ok := want[name]
		if !ok {
			t.Errorf("no vector named %q - the shapes and the vectors have diverged", name)
			continue
		}
		got, err := build()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got != expected {
			t.Errorf("%s is NOT byte-identical to the reference:\n got  %s\n want %s", name, got, expected)
		}
	}

	if len(built) != len(want) {
		t.Errorf("built %d shapes but the vectors carry %d - one of them has grown a shape the other has not",
			len(built), len(want))
	}
}

// An omitted optional field must be ABSENT, not empty. {"to":""} and no "to"
// at all are different signed messages, and the difference is invisible until
// two peers disagree about what the same payment is.
func TestAnOmittedFieldIsAbsentNotEmpty(t *testing.T) {
	with, err := Canonical(Send(SendArgs{
		Identity: vecIdentity, Network: "TRX-NILE", Token: "#native", Amount: "1000000",
		To: "TSC9KBw", Contract: "transfercontract", Namespace: "varnir", Expire: vecExpire,
	}))
	if err != nil {
		t.Fatal(err)
	}
	without, err := Canonical(Send(SendArgs{
		Identity: vecIdentity, Network: "TRX-NILE", Token: "#native", Amount: "1000000",
		Contract: "transfercontract", Namespace: "varnir", Expire: vecExpire,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if with == without {
		t.Fatal("supplying `to` and omitting it produced the same bytes")
	}
	if containsKey(without, `"to"`) {
		t.Errorf("the omitted form still carries a `to` key:\n%s", without)
	}
}

// $expire must be LAST. In the TypeScript reference it is assigned onto an
// already-built object, which appends - a port that declares it early builds
// a different message and finds out as a signature failure.
func TestExpireIsLast(t *testing.T) {
	got, err := Canonical(OnboardTx("0xabc", Secp256k1, "onboardcontract", "varnir", vecExpire))
	if err != nil {
		t.Fatal(err)
	}
	const tail = `"$expire":1800000000000}`
	if len(got) < len(tail) || got[len(got)-len(tail):] != tail {
		t.Errorf("$expire is not the final field:\n%s", got)
	}
}

// Onboard and key-change omit $entry ENTIRELY - absent, not empty.
func TestOnboardAndKeyChangeOmitEntry(t *testing.T) {
	for name, build := range map[string]func() (string, error){
		"onboard": func() (string, error) {
			return Canonical(OnboardTx("0xabc", Secp256k1, "onboardcontract", "varnir", vecExpire))
		},
		"key-change": func() (string, error) {
			return Canonical(AddKey(vecIdentity, "0xabc", Secp256k1, "keyscontract", "varnir", vecExpire))
		},
	} {
		got, err := build()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if containsKey(got, `"$entry"`) {
			t.Errorf("%s carries $entry, which it must omit entirely:\n%s", name, got)
		}
	}
}

func containsKey(s, key string) bool {
	for i := 0; i+len(key) <= len(s); i++ {
		if s[i:i+len(key)] == key {
			return true
		}
	}
	return false
}
