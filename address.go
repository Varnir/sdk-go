package varnir

import (
	"encoding/hex"
	"fmt"
	"math/bits"
	"regexp"
	"strings"
)

// L1 destination validation, run by Send before anything is looked up,
// signed or sent (core contract section 5.2).
//
// One rule per address family, chosen by the NETWORK's registry family:
//   - evm: 0x + 40 hex. A mixed-case address must carry a valid EIP-55
//     checksum; all-lower or all-upper carries none and is accepted.
//   - tron: a base58check T-address (21 bytes, version byte 0x41).
//   - bitcoin: btc-core's rules for the network (DecodeBtcAddress).
//
// Any other family FAILS CLOSED: it is refused, naming the family. Pinned by testdata/addresses.json,
// generated from the TypeScript reference. Keccak-256 (EIP-55 uses the
// original Keccak padding, not NIST SHA-3) is a hash function, written out
// here because the standard library does not have it.

var keccakRC = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

var keccakRot = [5][5]int{
	{0, 36, 3, 41, 18}, {1, 44, 10, 45, 2}, {62, 6, 43, 15, 61},
	{28, 55, 25, 21, 56}, {27, 20, 39, 8, 14},
}

func keccakF(a *[5][5]uint64) {
	for _, rc := range keccakRC {
		var c, d [5]uint64
		for x := 0; x < 5; x++ {
			c[x] = a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4]
		}
		for x := 0; x < 5; x++ {
			d[x] = c[(x+4)%5] ^ bits.RotateLeft64(c[(x+1)%5], 1)
		}
		var b [5][5]uint64
		for x := 0; x < 5; x++ {
			for y := 0; y < 5; y++ {
				b[y][(2*x+3*y)%5] = bits.RotateLeft64(a[x][y]^d[x], keccakRot[x][y])
			}
		}
		for x := 0; x < 5; x++ {
			for y := 0; y < 5; y++ {
				a[x][y] = b[x][y] ^ (^b[(x+1)%5][y] & b[(x+2)%5][y])
			}
		}
		a[0][0] ^= rc
	}
}

// keccak256 is Ethereum's Keccak-256 (original padding).
func keccak256(data []byte) []byte {
	const rate = 136
	padded := append(append([]byte{}, data...), 0x01)
	for len(padded)%rate != 0 {
		padded = append(padded, 0)
	}
	padded[len(padded)-1] |= 0x80
	var state [5][5]uint64
	for off := 0; off < len(padded); off += rate {
		for i := 0; i < rate/8; i++ {
			var lane uint64
			for k := 7; k >= 0; k-- {
				lane = lane<<8 | uint64(padded[off+8*i+k])
			}
			state[i%5][i/5] ^= lane
		}
		keccakF(&state)
	}
	out := make([]byte, 0, 32)
	for i := 0; i < 4; i++ {
		lane := state[i%5][i/5]
		for k := 0; k < 8; k++ {
			out = append(out, byte(lane>>(8*uint(k))))
		}
	}
	return out
}

var evmAddressPattern = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)

func evmChecksumOK(address string) bool {
	body := address[2:]
	if body == strings.ToLower(body) || body == strings.ToUpper(body) {
		return true
	}
	lower := strings.ToLower(body)
	digest := hex.EncodeToString(keccak256([]byte(lower)))
	var expected strings.Builder
	for i := 0; i < len(lower); i++ {
		ch := lower[i]
		if digest[i] >= '8' { // hex digit >= 8 (digits 8,9 and letters a-f all sort >= '8')
			expected.WriteString(strings.ToUpper(string(ch)))
		} else {
			expected.WriteByte(ch)
		}
	}
	return expected.String() == body
}

func tronOK(address string) bool {
	payload, err := base58checkDecode(address)
	return err == nil && len(payload) == 21 && payload[0] == 0x41 && len(address) == 34
}

// L1AddressProblem says why address is not a valid destination on network
// (any registry code or alias, enabled or not), or returns "" when it is. An
// unknown network is itself a problem.
func L1AddressProblem(network, address string) string {
	entry, ok := registryEntry(network)
	if !ok {
		return fmt.Sprintf("unknown chain %q", network)
	}
	if address == "" {
		return "the address is empty"
	}
	switch entry.Family {
	case "evm":
		if !evmAddressPattern.MatchString(address) {
			return fmt.Sprintf("%s is not an EVM address (0x and 40 hex characters) for %s", address, entry.Canonical)
		}
		if !evmChecksumOK(address) {
			return fmt.Sprintf("%s fails its EIP-55 checksum", address)
		}
	case "tron":
		if !tronOK(address) {
			return fmt.Sprintf("%s is not a valid Tron address (base58check, starts with T) for %s", address, entry.Canonical)
		}
	case "bitcoin":
		if _, err := DecodeBtcAddress(entry.Canonical, address); err != nil {
			return fmt.Sprintf("%s is not a valid Bitcoin address for %s: %s", address, entry.Canonical, err.(*Error).Message)
		}
	default:
		return fmt.Sprintf("%s is in the '%s' address family, which has no destination rules; refusing rather than send unchecked", entry.Canonical, entry.Family)
	}
	return ""
}

// IsValidL1Address reports whether address is a valid destination on network.
func IsValidL1Address(network, address string) bool { return L1AddressProblem(network, address) == "" }

// validateL1Address returns an ErrValidation *Error naming the problem.
func validateL1Address(network, address string) error {
	if problem := L1AddressProblem(network, address); problem != "" {
		return &Error{Code: ErrValidation, Message: problem}
	}
	return nil
}
