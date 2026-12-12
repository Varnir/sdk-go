package varnir

import (
	"crypto/sha256"
	"math/big"
	"strconv"
	"strings"
)

// Bitcoin address validation: bech32/bech32m and base58check.
//
// A port of the btc-core package's address.ts (decodeAddress /
// normaliseBtcAddress), pinned by testdata/bitcoin.json, which is generated
// FROM btc-core. We pay P2PKH, P2SH, P2WPKH, P2WSH and P2TR; witness versions
// 2-16 and v1 programs that are not 32 bytes are refused (fail closed), and so
// is an address for another Bitcoin network.

// BtcAddress is a decoded Bitcoin address.
type BtcAddress struct {
	// Type is "p2pkh", "p2sh", "p2wpkh", "p2wsh" or "p2tr".
	Type string
	// Hash is the hash or witness program the address commits to.
	Hash []byte
	// Address is the canonical form (bech32 lower-case, base58 as given).
	Address string
}

type btcParams struct {
	hrp   string
	p2pkh byte
	p2sh  byte
}

// btc-core's BTC_NETWORKS.
var btcNetworks = map[string]btcParams{
	"btc":          {"bc", 0x00, 0x05},
	"btc-testnet4": {"tb", 0x6f, 0xc4},
	"btc-signet":   {"tb", 0x6f, 0xc4},
	"btc-regtest":  {"bcrt", 0x6f, 0xc4},
}

const (
	bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	b58Alphabet   = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	bech32Const   = 1
	bech32mConst  = 0x2bc830a3
)

var bech32Generator = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func btcBad(msg string) error { return &Error{Code: ErrValidation, Message: msg} }

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= bech32Generator[i]
			}
		}
	}
	return chk
}

func bech32HrpExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32Decode(s string) (hrp string, data []byte, constant uint32, err error) {
	if len(s) > 90 {
		return "", nil, 0, btcBad("Bech32 string too long")
	}
	hasLower, hasUpper := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 33 || c > 126 {
			return "", nil, 0, btcBad("Bech32 character out of range")
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "", nil, 0, btcBad("Bech32 mixed case")
	}
	s = strings.ToLower(s)
	pos := strings.LastIndex(s, "1")
	if pos < 1 {
		return "", nil, 0, btcBad("Bech32 missing or empty human-readable part")
	}
	if pos+7 > len(s) {
		return "", nil, 0, btcBad("Bech32 checksum too short")
	}
	hrp = s[:pos]
	for _, ch := range s[pos+1:] {
		d := strings.IndexRune(bech32Charset, ch)
		if d == -1 {
			return "", nil, 0, btcBad("Bech32 invalid data character")
		}
		data = append(data, byte(d))
	}
	check := bech32Polymod(append(bech32HrpExpand(hrp), data...))
	if check != bech32Const && check != bech32mConst {
		return "", nil, 0, btcBad("Bech32 invalid checksum")
	}
	return hrp, data[:len(data)-6], check, nil
}

func bits5to8(data []byte) ([]byte, error) {
	acc, bits := uint32(0), uint(0)
	var out []byte
	for _, v := range data {
		acc = acc<<5 | uint32(v)
		bits += 5
		for bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits)&0xff)
		}
		acc &= (1 << bits) - 1
	}
	if bits >= 5 || acc != 0 {
		return nil, btcBad("Invalid padding")
	}
	return out, nil
}

func decodeSegwit(expectedHrp, addr string) (int, []byte, error) {
	hrp, data, constant, err := bech32Decode(addr)
	if err != nil {
		return 0, nil, err
	}
	if hrp != expectedHrp {
		return 0, nil, btcBad("Wrong network prefix")
	}
	if len(data) < 1 {
		return 0, nil, btcBad("Empty data section")
	}
	version := int(data[0])
	if version > 16 {
		return 0, nil, btcBad("Invalid witness version")
	}
	program, err := bits5to8(data[1:])
	if err != nil {
		return 0, nil, err
	}
	if len(program) < 2 || len(program) > 40 {
		return 0, nil, btcBad("Invalid program length")
	}
	if version == 0 && len(program) != 20 && len(program) != 32 {
		return 0, nil, btcBad("Invalid program length for witness version 0")
	}
	if (version == 0) != (constant == bech32Const) {
		if version == 0 {
			return 0, nil, btcBad("Witness v0 must use bech32")
		}
		return 0, nil, btcBad("Witness v1+ must use bech32m")
	}
	return version, program, nil
}

func base58checkDecode(s string) ([]byte, error) {
	n := new(big.Int)
	fiftyEight := big.NewInt(58)
	for _, ch := range s {
		d := strings.IndexRune(b58Alphabet, ch)
		if d == -1 {
			return nil, btcBad("Invalid base58 character")
		}
		n.Mul(n, fiftyEight)
		n.Add(n, big.NewInt(int64(d)))
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	raw := append(make([]byte, zeros), n.Bytes()...)
	if len(raw) < 5 {
		return nil, btcBad("base58check too short")
	}
	payload, check := raw[:len(raw)-4], raw[len(raw)-4:]
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	if string(second[:4]) != string(check) {
		return nil, btcBad("Invalid base58check checksum")
	}
	return payload, nil
}

// DecodeBtcAddress decodes an address for one network ("btc", "btc-testnet4", "btc-signet"
// or "btc-regtest"). It returns an *Error with ErrValidation on anything
// malformed, on an address for another network, and on witness versions we
// refuse to pay.
func DecodeBtcAddress(network, address string) (BtcAddress, error) {
	params, ok := btcNetworks[network]
	if !ok {
		return BtcAddress{}, btcBad("Unknown Bitcoin network: " + network)
	}
	if address == "" {
		return BtcAddress{}, btcBad("Empty address")
	}
	if strings.TrimSpace(address) != address {
		return BtcAddress{}, btcBad("Address has surrounding whitespace")
	}
	if strings.HasPrefix(strings.ToLower(address), params.hrp+"1") {
		version, program, err := decodeSegwit(params.hrp, address)
		if err != nil {
			return BtcAddress{}, err
		}
		canonical := strings.ToLower(address)
		if version == 0 {
			if len(program) == 20 {
				return BtcAddress{"p2wpkh", program, canonical}, nil
			}
			return BtcAddress{"p2wsh", program, canonical}, nil
		}
		if version == 1 && len(program) == 32 {
			return BtcAddress{"p2tr", program, canonical}, nil
		}
		return BtcAddress{}, btcBad("Unsupported witness version " + strconv.Itoa(version))
	}
	payload, err := base58checkDecode(address)
	if err != nil {
		return BtcAddress{}, btcBad("Not a valid Bitcoin address for this network")
	}
	if len(payload) != 21 {
		return BtcAddress{}, btcBad("Invalid base58 address length")
	}
	switch payload[0] {
	case params.p2pkh:
		return BtcAddress{"p2pkh", payload[1:], address}, nil
	case params.p2sh:
		return BtcAddress{"p2sh", payload[1:], address}, nil
	}
	return BtcAddress{}, btcBad("Address is for a different network")
}

// NormaliseBtcAddress returns the canonical form of a valid address and an
// error exactly when DecodeBtcAddress returns one.
func NormaliseBtcAddress(network, address string) (string, error) {
	d, err := DecodeBtcAddress(network, address)
	if err != nil {
		return "", err
	}
	return d.Address, nil
}

// IsValidBtcAddress reports whether DecodeBtcAddress accepts the address.
func IsValidBtcAddress(network, address string) bool {
	_, err := DecodeBtcAddress(network, address)
	return err == nil
}
