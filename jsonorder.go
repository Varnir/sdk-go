package varnir

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
)

// objectKeys returns the keys of the JSON object at path inside raw, in the
// order JavaScript's Object.keys gives them: integer-like keys first,
// ascending, then the rest in document order (a repeated key keeps its first
// position). Nil when there is no object there.
//
// Go maps forget order, and several reference results are lists built by
// walking an object (getBalances over layer2, the known recipients of a
// withdrawal hold), so the order is read from the bytes rather than guessed.
func objectKeys(raw []byte, path ...string) []string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for _, step := range path {
		if !enterKey(dec, step) {
			return nil
		}
	}
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil
	}
	seen := map[string]bool{}
	var integers []uint64
	var names []string
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil
		}
		key, _ := keyTok.(string)
		if err := skipValue(dec); err != nil {
			return nil
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		if n, ok := arrayIndex(key); ok {
			integers = append(integers, n)
			continue
		}
		names = append(names, key)
	}
	sort.Slice(integers, func(i, j int) bool { return integers[i] < integers[j] })
	out := make([]string, 0, len(integers)+len(names))
	for _, n := range integers {
		out = append(out, strconv.FormatUint(n, 10))
	}
	return append(out, names...)
}

// arrayIndex reports whether key is a canonical array index (0 .. 2^32-2),
// which JavaScript orders before every other key.
func arrayIndex(key string) (uint64, bool) {
	if key == "" || (len(key) > 1 && key[0] == '0') {
		return 0, false
	}
	n, err := strconv.ParseUint(key, 10, 64)
	if err != nil || n > 4294967294 {
		return 0, false
	}
	return n, true
}

// enterKey advances dec into the value of key in the object that comes next.
func enterKey(dec *json.Decoder, key string) bool {
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return false
	}
	found := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return false
		}
		if name, _ := keyTok.(string); name == key {
			// The first occurrence is entered. JSON.parse keeps the last
			// one, but only for a document that repeats a key on the path,
			// which no ledger document does.
			found = true
			break
		}
		if err := skipValue(dec); err != nil {
			return false
		}
	}
	return found
}

// skipValue consumes one JSON value.
func skipValue(dec *json.Decoder) error {
	var discard json.RawMessage
	return dec.Decode(&discard)
}
