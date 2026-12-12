package varnir

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Stream reads straight from the public ledger nodes, with no gateway,
// accepted only when enough nodes agree - the port of chain-client's
// node-read.ts. Spec: the tenant-tag and node-reads port spec.
//
// THE REQUEST. Every Activeledger node serves POST /a/stream with the body
// {"$streams": [id, ...]}; GET /a/stream/<id> is 403. The reply is a JSON
// array in no promised order: the state document of each id the node holds
// (its _id, a _rev, and the contract's fields), the "<id>:stream" meta
// (whose umid is the last transaction that wrote the stream), and
// {"_id": id, "locked": true} (no _rev) for a stream a transaction is writing
// on that node right now. An id the node does not hold has no element.
// Any ":volatile" id makes the whole request 403, so ids with a ":" are
// refused here, before anything is sent.
//
// SINGLE NODE (quorum 1, the default). The nodes are asked ONE AT A TIME, in
// the order given. The first request names every id; each id a node answers
// (a state, or "not held") is settled by that answer and no other node is
// asked about it. Only the ids still unanswered go to the next node, in a new
// request. An id no node answers fails. The reply is unsigned, but the ledger
// re-checks everything a tagged transfer depends on and refuses a fee above
// the signed maxFee, so a wrong single-node read costs a refusal, not funds.
//
// STRICT (quorum >= 2, opt-in). Every node is asked at once. A node's answer for an id is its STATE: the state _rev, the meta
// umid, and the state document itself (canonical JSON). Two answers agree
// only when all three are equal. "Not held" is an answer too. The read
// succeeds when the largest group of agreeing nodes has at least quorum
// members and every other group is smaller. A node that times out, refuses,
// answers a non-2xx status or something that is not an array, or reports the
// stream locked gives NO answer for that id: it is counted for neither side.

// DefaultNodeReadQuorum is the default node-read mode: 1 = read from one node,
// falling down the list only when a node gives no usable answer. 2 or more is
// strict mode: that many nodes must return the same state.
const DefaultNodeReadQuorum = 1

// DefaultNodeReadTimeout is the per-node wait for a POST /a/stream answer.
const DefaultNodeReadTimeout = 10 * time.Second

// userAgent is sent on node reads. The testnet nodes sit behind Cloudflare,
// which refuses a request with a missing or script-default agent (403, "error
// code: 1010"); naming this SDK is also the honest thing to send.
const userAgent = "varnir-sdk-go"

// NodeReadResult is one id's outcome. When OK, Doc is the agreed state
// document exactly as the nodes sent it (including _id and _rev), or nil when
// the quorum agrees the stream does not exist. When not OK, Reason says what
// the nodes answered.
type NodeReadResult struct {
	OK     bool
	Doc    map[string]any
	Reason string
}

// nodeAnswer is one node's answer for one id.
type nodeAnswer struct {
	node  int
	none  string // set: no answer, and why
	key   string
	label string
	doc   map[string]any
}

// CanonicalJSONSorted is JSON with object keys sorted at every level, arrays
// in order, no whitespace and scalars as JSON.stringify writes them: the same
// document gives the same string on every node. value is what encoding/json
// decodes into an interface (map[string]any, []any, string, float64, bool,
// nil) or an *al.Object; anything else is an error.
func CanonicalJSONSorted(value any) (string, error) {
	var sb strings.Builder
	if err := writeSorted(&sb, value); err != nil {
		return "", err
	}
	return sb.String(), nil
}

func writeSorted(sb *strings.Builder, value any) error {
	switch v := value.(type) {
	case nil:
		sb.WriteString("null")
	case bool:
		if v {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case string:
		sb.WriteString(jsQuote(v))
	case float64:
		s, err := al.CanonicalJSON(v)
		if err != nil {
			return err
		}
		sb.WriteString(s)
	case int:
		return writeSorted(sb, float64(v))
	case int64:
		return writeSorted(sb, float64(v))
	case []any:
		sb.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := writeSorted(sb, item); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(jsQuote(k))
			sb.WriteByte(':')
			if err := writeSorted(sb, v[k]); err != nil {
				return err
			}
		}
		sb.WriteByte('}')
	case *al.Object:
		decoded := map[string]any{}
		for _, k := range v.Keys() {
			item, _ := v.Get(k)
			decoded[k] = item
		}
		return writeSorted(sb, decoded)
	case []al.Value:
		items := make([]any, len(v))
		for i, item := range v {
			items[i] = item
		}
		return writeSorted(sb, items)
	default:
		return fmt.Errorf("canonical json: unsupported type %T", value)
	}
	return nil
}

// jsQuote writes a string the way JSON.stringify does: only the quote, the
// backslash and control characters are escaped; everything else (including
// U+2028 and non-ASCII) goes through as it is.
func jsQuote(s string) string {
	var sb strings.Builder
	sb.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			// A lone surrogate kept by parseNodeJSON (three WTF-8 bytes) is
			// written as the escape JSON.stringify gives it; any other bad
			// byte is U+FFFD.
			if i+2 < len(s) && s[i] == 0xED && s[i+1] >= 0xA0 && s[i+1] <= 0xBF && s[i+2]&0xC0 == 0x80 {
				u := rune(s[i]&0x0F)<<12 | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F)
				fmt.Fprintf(&sb, `\u%04x`, u)
				i += 3
				continue
			}
			sb.WriteString(`�`)
		case r == '"':
			sb.WriteString(`\"`)
		case r == '\\':
			sb.WriteString(`\\`)
		case r == '\b':
			sb.WriteString(`\b`)
		case r == '\f':
			sb.WriteString(`\f`)
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\r':
			sb.WriteString(`\r`)
		case r == '\t':
			sb.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(&sb, `\u%04x`, r)
		default:
			sb.WriteRune(r)
		}
		i += size
	}
	sb.WriteByte('"')
	return sb.String()
}

// askNode returns one node's reply array, or a short reason it gave none.
func askNode(ctx context.Context, httpc *http.Client, node string, body []byte, timeout time.Duration) ([]any, string) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(node, "/")+"/a/stream", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Sprintf("unreachable (%v)", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := httpc.Do(req)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Sprintf("timed out after %d ms", timeout.Milliseconds())
		}
		return nil, fmt.Sprintf("unreachable (%v)", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	// Spec rule 2: the deadline (ctx) aborts the exchange, closing the socket,
	// and the body is read through an 8 MB cap whichever comes first.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxNodeReadBody+1))
	if err == nil && len(raw) > maxNodeReadBody {
		return nil, fmt.Sprintf("reply larger than %d bytes", maxNodeReadBody)
	}
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Sprintf("timed out after %d ms", timeout.Milliseconds())
		}
		return nil, fmt.Sprintf("unreachable (%v)", err)
	}
	// UseNumber keeps every number as text, so one element holding 1e999 (which
	// float64 cannot carry) costs only the id it belongs to, not the whole
	// reply; answerFor converts the elements it uses.
	parsed, err := parseNodeJSON(raw)
	if errors.Is(err, errNodeValues) {
		return nil, err.Error()
	}
	if err != nil {
		return nil, fmt.Sprintf("unreachable (%v)", err)
	}
	arr, ok := parsed.([]any)
	if !ok {
		return nil, "not an array"
	}
	return arr, ""
}

// answerFor is what one node's reply says about one id.
func answerFor(node int, reply []any, replyErr string, id string) nodeAnswer {
	if replyErr != "" {
		return nodeAnswer{node: node, none: replyErr}
	}
	var state, meta map[string]any
	for _, d := range reply {
		m, ok := d.(map[string]any)
		if !ok {
			continue
		}
		if state == nil && m["_id"] == id {
			state = m
		}
		if meta == nil && m["_id"] == id+":stream" {
			meta = m
		}
	}
	isLocked := func(m map[string]any) bool {
		if m == nil {
			return false
		}
		_, hasRev := m["_rev"]
		return m["locked"] == true && !hasRev
	}
	if isLocked(state) || isLocked(meta) {
		return nodeAnswer{node: node, none: "locked"}
	}
	if state == nil {
		return nodeAnswer{node: node, key: "absent", label: "not found"}
	}
	rev, ok := state["_rev"].(string)
	if !ok {
		return nodeAnswer{node: node, none: "no _rev"}
	}
	// Numbers become float64 here, so 1, 1.0 and 1e0 are one value; a number
	// float64 cannot carry (1e999) or a document nested deeper than
	// maxNodeReadDepth gives no answer, and is never written as null.
	conv, err := numbersToFloat(state, 1)
	if err != nil {
		return nodeAnswer{node: node, none: "unreadable state"}
	}
	state = conv.(map[string]any)
	var umid any
	umidLabel := "none"
	if meta != nil {
		if u, ok := meta["umid"].(string); ok {
			umid = u
			umidLabel = u
		}
	}
	key, err := CanonicalJSONSorted([]any{rev, umid, state})
	if err != nil {
		return nodeAnswer{node: node, none: "unreadable state"}
	}
	return nodeAnswer{node: node, key: key, label: fmt.Sprintf("_rev %s umid %s", rev, umidLabel), doc: state}
}

// maxNodeReadBody is the hard cap on a node's reply (spec rule 2): 8 MB.
const maxNodeReadBody = 8388608

// maxNodeReadDepth is the nesting limit of the spec's "Hostile replies": the
// [_rev, umid, state] array's elements are level 1.
const maxNodeReadDepth = 512

// numbersToFloat returns v with every json.Number as float64, or an error for
// a number that is not finite or a document nested deeper than the limit.
func numbersToFloat(v any, depth int) (any, error) {
	if depth > maxNodeReadDepth {
		return nil, fmt.Errorf("nested deeper than %d", maxNodeReadDepth)
	}
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, fmt.Errorf("number %s is not finite", x)
		}
		return f, nil
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			c, err := numbersToFloat(item, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = c
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			c, err := numbersToFloat(item, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = c
		}
		return out, nil
	}
	return v, nil
}

// ReadStreamsFromNodes reads ids (bare stream ids, no ":" suffix) from nodes
// (in preference order) and returns, per id, the answer of the first node that
// gives one (quorum 1, the default) or the state at least quorum nodes agree
// on (quorum >= 2); see the comment at the top of this file. It never fails
// for a node failure: a read no node answers comes back with OK false. It
// returns an error only for a bad id or a bad quorum (below 1; zero means
// DefaultNodeReadQuorum). timeout is per node; zero means
// DefaultNodeReadTimeout.
func ReadStreamsFromNodes(ctx context.Context, httpc *http.Client, nodes []string, ids []string, quorum int, timeout time.Duration) (map[string]NodeReadResult, error) {
	if quorum == 0 {
		quorum = DefaultNodeReadQuorum
	}
	if quorum < 1 {
		return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf(
			"nodeReadQuorum must be a whole number of at least 1 (1 = one node, 2 or more = that many nodes must agree); got %d", quorum)}
	}
	for _, id := range ids {
		if id == "" || strings.Contains(id, ":") {
			return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("A node read takes bare stream ids (no ':' suffix); got '%s'", id)}
		}
	}
	if timeout <= 0 {
		timeout = DefaultNodeReadTimeout
	}
	if httpc == nil {
		httpc = http.DefaultClient
	}
	bodyFor := func(want []string) ([]byte, error) {
		asked := make([]any, 0, len(want)*2)
		for _, id := range want {
			asked = append(asked, id, id+":stream")
		}
		return json.Marshal(map[string]any{"$streams": asked})
	}
	body, err := bodyFor(ids)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}

	if quorum == 1 {
		results := make(map[string]NodeReadResult, len(ids))
		seen := make(map[string][]string, len(ids))
		pending := append([]string(nil), ids...)
		for i, node := range nodes {
			if len(pending) == 0 {
				break
			}
			if i > 0 {
				if body, err = bodyFor(pending); err != nil {
					return nil, &Error{Code: ErrValidation, Message: err.Error()}
				}
			}
			reply, reason := askNode(ctx, httpc, node, body, timeout)
			var still []string
			for _, id := range pending {
				a := answerFor(i, reply, reason, id)
				if a.none != "" {
					seen[id] = append(seen[id], fmt.Sprintf("node %d: %s", i+1, a.none))
					still = append(still, id)
					continue
				}
				results[id] = NodeReadResult{OK: true, Doc: a.doc}
			}
			pending = still
		}
		for _, id := range pending {
			results[id] = NodeReadResult{Reason: fmt.Sprintf(
				"none of the %d ledger nodes gave a usable answer (%s)", len(nodes), strings.Join(seen[id], "; "))}
		}
		return results, nil
	}

	replies := make([][]any, len(nodes))
	reasons := make([]string, len(nodes))
	var wg sync.WaitGroup
	for i, node := range nodes {
		wg.Add(1)
		go func(i int, node string) {
			defer wg.Done()
			replies[i], reasons[i] = askNode(ctx, httpc, node, body, timeout)
		}(i, node)
	}
	wg.Wait()

	results := make(map[string]NodeReadResult, len(ids))
	for _, id := range ids {
		answers := make([]nodeAnswer, len(nodes))
		counts := map[string]int{}
		var order []string
		first := map[string]nodeAnswer{}
		for i := range nodes {
			a := answerFor(i, replies[i], reasons[i], id)
			answers[i] = a
			if a.none != "" {
				continue
			}
			if counts[a.key] == 0 {
				order = append(order, a.key)
				first[a.key] = a
			}
			counts[a.key]++
		}
		bestKey, bestN, secondN := "", 0, 0
		for _, k := range order {
			n := counts[k]
			if n > bestN {
				secondN = bestN
				bestKey, bestN = k, n
			} else if n > secondN {
				secondN = n
			}
		}
		if bestN >= quorum && secondN < bestN {
			results[id] = NodeReadResult{OK: true, Doc: first[bestKey].doc}
			continue
		}
		seen := make([]string, len(answers))
		for i, a := range answers {
			if a.none != "" {
				seen[i] = fmt.Sprintf("node %d: %s", a.node+1, a.none)
			} else {
				seen[i] = fmt.Sprintf("node %d: %s", a.node+1, a.label)
			}
		}
		results[id] = NodeReadResult{Reason: fmt.Sprintf(
			"%d of %d ledger nodes must return the same state, and they did not (%s)", quorum, len(nodes), strings.Join(seen, "; "))}
	}
	return results, nil
}
