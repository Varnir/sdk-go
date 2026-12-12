package varnir

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Transport sends a signed transaction to the ledger and reads from the
// gateway, walking a list of nodes until one answers.
//
// It also holds the SECOND base URL. Varnir speaks to two services: the
// minigate gateways (a list, walked) and scanner-web's API (one origin,
// everything under /api/). They are different hosts with different auth, and
// a port that models one base URL sends /api reads to a gateway and gets a
// 404 that looks like an empty account.
type Transport struct {
	// Nodes are tried in order. More than one is the point: a single
	// unreachable node must not look like a rejected transaction.
	Nodes []string
	// APIBaseURL is scanner-web's origin. Empty is legitimate - a client that
	// never touches an /api route needs none - so the API methods check it
	// and name the option rather than dereferencing an empty string into a
	// request against "/api/...".
	APIBaseURL string
	// HTTP is the client used for every call. Replaceable in tests.
	HTTP *http.Client

	// random and sleep are the lock-retry jitter and wait of
	// SubmitToStreamNode; nil means math/rand and a real timer. Tests set them.
	random func() float64
	sleep  func(ctx context.Context, d time.Duration) error
}

// NewTransport builds a transport over the given node URLs.
func NewTransport(nodes ...string) *Transport {
	return &Transport{
		Nodes: nodes,
		HTTP:  &http.Client{Timeout: 30 * time.Second},
	}
}

// ledgerResponse is the shape a node returns for a submitted transaction.
type ledgerResponse struct {
	Summary struct {
		// Commit is what decides success. See Submit.
		Commit int `json:"commit"`
		// Errors is NOT the failure test, despite the name.
		Errors []string `json:"errors"`
	} `json:"$summary"`
	Streams struct {
		Updated []map[string]any `json:"updated"`
		// New is LOAD-BEARING, not informational. A treasury-gated transfer
		// succeeds without sending: the contract returns before it commits
		// the transfer, having written the request to a new stream instead.
		// From out here the two outcomes are indistinguishable - same shape
		// of success, same umid - so the ONLY way to tell a held transfer
		// from a sent one is to look at what was created.
		New []map[string]any `json:"new"`
	} `json:"$streams"`
	UMID string `json:"$umid"`
	// Responses are what the contracts returned (returnToRemote), when any.
	Responses any `json:"$responses"`
}

// SubmitResult is what the ledger did, for a caller that has to tell a
// committed transfer from a held one.
//
// Submit returns only a umid, which is the right shape for the writes where
// a umid IS the outcome. It is the wrong shape for a transfer: see
// ledgerResponse.Streams.New.
type SubmitResult struct {
	UMID string
	// CreatedStreams are the stream ids this transaction brought into
	// existence, in the order the ledger reported them.
	CreatedStreams []string
	// Responses is the ledger's $responses, decoded (numbers are float64),
	// or nil: what the contracts returned - a hold, a proposal id, a count.
	Responses any
}

// Submit posts a signed transaction envelope and reports what the ledger did.
//
// COMMIT DECIDES SUCCESS, NOT ERRORS. `$summary.errors` can be non-empty on a
// transaction that committed perfectly well - a node that voted late, or
// disagreed and lost, still lands in that array. Reading it as the failure
// test makes a successful payment look failed, and the natural next move is to
// send it again. That double-send is the exact bug this comment exists to
// prevent, and every Varnir SDK gates on `$summary.commit > 0` for the same
// reason.
//
// The envelope is an ordered object and MUST be serialised through
// al.CanonicalBytes, never encoding/json. al.Object keeps its fields
// unexported, so json.Marshal returns "{}" - a perfectly well-formed empty
// transaction that a node accepts the shape of and does nothing with. Caught
// by a test that inspected the request body; the transport tests passed
// without noticing, because they only checked the response.
func (t *Transport) Submit(ctx context.Context, envelope *al.Object) (umid string, err error) {
	res, err := t.SubmitDetailed(ctx, envelope)
	if err != nil {
		return "", err
	}
	return res.UMID, nil
}

// SubmitDetailed is Submit, plus the streams the transaction created.
//
// A transfer needs them: a held transfer and a sent one are the same shape
// of success with the same umid, and the created streams are the only thing
// that tells them apart. Everything else can use Submit.
func (t *Transport) SubmitDetailed(ctx context.Context, envelope *al.Object) (*SubmitResult, error) {
	return t.submitVia(ctx, t.Nodes, envelope)
}

// submitVia is SubmitDetailed over an explicit node list, walked in order.
func (t *Transport) submitVia(ctx context.Context, nodes []string, envelope *al.Object) (*SubmitResult, error) {
	body, err := al.CanonicalBytes(envelope)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}

	var lastErr error
	hadTransportFailure := false
	for _, node := range nodes {
		res, err := t.post(ctx, node, body)
		if err != nil {
			// Transport failure: try the next node. A node being down is not
			// the ledger's answer. Recorded on whatever rejection a LATER
			// node gives, because that node may be refusing a duplicate of a
			// transaction this one actually committed before losing the
			// reply - a caller must not treat that rejection as a clean
			// refusal safe to edit and retry.
			lastErr = err
			hadTransportFailure = true
			continue
		}

		if res.Summary.Commit > 0 {
			created := make([]string, 0, len(res.Streams.New))
			for _, stream := range res.Streams.New {
				if id, ok := stream["id"].(string); ok && id != "" {
					created = append(created, id)
				}
			}
			return &SubmitResult{UMID: res.UMID, CreatedStreams: created, Responses: res.Responses}, nil
		}

		// Committed nothing. NOW the errors array is the explanation, and the
		// node has given a real answer - so stop walking rather than asking
		// another node and getting the same refusal.
		message := strings.Join(res.Summary.Errors, "; ")
		if message == "" {
			message = "the ledger committed nothing and gave no reason"
		}
		rej := newRejection(message)
		rej.AfterTransportFailure = hadTransportFailure
		return nil, rej
	}

	return nil, &Error{
		Code: ErrNodeUnreachable,
		Message: fmt.Sprintf(
			"no ledger node answered (tried %d): %v - this is a transport failure, "+
				"NOT a rejected transaction, and the transaction may or may not have landed",
			len(nodes), lastErr),
		Retryable: true,
	}
}

func (t *Transport) post(ctx context.Context, node string, body []byte) (*ledgerResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, node, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")

	resp, err := t.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// Activeledger can answer with a non-2xx HTTP status AND a valid,
	// parseable ledger rejection body - the status is not the outcome, the
	// body is. Reading a 5xx as a transport failure without looking at the
	// body would move on to the next node with the SAME rejected bytes,
	// which is a known crash hazard. Only a body that fails to parse counts
	// as a transport failure, whatever the status.
	var out ledgerResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s returned unreadable JSON (status %d): %w", node, resp.StatusCode, err)
	}
	return &out, nil
}

// GetRaw reads a path from the first gateway that answers, unparsed.
//
// Reads walk the same node list as writes, for the same reason: one gateway
// being down should not present as "this identity does not exist".
//
// The body comes back as bytes because minigate does not consistently answer
// in JSON. Several routes reply with a bare, unquoted plain-text string -
// `/receipt/*` sends the literal text `Invalid UMID`, not the JSON string
// `"Invalid UMID"` - and do it with a 200. A caller that has to tell that
// apart from a document needs the bytes, not a parse error.
func (t *Transport) GetRaw(ctx context.Context, path string) ([]byte, error) {
	var lastErr error
	for _, node := range t.Nodes {
		raw, err := t.getFrom(ctx, node, path)
		if err != nil {
			if ve, ok := err.(*Error); ok && ve.Code == ErrNotFound {
				// A 404 is an answer, and every gateway will give the same
				// one. Walking on would just collect it again.
				return nil, ve
			}
			lastErr = err
			continue
		}
		return raw, nil
	}
	return nil, &Error{
		Code:      ErrNodeUnreachable,
		Message:   fmt.Sprintf("no gateway answered for %s (tried %d): %v", path, len(t.Nodes), lastErr),
		Retryable: true,
	}
}

// getFrom reads a path from ONE named gateway.
//
// Separate from GetRaw because a few routes are node-local rather than
// network-wide - a pool claim, and a deposit lookup - and for those "this
// gateway says no" is not the network's answer, so each has to be asked in
// turn rather than stopping at the first that replies.
func (t *Transport) getFrom(ctx context.Context, node, path string) ([]byte, error) {
	url := strings.TrimRight(node, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := t.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf("%s returned 404", path)}
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%s returned %d", url, resp.StatusCode)
	}
	return raw, nil
}

// GatewayHTTPError is a single gateway GET answering with a non-2xx status,
// carrying that status so a caller can tell "this gateway said 404" from any
// other failure without inspecting Error(). errors.As unwraps to this type -
// see send()'s address-lookup routing, which needs exactly that to
// distinguish "not a Varnir address" (404) from a real outage.
//
// Thrown only by GetChecked. GetRaw itself is unchanged and keeps treating a
// 404 (or any other status) as a terminal, ordinary answer from the first
// gateway that responds at all, because every other route this SDK reads
// reports its own refusals inside a 200 body.
type GatewayHTTPError struct {
	// Status is the HTTP status the LAST-tried gateway answered with.
	Status int

	message string
}

func (e *GatewayHTTPError) Error() string { return e.message }

// GetChecked reads a path, advancing to the NEXT gateway on ANY non-2xx
// status too - not just a transport failure - unlike GetRaw, which stops at
// the first gateway that answers with a status at all.
//
// Matches gateway-get.ts's gatewayGet exactly: a 2xx from any gateway wins
// immediately; once every gateway has failed, the LAST one's outcome is what
// gets reported - a *GatewayHTTPError carrying its status when that attempt
// got an HTTP answer, or a generic NODE_UNREACHABLE *Error when it did not (so
// a 500-then-404 sequence is reported as 404, "not found", never as the 500,
// and a genuine outage after an earlier HTTP status still reads as an
// outage).
//
// Used only where the STATUS ITSELF is the answer - currently
// VarnirClient.Send's ledger-routing lookup (GET /wallets/by-address/...),
// where a 404 means "not a Varnir address" and any other failure must not be
// read the same way. Every other read in this SDK keeps using GetRaw.
func (t *Transport) GetChecked(ctx context.Context, path string) ([]byte, error) {
	suffix := path
	if !strings.HasPrefix(path, "/") {
		suffix = "/" + path
	}

	var lastStatus int
	haveStatus := false
	var lastErr error

	for _, node := range t.Nodes {
		url := strings.TrimRight(node, "/") + suffix
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			lastErr = err
			haveStatus = false
			continue
		}
		resp, err := t.HTTP.Do(req)
		if err != nil {
			lastErr = err
			haveStatus = false
			continue
		}
		raw, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			haveStatus = false
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return raw, nil
		}
		lastStatus = resp.StatusCode
		haveStatus = true
		lastErr = fmt.Errorf("gateway %s responded %d", suffix, resp.StatusCode)
	}

	if haveStatus {
		return nil, &GatewayHTTPError{
			Status: lastStatus,
			message: fmt.Sprintf(
				"none of the %d gateways answered %s with success - the last responded %d",
				len(t.Nodes), suffix, lastStatus),
		}
	}
	return nil, &Error{
		Code:      ErrNodeUnreachable,
		Message:   fmt.Sprintf("no gateway answered %s (tried %d): %v", suffix, len(t.Nodes), lastErr),
		Retryable: true,
	}
}

// GetJSON reads a JSON document from the first gateway that answers.
func (t *Transport) GetJSON(ctx context.Context, path string, out any) error {
	raw, err := t.GetRaw(ctx, path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &Error{Code: ErrValidation, Message: fmt.Sprintf("%s returned unreadable JSON: %v", path, err)}
	}
	return nil
}

// PostJSON posts a body to the first gateway that answers - the write-side
// twin of GetRaw, for the gateway's own routes rather than the ledger's.
//
// `out` may be nil when the answer does not matter.
func (t *Transport) PostJSON(ctx context.Context, path string, body []byte, out any) error {
	var lastErr error
	for _, node := range t.Nodes {
		url := strings.TrimRight(node, "/") + path
		raw, err := t.postTo(ctx, url, body)
		if err != nil {
			lastErr = err
			continue
		}
		if out == nil {
			return nil
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return &Error{Code: ErrValidation, Message: fmt.Sprintf("%s returned unreadable JSON: %v", path, err)}
		}
		return nil
	}
	return &Error{
		Code:      ErrNodeUnreachable,
		Message:   fmt.Sprintf("no gateway answered for %s (tried %d): %v", path, len(t.Nodes), lastErr),
		Retryable: true,
	}
}

// PostAll posts the same body to EVERY gateway and succeeds if at least one
// accepts it.
//
// Not the same failover as PostJSON, and the difference is the point. A
// resting order wants to reach every matcher, because whichever gateway ends
// up pairing it has to already hold it - stopping at the first that answers
// would leave the order invisible to the rest of the network.
func (t *Transport) PostAll(ctx context.Context, path string, body []byte) error {
	var lastErr error
	accepted := false
	for _, node := range t.Nodes {
		if _, err := t.postTo(ctx, strings.TrimRight(node, "/")+path, body); err != nil {
			lastErr = err
			continue
		}
		accepted = true
	}
	if accepted {
		return nil
	}
	return &Error{
		Code:      ErrNodeUnreachable,
		Message:   fmt.Sprintf("no gateway accepted %s (tried %d): %v", path, len(t.Nodes), lastErr),
		Retryable: true,
	}
}

func (t *Transport) postTo(ctx context.Context, url string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")

	resp, err := t.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%s returned %d", url, resp.StatusCode)
	}
	return raw, nil
}

// EncodePathSegment percent-encodes a path segment the way JavaScript's
// encodeURIComponent does.
//
// NOT url.PathEscape, which leaves ':' alone - and ':' is exactly what is at
// stake here. The identity meta document is read at `<identity>:stream`, so
// the reference sends `%3Astream` and this must too; sending a bare colon
// asks a different route for a different thing. The recorded vectors pin the
// escaped form.
func EncodePathSegment(s string) string {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
	var b strings.Builder
	for _, c := range []byte(s) {
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteString(fmt.Sprintf("%%%02X", c))
	}
	return b.String()
}
