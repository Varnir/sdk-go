package varnir

// A faithful fake of the world CreateInvoice talks to, as an http.RoundTripper
// (so URL building, headers, signing and serialisation under test are the real
// ones and only the socket is replaced). It mirrors the Python reference
// suite's fake (tests/test_ledger_invoices.py), and is faithful in the ways
// the plan (section 6b) demands, or a stale-read bug passes unseen:
//
//   - each claim makes a NEW wallet id (claimIDs, in order);
//   - listLag keeps a claimed wallet out of the wallet list, as the
//     asynchronous wallet index does;
//   - the contract's own INVOICE_AMOUNT_TAKEN <n> and INVOICE_WALLET_FULL are
//     enforced on commit;
//   - a transaction's umid is sha256 of its $tx bytes as sent (network build
//     51103 or more), and the same $tx again is refused "Transaction Exists"
//     before any contract runs, as the engine does;
//   - every ledger read is a fresh copy (a JSON round trip, so a held
//     reference never sees later commits), and a commit is applied only when
//     the fake ledger commits.
//
// Two gateways are configured so a transport failure on the first and a
// refusal from the second (a refusal AFTER a transport failure) can happen.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

var (
	invW1 = strings.Repeat("a1", 32)
	invW2 = strings.Repeat("b2", 32)
	invW3 = strings.Repeat("c3", 32)
)

const (
	invGateway1 = "https://gw1.test"
	invGateway2 = "https://gw2.test"
	invLedger   = "https://ledger.test"
	invScanner  = "https://scanner.varnir.site"
	invContract = "6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e"
	invUSDT     = "9b28202c90af764ffa36279857a6d7cd928bb06c"
)

type sentTx struct {
	// host is the node the transaction was first sent to.
	host  string
	body  string
	tx    map[string]any
	txRaw string
	sigs  map[string]any
}

type apiCall struct {
	path   string
	body   string
	fields map[string]any
	signed bool
}

type invoiceWorld struct {
	t      *testing.T
	client *Client

	streams map[string]map[string]any
	sent    []sentTx
	// committed is the umid of every committed invoice transaction, in order.
	committed []string
	reads     []string
	api       []apiCall
	claimed   []string

	// refusals is one ledger refusal per submit, then commit.
	refusals []string
	// refusalsAfterTransport: the refusal comes after an earlier node's
	// transport failure.
	refusalsAfterTransport bool
	// loseReply commits the create and then fails the call at the transport
	// level on every node: the reply was lost.
	loseReply int
	noUmid    bool
	// commitThen commits the create, then refuses it with this message (another
	// node's answer to our own committed transaction); commitThenAfter marks it
	// as following a transport failure.
	commitThen      string
	commitThenAfter bool
	// unreadable stream ids cannot be read from now on.
	unreadable map[string]bool
	// listLag keeps a claimed wallet out of the wallet list.
	listLag  bool
	listed   []string
	claimIDs []string
	// onSubmit runs at the start of every invoice transaction, once it is recorded.
	onSubmit func(tx map[string]any)

	apiRefusals []string
	apiResponse string
	apiRawBody  string
	tokenDoc    string
	// gatewayTokenDoc, when set, is what the GATEWAY serves as the registry
	// (a lying or stale one); the ledger nodes serve tokenDoc.
	gatewayTokenDoc string
	counter         int
	// hideReads: this many reads of the id see it absent (the ledger lags).
	hideReads    map[string]int
	gatewayReads int
	// thenUnreadable: once hideReads runs out, the id becomes unreadable.
	thenUnreadable map[string]bool
	// contract is the Varnir.Invoices id the world's ledger runs (the client's
	// InvoicesContract is the same); production() moves it off the testnet's.
	contract string
	// ledgerHosts answer POST /a/stream; override gives one host its own
	// document for an id (nodes that disagree); downHosts fail every read.
	ledgerHosts  map[string]bool
	override     map[string]map[string]map[string]any
	downHosts    map[string]bool
	pendingRefus string
	failNext     bool
}

func newInvoiceWorld(t *testing.T) *invoiceWorld {
	t.Helper()
	w := &invoiceWorld{
		t:              t,
		streams:        map[string]map[string]any{},
		unreadable:     map[string]bool{},
		hideReads:      map[string]int{},
		thenUnreadable: map[string]bool{},
		contract:       invContract,
		ledgerHosts:    map[string]bool{invLedger: true},
		override:       map[string]map[string]map[string]any{},
		downHosts:      map[string]bool{},
		apiResponse:    `{"id":"x","url":"/pay/x"}`,
		tokenDoc:       `{"tokens":{}}`,
		claimIDs:       []string{invW3, strings.Repeat("c4", 32), strings.Repeat("c5", 32)},
	}
	c, err := New(Options{
		Identity:            vecIdentity,
		PrivateKey:          vecPrivateKey,
		Nodes:               []string{invGateway1, invGateway2},
		ApiBaseUrl:          invScanner,
		AssignOwnerContract: vecAssignContract,
		TokenRegistryStream: vecRegistryStream,
		InvoicesContract:    invContract,
		LedgerNodes:         []string{invLedger},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	c.Transport.HTTP = &http.Client{Transport: w}
	w.client = c

	oldDelay, oldNow, oldClaim := invoiceRegisterRetryDelay, invoiceNowMs, claimedWalletReadDelays
	invoiceRegisterRetryDelay = 0
	claimedWalletReadDelays = []time.Duration{0, 0, 0, 0, 0}
	t.Cleanup(func() { invoiceRegisterRetryDelay, invoiceNowMs, claimedWalletReadDelays = oldDelay, oldNow, oldClaim })
	return w
}

func (w *invoiceWorld) walletDoc(wid string, extra map[string]any) map[string]any {
	doc := map[string]any{"owner": vecIdentity, "network": "niles", "address": "addr-" + wid[:2]}
	for k, v := range extra {
		doc[k] = v
	}
	return doc
}

// putWallet stores a wallet's ledger state.
func (w *invoiceWorld) putWallet(wid string, extra map[string]any) {
	w.streams[wid] = w.walletDoc(wid, extra)
}

// production moves the world off the testnet: another Varnir.Invoices id and
// these ledger nodes (each answers reads from the same store).
func (w *invoiceWorld) production(nodes ...string) {
	w.contract = strings.Repeat("ab", 32)
	w.client.InvoicesContract = w.contract
	w.client.LedgerNodes = nodes
	w.ledgerHosts = map[string]bool{}
	for _, n := range nodes {
		w.ledgerHosts[n] = true
	}
}

// list makes these wallets part of the account's wallet list.
func (w *invoiceWorld) list(ids ...string) { w.listed = append(w.listed, ids...) }

func (w *invoiceWorld) openOf(wid string) map[string]any {
	doc := w.streams[wid]
	idx, _ := doc["openInvoices"].(map[string]any)
	if idx == nil {
		idx = map[string]any{}
		doc["openInvoices"] = idx
	}
	return idx
}

func now() int64 { return time.Now().UnixMilli() }

// commit is what the ledger does with a committed create: the wallet's open
// entry and the invoice stream.
func (w *invoiceWorld) commit(tx map[string]any, umid string) {
	if tx["$entry"] != "create" {
		return
	}
	wid := tx["$o"].(map[string]any)["wallet"].(map[string]any)["$stream"].(string)
	inv := tx["$i"].(map[string]any)["owner"].(map[string]any)["invoice"].(map[string]any)
	iid := InvoiceIDOf(umid)
	if w.streams[wid] == nil {
		w.putWallet(wid, nil)
	}
	expires, _ := intOf(inv["expires"])
	w.openOf(wid)[InvoiceIndexKey(inv["network"].(string), inv["token"].(string), inv["amount"].(string))] =
		map[string]any{"invoiceId": iid, "expires": expires}
	doc := map[string]any{"kind": "varnir.invoice", "state": "open", "creator": vecIdentity, "wallet": wid, "umid": umid}
	for k, v := range inv {
		doc[k] = v
	}
	doc["expires"] = expires
	w.streams[iid] = doc
}

// enforce is the contract's own refusals, so a test cannot sign what the
// ledger would refuse.
func (w *invoiceWorld) enforce(tx map[string]any) string {
	if tx["$entry"] != "create" {
		return ""
	}
	wid := tx["$o"].(map[string]any)["wallet"].(map[string]any)["$stream"].(string)
	inv := tx["$i"].(map[string]any)["owner"].(map[string]any)["invoice"].(map[string]any)
	open := map[string]bool{}
	if doc := w.streams[wid]; doc != nil {
		if idx, ok := doc["openInvoices"].(map[string]any); ok {
			for k, v := range idx {
				if exp, _ := intOf(v.(map[string]any)["expires"]); exp > now() {
					open[k] = true
				}
			}
		}
	}
	network, token, amount := inv["network"].(string), inv["token"].(string), inv["amount"].(string)
	if open[InvoiceIndexKey(network, token, amount)] {
		next, _ := new(big.Int).SetString(amount, 10)
		for {
			next.Add(next, big.NewInt(1))
			if !open[InvoiceIndexKey(network, token, next.String())] {
				break
			}
		}
		return fmt.Sprintf("Invoices - INVOICE_AMOUNT_TAKEN %s: an open invoice on this wallet already asks for %s", next.String(), amount)
	}
	if len(open) >= 20 {
		return "Invoices - INVOICE_WALLET_FULL: this wallet already has 20 open invoices"
	}
	return ""
}

func (w *invoiceWorld) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	path := req.URL.EscapedPath()
	host := req.URL.Scheme + "://" + req.URL.Host
	reply := func(status int, text string) (*http.Response, error) {
		return &http.Response{
			StatusCode: status, Body: io.NopCloser(strings.NewReader(text)),
			Header: http.Header{"Content-Type": []string{"application/json"}}, Request: req,
		}, nil
	}
	switch {
	case w.ledgerHosts[host] && req.Method == http.MethodPost && path == "/a/stream":
		out, ok := w.readReply(host, body)
		if !ok {
			return reply(500, `{"error":"node failure"}`)
		}
		return reply(200, out)
	case host == invScanner && path == "/api/invoices":
		return w.apiReply(req, body, reply)
	case (host == invGateway1 || host == invGateway2 || w.ledgerHosts[host]) && req.Method == http.MethodPost && (path == "/" || path == ""):
		return w.submitReply(host, body, reply)
	case req.Method == http.MethodGet && strings.HasPrefix(path, "/users/") && strings.HasSuffix(path, "/wallets"):
		rows := []map[string]any{}
		for _, id := range w.listed {
			rows = append(rows, map[string]any{"id": id, "network": "niles", "symbol": "TRX", "address": "addr-" + id[:2], "key_method": "standard"})
		}
		out, _ := json.Marshal(rows)
		return reply(200, string(out))
	case req.Method == http.MethodGet && strings.HasPrefix(path, "/pregen-pool/claim/"):
		return w.claimReply(path, reply)
	case req.Method == http.MethodGet && strings.HasPrefix(path, "/console/stream/") && w.streams[strings.TrimPrefix(path, "/console/stream/")] != nil:
		// A gateway serving a ledger document: what the fallback would read.
		raw, _ := json.Marshal(w.streams[strings.TrimPrefix(path, "/console/stream/")])
		w.gatewayReads++
		return reply(200, string(raw))
	case req.Method == http.MethodGet && path == "/console/stream/"+vecRegistryStream:
		w.gatewayReads++
		if w.gatewayTokenDoc != "" {
			return reply(200, w.gatewayTokenDoc)
		}
		return reply(200, w.tokenDoc)
	}
	w.t.Errorf("unexpected request %s %s%s", req.Method, host, path)
	return reply(404, `{"error":"not found"}`)
}

// readReply is one node's answer; false is a node failure (an unreadable id).
func (w *invoiceWorld) readReply(host string, body []byte) (string, bool) {
	if w.downHosts[host] {
		return "", false
	}
	var req struct {
		Streams []string `json:"$streams"`
	}
	json.Unmarshal(body, &req)
	out := []any{}
	for i, id := range req.Streams {
		bare := strings.TrimSuffix(id, ":stream")
		if bare != id {
			continue
		}
		_ = i
		w.reads = append(w.reads, bare)
		if w.unreadable[bare] {
			return "", false
		}
		if w.hideReads[bare] > 0 {
			w.hideReads[bare]--
			if w.hideReads[bare] == 0 && w.thenUnreadable[bare] {
				w.unreadable[bare] = true
			}
			continue
		}
		doc, ok := w.streams[bare]
		if bare == vecRegistryStream && !ok {
			// The registry stream: the nodes serve tokenDoc.
			var reg map[string]any
			if json.Unmarshal([]byte(w.tokenDoc), &reg) == nil {
				doc, ok = reg, true
			}
		}
		if o, has := w.override[host][bare]; has {
			doc, ok = o, true
		}
		if !ok {
			continue
		}
		// A fresh copy each time, as a read is: a held reference never sees later commits.
		raw, _ := json.Marshal(doc)
		var copied map[string]any
		json.Unmarshal(raw, &copied)
		copied["_id"], copied["_rev"] = bare, "1-x"
		out = append(out, copied)
	}
	raw, _ := json.Marshal(out)
	return string(raw), true
}

func (w *invoiceWorld) apiReply(req *http.Request, body []byte, reply func(int, string) (*http.Response, error)) (*http.Response, error) {
	if len(w.apiRefusals) > 0 {
		msg := w.apiRefusals[0]
		w.apiRefusals = w.apiRefusals[1:]
		out, _ := json.Marshal(map[string]string{"error": msg})
		return reply(400, string(out))
	}
	var fields map[string]any
	json.Unmarshal(body, &fields)
	w.api = append(w.api, apiCall{path: req.URL.Path, body: string(body), fields: fields,
		signed: req.Header.Get("X-Varnir-Api-Key") != "" && req.Header.Get("X-Varnir-Signature") != ""})
	if w.apiRawBody != "" {
		return reply(200, w.apiRawBody)
	}
	return reply(200, w.apiResponse)
}

func (w *invoiceWorld) claimReply(path string, reply func(int, string) (*http.Response, error)) (*http.Response, error) {
	parts := strings.Split(strings.TrimPrefix(path, "/pregen-pool/claim/"), "/")
	if len(w.claimed) >= len(w.claimIDs) {
		w.t.Fatalf("more claims than the world has wallets for")
	}
	wid := w.claimIDs[len(w.claimed)]
	w.claimed = append(w.claimed, parts[0])
	if w.streams[wid] == nil {
		w.putWallet(wid, nil)
	}
	if !w.listLag {
		w.listed = append(w.listed, wid)
	}
	out, _ := json.Marshal(map[string]string{"id": wid, "address": "addr-" + wid[:2], "key_method": "standard"})
	return reply(200, string(out))
}

func committed(umid string) string {
	if umid == "" {
		return `{"$summary":{"vote":3,"commit":1}}`
	}
	return `{"$umid":"` + umid + `","$summary":{"vote":3,"commit":1},"$streams":{"new":[]}}`
}

func refusal(message string) string {
	out, _ := json.Marshal(map[string]any{"$summary": map[string]any{"commit": 0, "errors": []string{message}}})
	return string(out)
}

// submitReply is a ledger node taking a transaction. A logical submit starts at
// the first gateway; the second is only asked after the first failed at the
// transport level.
func (w *invoiceWorld) submitReply(host string, body []byte, reply func(int, string) (*http.Response, error)) (*http.Response, error) {
	if host == invGateway2 {
		switch {
		case w.pendingRefus != "":
			msg := w.pendingRefus
			w.pendingRefus = ""
			return reply(200, refusal(msg))
		case w.failNext:
			w.failNext = false
			return nil, errors.New("connection reset")
		}
		w.t.Fatalf("the second gateway was asked without a failure on the first")
	}
	var env struct {
		Sigs json.RawMessage `json:"$sigs"`
		Tx   json.RawMessage `json:"$tx"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		w.t.Fatalf("submit body: %v", err)
	}
	var tx map[string]any
	json.Unmarshal(env.Tx, &tx)
	if contract, _ := tx["$contract"].(string); !strings.HasPrefix(contract, w.contract) {
		// The wallet claim's AssignOwner (and anything else that is not an invoice).
		w.counter++
		return reply(200, committed(fmt.Sprintf("umid-other-%d", w.counter)))
	}
	var sigs map[string]any
	json.Unmarshal(env.Sigs, &sigs)
	w.sent = append(w.sent, sentTx{host: host, body: string(body), tx: tx, txRaw: string(env.Tx), sigs: sigs})
	if w.onSubmit != nil {
		w.onSubmit(tx)
	}
	if len(w.refusals) > 0 {
		msg := w.refusals[0]
		w.refusals = w.refusals[1:]
		if w.refusalsAfterTransport {
			w.pendingRefus = msg
			return nil, errors.New("connection reset")
		}
		return reply(200, refusal(msg))
	}
	// The engine's own duplicate check comes before any contract runs: the
	// same signed $tx again is refused.
	umid := sha256Hex(string(env.Tx))
	for _, done := range w.committed {
		if done == umid {
			return reply(200, refusal("Transaction Exists : "+umid))
		}
	}
	if msg := w.enforce(tx); msg != "" {
		return reply(200, refusal(msg))
	}
	w.committed = append(w.committed, umid)
	w.commit(tx, umid)
	if w.commitThen != "" {
		msg := w.commitThen
		w.commitThen = ""
		if w.commitThenAfter {
			w.pendingRefus = msg
			return nil, errors.New("connection reset")
		}
		return reply(200, refusal(msg))
	}
	if w.loseReply > 0 {
		w.loseReply--
		w.failNext = true
		return nil, errors.New("connection reset")
	}
	if w.noUmid {
		return reply(200, committed(""))
	}
	return reply(200, committed(umid))
}

// -- helpers the tests read the world with ------------------------------------

func (w *invoiceWorld) create(o CreateInvoiceOptions) (*CreatedInvoice, error) {
	return w.client.CreateInvoice(context.Background(), o)
}

func (w *invoiceWorld) mustCreate(o CreateInvoiceOptions) *CreatedInvoice {
	w.t.Helper()
	inv, err := w.create(o)
	if err != nil {
		w.t.Fatalf("CreateInvoice: %v", err)
	}
	return inv
}

// umid is the n-th committed invoice transaction's umid (1-based), or "".
func (w *invoiceWorld) umid(n int) string {
	if n < 1 || n > len(w.committed) {
		return ""
	}
	return w.committed[n-1]
}

// txAt is the i-th transaction sent (negative counts from the end).
func (w *invoiceWorld) txAt(i int) map[string]any {
	if i < 0 {
		i += len(w.sent)
	}
	return w.sent[i].tx
}

func invoiceOf(tx map[string]any) map[string]any {
	return tx["$i"].(map[string]any)["owner"].(map[string]any)["invoice"].(map[string]any)
}

func walletOfTx(tx map[string]any) string {
	return tx["$o"].(map[string]any)["wallet"].(map[string]any)["$stream"].(string)
}

func amountOfTx(tx map[string]any) string { return invoiceOf(tx)["amount"].(string) }

func (w *invoiceWorld) wallets() []string {
	ids := []string{}
	for _, s := range w.sent {
		ids = append(ids, walletOfTx(s.tx))
	}
	return ids
}

// jsonKeys is the keys of a JSON object, in the order they appear.
func jsonKeys(t *testing.T, raw string) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %s", raw)
	}
	keys := []string{}
	for dec.More() {
		tok, _ := dec.Token()
		keys = append(keys, tok.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

func rawField(t *testing.T, raw, key string) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	return string(m[key])
}

func asError(t *testing.T, err error) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("want a *Error, got %T: %v", err, err)
	}
	return e
}

func wantCodeOf(t *testing.T, err error, code ErrorCode) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("want %s, got no error", code)
	}
	e := asError(t, err)
	if e.Code != code {
		t.Fatalf("want %s, got %s: %s", code, e.Code, e.Message)
	}
	return e
}
