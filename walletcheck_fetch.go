package varnir

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The wallet-check chain reader: reads a TRON address's recent history from
// TronGrid, from this host's own IP, keyless, and builds the upload POST
// /api/check takes. Ported from the reference's wallet-check-fetch.ts, which
// is itself kept equivalent to the scanner's browser reader: the backend
// validates the upload strictly and spot-checks it against the chain, so the
// readers must agree. NOT PINNED by any shared vector; transcribed.
//
// TronGrid's keyless limit is about 1 request a second per IP, then a short
// suspension, so every request goes through one pacer and 429/403/5xx
// answers back off and retry. Token names and symbols are dropped and never
// uploaded (a prompt-injection channel). A hard time budget (20 s Basic,
// 60 s Deep) returns whatever was read, flagged Partial.

// WalletCheckUSDT is the USDT contract per chain (Nile's test USDT for drills).
var WalletCheckUSDT = map[string]string{
	"tron":      "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
	"tron-nile": "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf",
}

// TronGridBase is TronGrid's origin per chain.
var TronGridBase = map[string]string{
	"tron":      "https://api.trongrid.io",
	"tron-nile": "https://nile.trongrid.io",
}

const (
	dayMs = int64(86_400_000)
	// scoreWindowMs is the engine's score window, and scoreCounterparties how
	// many of its top counterparties are read on both depths.
	scoreWindowMs       = 30 * dayMs
	scoreCounterparties = 5
)

// WalletCheckPermission is one account permission: id 0 the owner, 2+ active.
type WalletCheckPermission struct {
	ID        int                  `json:"id"`
	Threshold int                  `json:"threshold"`
	Keys      []WalletCheckKeyLine `json:"keys"`
}

// WalletCheckKeyLine is one key of a permission.
type WalletCheckKeyLine struct {
	Address string `json:"address"`
	Weight  int    `json:"weight"`
}

// WalletCheckAccount is the account half of an upload.
type WalletCheckAccount struct {
	Activated        bool                    `json:"activated"`
	CreateTime       *int64                  `json:"create_time"`
	BalanceSun       string                  `json:"balance_sun"`
	USDTBalance      string                  `json:"usdt_balance"`
	Owner            *WalletCheckPermission  `json:"owner"`
	Active           []WalletCheckPermission `json:"active"`
	LastBeforeWindow *int64                  `json:"last_before_window"`
}

// WalletCheckTransfer is one USDT transfer in the window.
type WalletCheckTransfer struct {
	TxID   string `json:"txid"`
	TS     int64  `json:"ts"`
	Token  string `json:"token"`
	From   string `json:"from"`
	To     string `json:"to"`
	Amount string `json:"amount"`
}

// WalletCheckTx is one native transaction the address sent.
type WalletCheckTx struct {
	TxID       string   `json:"txid"`
	TS         int64    `json:"ts"`
	Type       string   `json:"type"`
	From       string   `json:"from"`
	To         *string  `json:"to"`
	AmountSun  *string  `json:"amount_sun"`
	OK         bool     `json:"ok"`
	Signatures []string `json:"signatures"`
}

// WalletCheckCounterparty is one counterparty account read.
type WalletCheckCounterparty struct {
	Activated  bool   `json:"activated"`
	CreateTime *int64 `json:"create_time"`
}

// WalletCheckUpload is the chain data POST /api/check validates.
type WalletCheckUpload struct {
	V         int    `json:"v"`
	Chain     string `json:"chain"`
	Address   string `json:"address"`
	Depth     string `json:"depth"`
	FetchedAt int64  `json:"fetched_at"`
	Window    struct {
		From int64 `json:"from"`
		To   int64 `json:"to"`
	} `json:"window"`
	Account        WalletCheckAccount                 `json:"account"`
	Transfers      []WalletCheckTransfer              `json:"transfers"`
	OutgoingTxs    []WalletCheckTx                    `json:"outgoing_txs"`
	Counterparties map[string]WalletCheckCounterparty `json:"counterparties"`
	// Truncated: a page cap was hit, only the newest rows are present.
	Truncated bool `json:"truncated"`
	// Partial: the time budget ran out or a request failed.
	Partial bool `json:"partial"`
}

// WalletCheckReadProgress is one chain-read progress report.
type WalletCheckReadProgress struct {
	// Phase is account, transfers, before-window, txs or counterparties.
	Phase    string
	Requests int
	Page     int
}

// WalletCheckFetchOptions are the reader's pacing and caps.
type WalletCheckFetchOptions struct {
	// MaxRps: never more request starts than this in any second. StartRps is
	// the starting pace, MinRps the floor after rate-limit answers.
	MaxRps, StartRps, MinRps float64
	// RpsMargin is extra spacing for network jitter.
	RpsMargin  time.Duration
	Budget     map[string]time.Duration
	WindowDays map[string]int64
	// Pages caps the pages read per depth: [transfers, txs].
	Pages      map[string][2]int
	PageSize   int
	MaxRetries int
	Backoff    time.Duration
	// Counterparties read per depth; the 30-day top SliceCounterparties are
	// always included.
	Counterparties      map[string]int
	SliceCounterparties int
}

// DefaultWalletCheckFetchOptions suit TronGrid's keyless limit.
func DefaultWalletCheckFetchOptions() WalletCheckFetchOptions {
	return WalletCheckFetchOptions{
		MaxRps: 3, StartRps: 1, MinRps: 1, RpsMargin: 50 * time.Millisecond,
		Budget:     map[string]time.Duration{"basic": 20 * time.Second, "deep": 60 * time.Second},
		WindowDays: map[string]int64{"basic": 30, "deep": 90},
		Pages:      map[string][2]int{"basic": {10, 3}, "deep": {100, 20}},
		PageSize:   200, MaxRetries: 3,
		// TronGrid suspends for 2 s; a retry at exactly 2 s was still refused.
		Backoff:             2500 * time.Millisecond,
		Counterparties:      map[string]int{"basic": 5, "deep": 20},
		SliceCounterparties: scoreCounterparties,
	}
}

// tronFetch is one GET: the status, and the decoded body when it was 2xx.
type tronFetch func(ctx context.Context, url string) (status int, body any, err error)

type tronFetchDeps struct {
	fetch      tronFetch
	now        func() time.Time
	sleep      func(ctx context.Context, d time.Duration) error
	chain      string
	options    *WalletCheckFetchOptions
	onProgress func(WalletCheckReadProgress)
}

func directTronFetch(httpClient *http.Client) tronFetch {
	return func(ctx context.Context, target string) (int, any, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return 0, nil, err
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			return 0, nil, err
		}
		var body any
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if err := json.Unmarshal(raw, &body); err != nil {
				return resp.StatusCode, nil, err
			}
		}
		return resp.StatusCode, body, nil
	}
}

// withProxyFallback wraps the TronGrid fetch: on a 429/403 or a network
// error from TronGrid, this and every later read go through the backend's
// signed proxy (GET /api/check/chain/...), whose next-page links are turned
// back into TronGrid ones so the reader's same-host rule still holds.
func (c *Client) withProxyFallback(direct tronFetch, chain string) tronFetch {
	base := TronGridBase[chain]
	viaProxy := false
	proxy := func(ctx context.Context, target string) (int, any, error) {
		u, err := url.Parse(target)
		if err != nil {
			return 0, nil, err
		}
		query := setQuery(u.RawQuery, "identity", c.Identity)
		if chain != "tron" {
			query = setQuery(query, "chain", chain)
		}
		path := "/api/check/chain" + u.EscapedPath() + "?" + query
		answer, err := c.checkAPI(ctx, http.MethodGet, path, nil, "")
		if err != nil {
			return 0, nil, err
		}
		if answer.status < 200 || answer.status >= 300 {
			return answer.status, nil, nil
		}
		if body, ok := answer.body.(map[string]any); ok {
			if meta, ok := body["meta"].(map[string]any); ok {
				if links, ok := meta["links"].(map[string]any); ok {
					if next, ok := links["next"].(string); ok {
						n, err := url.Parse(next)
						const prefix = "/api/check/chain/"
						if err == nil && strings.HasPrefix(n.Path, prefix) {
							q := deleteQuery(deleteQuery(n.RawQuery, "chain"), "identity")
							rewritten := base + "/" + strings.TrimPrefix(n.EscapedPath(), prefix)
							if q != "" {
								rewritten += "?" + q
							}
							links["next"] = rewritten
						} else {
							delete(links, "next")
						}
					}
				}
			}
		}
		return answer.status, answer.body, nil
	}
	return func(ctx context.Context, target string) (int, any, error) {
		if !viaProxy {
			status, body, err := direct(ctx, target)
			if err == nil && status != 429 && status != 403 {
				return status, body, nil
			}
			if err != nil && ctx.Err() != nil {
				return 0, nil, err
			}
			viaProxy = true
		}
		return proxy(ctx, target)
	}
}

// setQuery is URLSearchParams.set on a raw query: replaces the first value in
// place (dropping later ones), or appends.
func setQuery(raw, key, value string) string {
	parts := splitQuery(raw)
	out := []string{}
	done := false
	for _, p := range parts {
		k, _, _ := strings.Cut(p, "=")
		if name, _ := url.QueryUnescape(k); name == key {
			if !done {
				out = append(out, url.QueryEscape(key)+"="+url.QueryEscape(value))
				done = true
			}
			continue
		}
		out = append(out, p)
	}
	if !done {
		out = append(out, url.QueryEscape(key)+"="+url.QueryEscape(value))
	}
	return strings.Join(out, "&")
}

func deleteQuery(raw, key string) string {
	out := []string{}
	for _, p := range splitQuery(raw) {
		k, _, _ := strings.Cut(p, "=")
		if name, _ := url.QueryUnescape(k); name != key {
			out = append(out, p)
		}
	}
	return strings.Join(out, "&")
}

func splitQuery(raw string) []string {
	out := []string{}
	for _, p := range strings.Split(raw, "&") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// isMultiKeyAccount: more than one key on the owner or any active
// permission (the Deep dive signer add-on applies).
func isMultiKeyAccount(account WalletCheckAccount) bool {
	if account.Owner != nil && len(account.Owner.Keys) > 1 {
		return true
	}
	for _, p := range account.Active {
		if len(p.Keys) > 1 {
			return true
		}
	}
	return false
}

var tronHexAddress = regexp.MustCompile(`^41[0-9a-fA-F]{40}$`)

// tronHexToBase58 turns "41..." hex (42 characters) into base58check.
func tronHexToBase58(hexAddress string) (string, error) {
	if !tronHexAddress.MatchString(hexAddress) {
		return "", errors.New("not a TRON hex address")
	}
	payload, _ := hex.DecodeString(strings.ToLower(hexAddress))
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	raw := append(payload, second[:4]...)
	n := new(big.Int).SetBytes(raw)
	fiftyEight := big.NewInt(58)
	mod := new(big.Int)
	var out []byte
	for n.Sign() > 0 {
		n.DivMod(n, fiftyEight, mod)
		out = append(out, b58Alphabet[mod.Int64()])
	}
	for _, b := range raw {
		if b != 0 {
			break
		}
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out), nil
}

// toTron: base58 or 41-hex to base58, or "".
func toTron(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	if isTronAddress(s) {
		return s
	}
	if out, err := tronHexToBase58(s); err == nil {
		return out
	}
	return ""
}

var tronDigits = regexp.MustCompile(`^(0|[1-9][0-9]{0,39})$`)

// tronDigitString: a safe non-negative integer or a digit string, as a
// string, or ok false.
func tronDigitString(v any) (string, bool) {
	switch x := v.(type) {
	case float64:
		if x >= 0 && x == math.Trunc(x) && x <= 1<<53-1 {
			return fmt.Sprintf("%.0f", x), true
		}
	case string:
		if tronDigits.MatchString(x) {
			return x, true
		}
	}
	return "", false
}

func safeInt(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || math.Abs(f) > 1<<53-1 {
		return 0, false
	}
	return int64(f), true
}

var errOutOfTime = errors.New("out of time")

// fetchTronUpload reads address's history for a depth check and returns the
// upload. It fails only when the account itself cannot be read.
func fetchTronUpload(ctx context.Context, address, depth string, deps tronFetchDeps) (*WalletCheckUpload, error) {
	if !isTronAddress(address) {
		return nil, errors.New("Not a TRON address.")
	}
	opt := DefaultWalletCheckFetchOptions()
	if deps.options != nil {
		opt = *deps.options
	}
	chain := deps.chain
	if chain == "" {
		chain = "tron"
	}
	base, usdt := TronGridBase[chain], WalletCheckUSDT[chain]
	sleep := deps.sleep
	if sleep == nil {
		sleep = sleepContext
	}
	nowMs := func() int64 { return deps.now().UnixMilli() }
	started := nowMs()
	deadline := started + opt.Budget[depth].Milliseconds()
	to := started
	from := to - opt.WindowDays[depth]*dayMs
	var starts []int64
	requests := 0
	rate := math.Min(opt.StartRps, opt.MaxRps)
	partial, truncated := false, false
	margin := opt.RpsMargin.Milliseconds()

	// pace waits until a request may start without breaking MaxRps: never
	// MaxRps starts in any (1 s + margin) window, and an even gap between
	// starts.
	pace := func() error {
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			t := nowMs()
			if t >= deadline {
				return errOutOfTime
			}
			recent := []int64{}
			for _, s := range starts {
				if s > t-1000-margin {
					recent = append(recent, s)
				}
			}
			waitWindow := 0.0
			if len(recent) >= int(opt.MaxRps) {
				waitWindow = float64(recent[len(recent)-int(opt.MaxRps)] + 1000 + margin - t)
			}
			waitGap := 0.0
			if len(starts) > 0 {
				waitGap = float64(starts[len(starts)-1]) + 1000/rate + float64(margin) - float64(t)
			}
			wait := math.Max(waitWindow, waitGap)
			if wait <= 0 {
				starts = append(starts, t)
				return nil
			}
			if float64(t)+wait >= float64(deadline) {
				return errOutOfTime
			}
			if err := sleep(ctx, time.Duration(math.Max(1, math.Ceil(wait)))*time.Millisecond); err != nil {
				return err
			}
		}
	}

	// get is one GET with pacing and back-off; nil on a non-retryable failure.
	get := func(target, phase string, page int) (map[string]any, error) {
		for attempt := 0; ; attempt++ {
			if err := pace(); err != nil {
				return nil, err
			}
			status, body, err := deps.fetch(ctx, target)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				status = 0 // network error: retry
			}
			requests++
			if deps.onProgress != nil {
				deps.onProgress(WalletCheckReadProgress{Phase: phase, Requests: requests, Page: page})
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if status >= 200 && status < 300 {
				m, _ := body.(map[string]any)
				return m, nil
			}
			if status == 429 || status == 403 {
				rate = math.Max(opt.MinRps, rate/2)
			}
			retryable := status == 0 || status == 429 || status == 403 || status >= 500
			if !retryable || attempt >= opt.MaxRetries {
				return nil, nil
			}
			wait := opt.Backoff.Milliseconds() * int64(math.Pow(2, float64(attempt)))
			if nowMs()+wait >= deadline {
				return nil, errOutOfTime
			}
			if err := sleep(ctx, time.Duration(wait)*time.Millisecond); err != nil {
				return nil, err
			}
		}
	}

	sameHost := func(next any) (string, bool) {
		s, ok := next.(string)
		if !ok {
			return "", false
		}
		n, err1 := url.Parse(s)
		b, err2 := url.Parse(base)
		return s, err1 == nil && err2 == nil && n.Scheme == b.Scheme && n.Host == b.Host
	}
	nextLink := func(body map[string]any) (any, bool) {
		meta, _ := body["meta"].(map[string]any)
		links, _ := meta["links"].(map[string]any)
		next, ok := links["next"]
		return next, ok && next != nil
	}

	// 1. The account. Without it nothing can be said, so failure is an error.
	accountBody, err := get(fmt.Sprintf("%s/v1/accounts/%s", base, address), "account", 1)
	if err != nil {
		if errors.Is(err, errOutOfTime) {
			return nil, errors.New("Couldn't read the account in time.")
		}
		return nil, err
	}
	data, ok := accountBody["data"].([]any)
	if accountBody == nil || !ok {
		return nil, errors.New("Couldn't read the account from TronGrid.")
	}
	var first any
	if len(data) > 0 {
		first = data[0]
	}
	account := normaliseTronAccount(first, address, usdt)

	transfers := []WalletCheckTransfer{}
	outgoing := []WalletCheckTx{}
	counterparties := map[string]WalletCheckCounterparty{}

	read := func() error {
		// 2. USDT transfers in the window, newest first.
		target := fmt.Sprintf("%s/v1/accounts/%s/transactions/trc20?limit=%d&contract_address=%s&min_timestamp=%d", base, address, opt.PageSize, usdt, from)
		seen := map[string]bool{}
		for page := 1; target != ""; page++ {
			if page > opt.Pages[depth][0] {
				truncated = true
				break
			}
			body, err := get(target, "transfers", page)
			if err != nil {
				return err
			}
			rows, ok := body["data"].([]any)
			if body == nil || !ok {
				partial = true
				break
			}
			for _, row := range rows {
				t, ok := normaliseTronTransfer(row, address, from, to)
				if !ok {
					continue
				}
				key := strings.Join([]string{t.TxID, t.Token, t.From, t.To, t.Amount}, "|")
				if seen[key] {
					continue
				}
				seen[key] = true
				transfers = append(transfers, t)
			}
			next, present := nextLink(body)
			switch link, same := sameHost(next); {
			case !present:
				target = ""
			case same:
				target = link
			default:
				partial = true
				target = ""
			}
		}

		// 3. Lifetime fact: the newest USDT transfer before the window.
		before, err := get(fmt.Sprintf("%s/v1/accounts/%s/transactions/trc20?limit=1&contract_address=%s&max_timestamp=%d", base, address, usdt, from-1), "before-window", 1)
		if err != nil {
			return err
		}
		if rows, ok := before["data"].([]any); before != nil && ok {
			var ts any
			if len(rows) > 0 {
				if row, ok := rows[0].(map[string]any); ok {
					ts = row["block_timestamp"]
				}
			}
			if v, ok := safeInt(ts); ok && v < from {
				account.LastBeforeWindow = &v
			} else {
				account.LastBeforeWindow = nil
			}
		} else {
			partial = true
		}

		// 4. Native transactions sent by the address.
		target = fmt.Sprintf("%s/v1/accounts/%s/transactions?only_from=true&limit=%d&min_timestamp=%d", base, address, opt.PageSize, from)
		seenTx := map[string]bool{}
		for page := 1; target != ""; page++ {
			if page > opt.Pages[depth][1] {
				truncated = true
				break
			}
			body, err := get(target, "txs", page)
			if err != nil {
				return err
			}
			rows, ok := body["data"].([]any)
			if body == nil || !ok {
				partial = true
				break
			}
			for _, row := range rows {
				t, ok := normaliseTronTx(row, address, from, to)
				if !ok || seenTx[t.TxID] {
					continue
				}
				seenTx[t.TxID] = true
				outgoing = append(outgoing, t)
			}
			next, present := nextLink(body)
			switch link, same := sameHost(next); {
			case !present:
				target = ""
			case same:
				target = link
			default:
				partial = true
				target = ""
			}
		}

		// 5. One level of counterparty accounts.
		sortTransfers(transfers)
		for _, cp := range pickCounterparties(transfers, address, to, depth, opt) {
			body, err := get(fmt.Sprintf("%s/v1/accounts/%s", base, cp), "counterparties", 1)
			if err != nil {
				return err
			}
			rows, ok := body["data"].([]any)
			if body == nil || !ok {
				partial = true
				continue
			}
			var a map[string]any
			if len(rows) > 0 {
				a, _ = rows[0].(map[string]any)
			}
			entry := WalletCheckCounterparty{Activated: a != nil}
			if ct, ok := safeInt(a["create_time"]); ok && ct > 0 && ct <= to {
				entry.CreateTime = &ct
			}
			counterparties[cp] = entry
		}
		return nil
	}
	if err := read(); err != nil {
		if !errors.Is(err, errOutOfTime) {
			return nil, err
		}
		partial = true
	}

	sortTransfers(transfers)
	sort.SliceStable(outgoing, func(i, j int) bool { return outgoing[i].TS > outgoing[j].TS })
	upload := &WalletCheckUpload{
		V: 1, Chain: chain, Address: address, Depth: depth, FetchedAt: nowMs(),
		Account: account, Transfers: transfers, OutgoingTxs: outgoing, Counterparties: counterparties,
		Truncated: truncated, Partial: partial,
	}
	upload.Window.From, upload.Window.To = from, to
	return upload, nil
}

func sortTransfers(t []WalletCheckTransfer) {
	sort.SliceStable(t, func(i, j int) bool { return t[i].TS > t[j].TS })
}

// topCounterparties is the engine's top n counterparties by transfer count,
// ties broken by address.
func topCounterparties(rows []WalletCheckTransfer, address string, n int) []string {
	counts := map[string]int{}
	for _, t := range rows {
		cp := t.From
		if t.From == address {
			cp = t.To
		}
		if cp == address {
			continue
		}
		counts[cp]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if counts[keys[i]] != counts[keys[j]] {
			return counts[keys[i]] > counts[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}

// pickCounterparties: the 30-day slice's top N on both depths (so the score's
// input matches), then Deep's top N over the whole window.
func pickCounterparties(transfers []WalletCheckTransfer, address string, to int64, depth string, opt WalletCheckFetchOptions) []string {
	sliceFrom := to - scoreWindowMs
	recent := []WalletCheckTransfer{}
	for _, t := range transfers {
		if t.TS >= sliceFrom {
			recent = append(recent, t)
		}
	}
	out := topCounterparties(recent, address, opt.SliceCounterparties)
	if depth == "deep" {
		have := map[string]bool{}
		for _, cp := range out {
			have[cp] = true
		}
		for _, cp := range topCounterparties(transfers, address, opt.Counterparties["deep"]) {
			if !have[cp] {
				out = append(out, cp)
				have[cp] = true
			}
		}
	}
	limit := max(opt.SliceCounterparties, opt.Counterparties[depth])
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func normaliseTronPermission(v any, id int) *WalletCheckPermission {
	m, ok := v.(map[string]any)
	keysRaw, okKeys := m["keys"].([]any)
	if !ok || !okKeys {
		return nil
	}
	keys := []WalletCheckKeyLine{}
	for _, k := range keysRaw {
		km, ok := k.(map[string]any)
		if !ok {
			continue
		}
		addr := toTron(km["address"])
		weight, okW := safeInt(km["weight"])
		if addr == "" || !okW || weight < 1 {
			continue
		}
		keys = append(keys, WalletCheckKeyLine{Address: addr, Weight: int(weight)})
	}
	threshold := 1
	if t, ok := safeInt(m["threshold"]); ok && t >= 1 {
		threshold = int(t)
	}
	pid := id
	if p, ok := safeInt(m["id"]); ok {
		pid = int(p)
	}
	if len(keys) == 0 {
		return nil
	}
	if len(keys) > 5 {
		keys = keys[:5]
	}
	return &WalletCheckPermission{ID: pid, Threshold: threshold, Keys: keys}
}

func normaliseTronAccount(v any, address, usdt string) WalletCheckAccount {
	a, ok := v.(map[string]any)
	if !ok {
		return WalletCheckAccount{BalanceSun: "0", USDTBalance: "0", Active: []WalletCheckPermission{}}
	}
	self := WalletCheckPermission{ID: 0, Threshold: 1, Keys: []WalletCheckKeyLine{{Address: address, Weight: 1}}}
	owner := normaliseTronPermission(a["owner_permission"], 0)
	if owner == nil {
		owner = &self
	}
	active := []WalletCheckPermission{}
	if list, ok := a["active_permission"].([]any); ok {
		for i, p := range list {
			if perm := normaliseTronPermission(p, 2+i); perm != nil {
				active = append(active, *perm)
			}
		}
		if len(active) > 8 {
			active = active[:8]
		}
	}
	if len(active) == 0 {
		fallback := self
		fallback.ID = 2
		active = []WalletCheckPermission{fallback}
	}
	usdtBalance := "0"
	if list, ok := a["trc20"].([]any); ok {
		for _, entry := range list {
			if m, ok := entry.(map[string]any); ok {
				if value, present := m[usdt]; present {
					if d, ok := tronDigitString(value); ok {
						usdtBalance = d
					} else {
						usdtBalance = "0"
					}
				}
			}
		}
	}
	balance, ok := tronDigitString(a["balance"])
	if !ok {
		balance = "0"
	}
	account := WalletCheckAccount{Activated: true, BalanceSun: balance, USDTBalance: usdtBalance, Owner: owner, Active: active}
	if ct, ok := safeInt(a["create_time"]); ok && ct > 0 {
		account.CreateTime = &ct
	}
	return account
}

var txid64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func normaliseTronTransfer(v any, address string, from, to int64) (WalletCheckTransfer, bool) {
	row, ok := v.(map[string]any)
	if !ok || row["type"] != "Transfer" {
		return WalletCheckTransfer{}, false
	}
	txid := ""
	if s, ok := row["transaction_id"].(string); ok {
		txid = strings.ToLower(s)
	}
	ts, okTS := safeInt(row["block_timestamp"])
	tokenInfo, _ := row["token_info"].(map[string]any)
	token := toTron(tokenInfo["address"])
	f, t := toTron(row["from"]), toTron(row["to"])
	amount, okAmount := tronDigitString(row["value"])
	if !txid64.MatchString(txid) || !okTS || ts < from || ts > to {
		return WalletCheckTransfer{}, false
	}
	if token == "" || f == "" || t == "" || !okAmount || (f != address && t != address) {
		return WalletCheckTransfer{}, false
	}
	return WalletCheckTransfer{TxID: txid, TS: ts, Token: token, From: f, To: t, Amount: amount}, true
}

var (
	contractType = regexp.MustCompile(`^[A-Za-z]{1,64}$`)
	signature130 = regexp.MustCompile(`^[0-9a-fA-F]{130}$`)
)

func normaliseTronTx(v any, address string, from, to int64) (WalletCheckTx, bool) {
	row, ok := v.(map[string]any)
	rawData, okRaw := row["raw_data"].(map[string]any)
	contracts, okC := rawData["contract"].([]any)
	if !ok || !okRaw || !okC || len(contracts) == 0 {
		return WalletCheckTx{}, false
	}
	c, ok := contracts[0].(map[string]any)
	kind, okKind := c["type"].(string)
	if !ok || !okKind || !contractType.MatchString(kind) {
		return WalletCheckTx{}, false
	}
	value := map[string]any{}
	if param, ok := c["parameter"].(map[string]any); ok {
		if v, ok := param["value"].(map[string]any); ok {
			value = v
		}
	}
	txid := ""
	if s, ok := row["txID"].(string); ok {
		txid = strings.ToLower(s)
	}
	ts, okTS := safeInt(row["block_timestamp"])
	if !txid64.MatchString(txid) || !okTS || ts < from || ts > to {
		return WalletCheckTx{}, false
	}
	if toTron(value["owner_address"]) != address {
		return WalletCheckTx{}, false
	}
	var dest *string
	switch kind {
	case "TransferContract":
		if d := toTron(value["to_address"]); d != "" {
			dest = &d
		}
	case "TriggerSmartContract":
		if d := toTron(value["contract_address"]); d != "" {
			dest = &d
		}
	}
	signatures := []string{}
	if list, ok := row["signature"].([]any); ok {
		for _, s := range list {
			if str, ok := s.(string); ok && signature130.MatchString(str) && len(signatures) < 5 {
				signatures = append(signatures, strings.ToLower(str))
			}
		}
	}
	ret := ""
	if list, ok := row["ret"].([]any); ok && len(list) > 0 {
		if r, ok := list[0].(map[string]any); ok {
			ret, _ = r["contractRet"].(string)
		}
	}
	tx := WalletCheckTx{TxID: txid, TS: ts, Type: kind, From: address, To: dest, OK: ret == "SUCCESS", Signatures: signatures}
	if kind == "TransferContract" {
		if amount, ok := tronDigitString(value["amount"]); ok {
			tx.AmountSun = &amount
		}
	}
	return tx, true
}
