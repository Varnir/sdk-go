package varnir

// Invoices on the ledger: the pure helpers (Varnir.Invoices).
//
// Ported from the TypeScript SDK's src/invoices.ts, by way of the Python
// reference port; the shared vectors (testdata/invoices.json, generated from
// that file) pin every answer here, so every language port is checked against
// the same bytes.
//
// The ledger (Varnir.Invoices) is the authority. These mirror it so a client
// can build the unsigned create / cancel, name the invoice's id and see a
// clash before anything is signed.
//
// What the ledger holds for an invoice is exactly network, token, amount and
// expires (plus the wallet it is paid to and its creator). The name,
// description, reference and webhook URL are NOT on the ledger: they are the
// scanner's display copy (POST /api/invoices with ledgerInvoiceId).
//
// KEY ORDER IS THE CONTRACT (see transactions.go): the order below is the
// TypeScript builder's, $namespace first, $expire last.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"

	al "github.com/activeledger/SDK-Golang/v2"
)

// InvoiceDefaultTTLMs is how long an invoice stays open when the caller names
// no expiry. The ledger allows at most 30 days (INVOICE_EXPIRY_MAX_MS, on the
// CONSENSUS clock), so the default leaves an hour for this machine's clock to
// be ahead.
const InvoiceDefaultTTLMs int64 = 30*24*60*60*1000 - 60*60*1000

var (
	reInvoiceHex         = regexp.MustCompile(`\A(0x)?[0-9A-Fa-f]+\z`)
	reInvoiceAmountTaken = regexp.MustCompile(`INVOICE_AMOUNT_TAKEN ([1-9][0-9]{0,29})\b`)
)

// canonicalInvoiceNetwork is the contracts' canonicalNetwork: lower case, the
// Tron spellings folded.
func canonicalInvoiceNetwork(network string) string {
	n := strings.ToLower(network)
	switch n {
	case "trx-nile":
		return "niles"
	case "trx-shasta":
		return "shasta"
	}
	return n
}

// InvoiceToken is a token as invoices key it: a hex address in lower case
// (the 0x kept), anything else as given. Empty means "#native".
func InvoiceToken(token string) string {
	if token == "" {
		token = "#native"
	}
	if reInvoiceHex.MatchString(token) {
		return strings.ToLower(token)
	}
	return token
}

// InvoiceIndexKey is Varnir.Invoices' indexKey:
// "<canonical network>:<token>:<amount>", a hex token in lower case without
// its 0x. An empty token is "#native".
func InvoiceIndexKey(network, token, amount string) string {
	t := InvoiceToken(token)
	if reInvoiceHex.MatchString(t) && strings.HasPrefix(t, "0x") {
		t = t[2:]
	}
	return canonicalInvoiceNetwork(network) + ":" + t + ":" + amount
}

// InvoiceIDOf is the ledger id of the invoice a create makes:
// sha256(umid + "invoice"), hex.
func InvoiceIDOf(umid string) string {
	sum := sha256.Sum256([]byte(umid + "invoice"))
	return hex.EncodeToString(sum[:])
}

// intOf reads a decoded JSON number that is a whole number. Node reads decode
// numbers as float64; a JSON integer in a vector does too.
func intOf(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || math.Abs(n) >= 1<<63 {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := strconv.ParseInt(n.String(), 10, 64)
		return i, err == nil
	}
	return 0, false
}

// OpenInvoice is one entry of a wallet's open-invoice index.
type OpenInvoice struct {
	Key       string
	InvoiceID string
	// Expires is ms since the epoch.
	Expires int64
	// Reserved is the l2.hold id of the held ledger payment (payinvoice)
	// reserving this invoice, else "".
	Reserved string
}

// isOpenEntry is Varnir.Invoices openIndexOf's keep rule for one index entry:
// unexpired, or reserved by a held ledger payment.
func isOpenEntry(raw any, now int64) (map[string]any, bool) {
	e, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	if _, isStr := e["invoiceId"].(string); !isStr {
		return nil, false
	}
	exp, isInt := intOf(e["expires"])
	if !isInt {
		return nil, false
	}
	_, reserved := e["reserved"]
	return e, exp > now || reserved
}

// openInvoiceIndex is the wallet's openInvoices map, or nil.
func openInvoiceIndex(wallet any) map[string]any {
	w, ok := wallet.(map[string]any)
	if !ok {
		return nil
	}
	idx, _ := w["openInvoices"].(map[string]any)
	return idx
}

// OpenInvoicesOf is the wallet's open invoices, sorted by key: unexpired
// entries, and entries a held ledger payment reserves (reserved: <l2.hold id>)
// also past their expiry. wallet is the wallet's decoded ledger state.
func OpenInvoicesOf(wallet any, now int64) []OpenInvoice {
	idx := openInvoiceIndex(wallet)
	keys := make([]string, 0, len(idx))
	for k := range idx {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []OpenInvoice{}
	for _, key := range keys {
		e, ok := isOpenEntry(idx[key], now)
		if !ok {
			continue
		}
		id, _ := e["invoiceId"].(string)
		exp, _ := intOf(e["expires"])
		reserved, _ := e["reserved"].(string)
		out = append(out, OpenInvoice{Key: key, InvoiceID: id, Expires: exp, Reserved: reserved})
	}
	return out
}

// NextFreeInvoiceAmount answers whether amount is free on the wallet for this
// asset: ("", false) when it is free, else (the next free amount, true) - the
// amount plus one smallest unit, then plus two, ... : the one the ledger's
// clash refusal names. Expired entries do not count, unless a held ledger
// payment reserves them: a reserved entry stays taken past its expiry, as
// Varnir.Invoices openIndexOf keeps it.
func NextFreeInvoiceAmount(wallet any, network, token, amount string, now int64) (string, bool) {
	idx := openInvoiceIndex(wallet)
	taken := func(a string) bool {
		_, ok := isOpenEntry(idx[InvoiceIndexKey(network, token, a)], now)
		return ok
	}
	if !taken(amount) {
		return "", false
	}
	n, ok := new(big.Int).SetString(amount, 10)
	if !ok {
		return "", false
	}
	one := big.NewInt(1)
	for {
		n.Add(n, one)
		if !taken(n.String()) {
			return n.String(), true
		}
	}
}

// ParseInvoiceAmountTaken is the next free amount an INVOICE_AMOUNT_TAKEN <n>
// refusal names, or ("", false).
func ParseInvoiceAmountTaken(message string) (string, bool) {
	m := reInvoiceAmountTaken.FindStringSubmatch(message)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// InvoiceFeeTerms is one fee's terms for one asset, as an invoice snapshots
// them: bps of the gross, at least Min, plus Flat (raw units).
type InvoiceFeeTerms struct {
	Bps  int64  `json:"bps"`
	Min  string `json:"min"`
	Flat string `json:"flat"`
}

// InvoiceFees is a tenancy invoice's two fees: the service fee (never 0) and
// the optional invoice deposit fee (nil when there is none).
type InvoiceFees struct {
	Service InvoiceFeeTerms  `json:"service"`
	Deposit *InvoiceFeeTerms `json:"deposit"`
}

// invoiceDefaultCeiling is Varnir.Invoices' default ceiling when Varnir has
// set none: 1.2% service, 1% deposit, no asset caps.
var invoiceDefaultCeiling = map[string]any{
	"service": map[string]any{"bps": float64(120), "assets": map[string]any{}},
	"deposit": map[string]any{"bps": float64(100), "assets": map[string]any{}},
}

var reInvoiceFeeDigits = regexp.MustCompile(`^[0-9]{1,30}$`)

// feeDigits is a fee figure as digits (a string, or a whole JSON number as
// JavaScript's String() writes it), or false.
func feeDigits(v any) (string, bool) {
	var s string
	switch n := v.(type) {
	case string:
		s = n
	case float64:
		if n != math.Trunc(n) || n < 0 || n >= 1e21 {
			return "", false
		}
		s = strconv.FormatFloat(n, 'f', 0, 64)
	default:
		return "", false
	}
	return s, reInvoiceFeeDigits.MatchString(s)
}

var errInvoiceFeeMalformed = errors.New("the tenancy's invoice fee is malformed")

// clampInvoiceFee is one fee's terms for assetKey, clamped to the ceiling's
// part, or nil when the rule does not name the asset.
func clampInvoiceFee(part, ceiling any, assetKey string) (*InvoiceFeeTerms, error) {
	p, isMap := part.(map[string]any)
	if !isMap || !isInteger(p["bps"]) {
		return nil, errInvoiceFeeMalformed
	}
	bps := p["bps"].(float64)
	assets, assetsOK := p["assets"].(map[string]any)
	if bps < 0 || bps > 300 || !assetsOK {
		return nil, errInvoiceFeeMalformed
	}
	row, present := assets[assetKey]
	if !present || row == nil {
		return nil, nil
	}
	r, rowOK := row.(map[string]any)
	if !rowOK {
		return nil, errInvoiceFeeMalformed
	}
	mn, minOK := feeDigits(r["min"])
	flat, flatOK := feeDigits(r["flat"])
	if !minOK || !flatOK {
		return nil, errInvoiceFeeMalformed
	}
	capAssets, _ := field(ceiling, "assets").(map[string]any)
	capRow := map[string]any(nil)
	if capAssets != nil {
		capRow, _ = capAssets[assetKey].(map[string]any)
	}
	capOf := func(f string) *big.Int {
		if d, ok := feeDigits(capRow[f]); ok && capRow != nil {
			n, _ := new(big.Int).SetString(d, 10)
			return n
		}
		return new(big.Int)
	}
	capBps := 0.0
	if b := field(ceiling, "bps"); isInteger(b) {
		capBps = b.(float64)
	}
	lowerOf := func(digits string, c *big.Int) string {
		n, _ := new(big.Int).SetString(digits, 10)
		return lowerBig(n, c).String()
	}
	return &InvoiceFeeTerms{Bps: int64(math.Min(bps, capBps)), Min: lowerOf(mn, capOf("min")), Flat: lowerOf(flat, capOf("flat"))}, nil
}

// InvoiceTermsFor is the fees a tenancy invoice snapshots now (Varnir.Invoices
// tenancyTerms): the tenancy's invoiceFee at fee config version (the master's
// current or previous config) for network:token (the wallet's ledger network
// code), clamped to Varnir's invoiceFeeCeiling. An error, with the ledger's
// reason, when the tenancy has no invoice fee, does not invoice this asset, or
// would charge a service fee of 0.
func InvoiceTermsFor(master any, version int64, network, token string) (InvoiceFees, error) {
	m, isMap := master.(map[string]any)
	if !isMap {
		return InvoiceFees{}, errors.New("the tenancy could not be read")
	}
	atVersion := func(key string) map[string]any {
		fc, _ := m[key].(map[string]any)
		if v, ok := intOf(fc["version"]); fc != nil && ok && v == version {
			return fc
		}
		return nil
	}
	fc := atVersion("feeConfig")
	if fc == nil {
		fc = atVersion("previousFeeConfig")
	}
	rule, _ := field(fc, "invoiceFee").(map[string]any)
	if _, ok := rule["service"].(map[string]any); !ok {
		return InvoiceFees{}, errors.New("this tenancy has set no invoice fee: its members cannot create invoices until it does")
	}
	ceiling := m["invoiceFeeCeiling"]
	if ceiling == nil {
		ceiling = invoiceDefaultCeiling
	}
	assetKey := network + ":" + InvoiceToken(token)
	service, err := clampInvoiceFee(rule["service"], field(ceiling, "service"), assetKey)
	if err != nil {
		return InvoiceFees{}, err
	}
	if service == nil {
		return InvoiceFees{}, fmt.Errorf("this tenancy does not invoice %s", assetKey)
	}
	if service.Min == "0" {
		return InvoiceFees{}, fmt.Errorf("Varnir's ceiling for this tenancy allows no service fee minimum on %s: no invoice in it until Varnir lists it", assetKey)
	}
	var deposit *InvoiceFeeTerms
	if rule["deposit"] != nil {
		if deposit, err = clampInvoiceFee(rule["deposit"], field(ceiling, "deposit"), assetKey); err != nil {
			return InvoiceFees{}, err
		}
		if deposit != nil && deposit.Bps == 0 && deposit.Min == "0" && deposit.Flat == "0" {
			deposit = nil
		}
	}
	return InvoiceFees{Service: *service, Deposit: deposit}, nil
}

func invoiceFeeTermsObject(t InvoiceFeeTerms) *al.Object {
	return al.NewObject().Set("bps", t.Bps).Set("min", t.Min).Set("flat", t.Flat)
}

// InvoiceTenantTag makes a create a tenancy invoice: the creator's tenancy,
// its fee config version, the creator's shard and the terms that apply. The
// shard is a signed input ($i.tenant, signed by the tenancy's key: its
// gateway) unless MemberSigned: then it is an unsigned output ($o.tenant),
// which the ledger takes only from a tenancy whose current invoice fee rule
// has memberSigned: true, the creator's own membership record being the proof.
type InvoiceTenantTag struct {
	ID           string
	Version      int64
	ShardID      string
	Fees         InvoiceFees
	MemberSigned bool
}

// InvoiceCreateArgs is a Varnir.Invoices create: a hub invoice, or a tenancy
// one with Tenant.
type InvoiceCreateArgs struct {
	// Contract is the bare Varnir.Invoices id; the builder writes id@1.
	Contract string
	Creator  string
	// Wallet is the wallet stream id the invoice is paid to.
	Wallet string
	// Network is the ledger code ("TRX-NILE"), Token "#native" or the
	// registry address, Amount raw units.
	Network string
	Token   string
	Amount  string
	// Expires is the invoice's own expiry (ms); Expire the transaction's.
	Expires   int64
	Namespace string
	Expire    Expire
	// Tenant, when set, makes it a tenancy invoice (see InvoiceTenantTag).
	Tenant *InvoiceTenantTag
}

// InvoiceCreateTx builds the unsigned create:
// $namespace, $contract, $entry, $i{owner{$stream, invoice{network, token,
// amount, expires}[, tenant{id, version, maxFee, invoiceFee}]}[, tenant]},
// $o{wallet{$stream}[, tenant{$stream}]}, $expire. A member-signed create's
// caller appends $r.tenant (the master) after $expire, as the reference does.
func InvoiceCreateTx(a InvoiceCreateArgs) *al.Object {
	owner := al.NewObject().
		Set("$stream", a.Creator).
		Set("invoice", al.NewObject().
			Set("network", a.Network).
			Set("token", a.Token).
			Set("amount", a.Amount).
			Set("expires", a.Expires))
	in := al.NewObject().Set("owner", owner)
	out := al.NewObject().Set("wallet", al.NewObject().Set("$stream", a.Wallet))
	if t := a.Tenant; t != nil {
		fees := al.NewObject().Set("service", invoiceFeeTermsObject(t.Fees.Service))
		if t.Fees.Deposit != nil {
			fees.Set("deposit", invoiceFeeTermsObject(*t.Fees.Deposit))
		} else {
			fees.Set("deposit", nil)
		}
		owner.Set("tenant", al.NewObject().Set("id", t.ID).Set("version", t.Version).Set("maxFee", "0").Set("invoiceFee", fees))
		shard := al.NewObject().Set("$stream", t.ShardID)
		if t.MemberSigned {
			out.Set("tenant", shard)
		} else {
			in.Set("tenant", shard)
		}
	}
	return al.NewObject().
		Set("$namespace", a.Namespace).
		Set("$contract", contractRef(a.Contract)).
		Set("$entry", "create").
		Set("$i", in).
		Set("$o", out).
		Set("$expire", a.Expire)
}

// InvoiceEntryUmids is the umids a signed entry ({$sigs, $tx} or {$tx,
// $sigs}, as sent) can have on the ledger (Activeledger TransactionId.of): at
// network build 51103 or more sha256 of the serialised $tx, below it sha256 of
// the whole entry as sent. Both are tried: the client does not know the nodes'
// build. The bytes are this SDK's own (the ones Transport sends).
func InvoiceEntryUmids(entry *al.Object) ([]string, error) {
	tx, _ := entry.Get("$tx")
	txObj, ok := tx.(*al.Object)
	if !ok {
		return nil, errors.New("the entry has no $tx object")
	}
	txBytes, err := al.CanonicalBytes(txObj)
	if err != nil {
		return nil, err
	}
	entryBytes, err := al.CanonicalBytes(entry)
	if err != nil {
		return nil, err
	}
	return []string{sha256Hex(string(txBytes)), sha256Hex(string(entryBytes))}, nil
}

// InvoiceCancelArgs is a Varnir.Invoices cancel.
type InvoiceCancelArgs struct {
	Contract  string
	Creator   string
	Invoice   string
	Wallet    string
	Namespace string
	Expire    Expire
}

// InvoiceCancelTx builds the unsigned cancel: the creator closes its open
// invoice and frees the amount.
func InvoiceCancelTx(a InvoiceCancelArgs) *al.Object {
	return al.NewObject().
		Set("$namespace", a.Namespace).
		Set("$contract", contractRef(a.Contract)).
		Set("$entry", "cancel").
		Set("$i", al.NewObject().Set("owner", al.NewObject().Set("$stream", a.Creator))).
		Set("$o", al.NewObject().
			Set("invoice", al.NewObject().Set("$stream", a.Invoice)).
			Set("wallet", al.NewObject().Set("$stream", a.Wallet))).
		Set("$expire", a.Expire)
}
