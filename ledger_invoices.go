package varnir

// Invoices ON THE LEDGER: CreateInvoice, CancelInvoice, RegisterInvoice.
//
// Ported from the Python reference (varnir/_commerce.py) and
// the SDK ledger-invoices design, section 6b (retry safety) in
// particular. The behaviour, the error codes and the retry rules are the
// plan's; only the names are Go's.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// AmountTakenMode says what CreateInvoice does when the asked amount is
// already open on the wallet.
type AmountTakenMode string

const (
	// AmountTakenRefuse (the default, also the empty value) declines: the
	// error's NextFreeAmount is the free one. Decision 2026-11-25 #4:
	// declined, never adjusted.
	AmountTakenRefuse AmountTakenMode = "refuse"
	// AmountTakenNextFree is an explicit opt-in: use the next free amount and
	// say so (CreatedInvoice.AmountAdjusted); the payer pays the RETURNED
	// amount.
	AmountTakenNextFree AmountTakenMode = "next_free"
)

// CreateInvoiceOptions describes an invoice to create ON THE LEDGER.
//
// What the ledger holds is only the wallet, network, token, amount and the
// expiry. Name, Description, Reference and CallbackURL are the scanner's
// display copy and stay there; Name is required for that copy.
type CreateInvoiceOptions struct {
	// Name is required (the display copy).
	Name string
	// Amount is a human decimal ("25.50"), scaled to raw units at the
	// token's decimals.
	Amount string
	// Chain is the chain alias ("niles"). Give it, or WalletID.
	Chain string
	// WalletID names one of this identity's wallets (Chain is then read from
	// it). Empty reuses a wallet the account owns on Chain.
	WalletID string
	// Currency is "native" (the default), a token address from the registry,
	// or its symbol ("USDT", which must be unambiguous on the chain).
	Currency string
	// NewWallet always claims a fresh address; it counts towards the plan's
	// wallet allowance. Refused with FixedExpireAt.
	NewWallet bool
	// KeyMethod is the kind of key a claimed wallet uses ("" is "standard").
	KeyMethod string
	// ExpiresAt (ms since the epoch) or ExpiresIn: at most 30 days on the
	// ledger's own clock; the default leaves a margin under that. Not both,
	// and ExpiresAt is refused with FixedExpireAt.
	ExpiresAt int64
	ExpiresIn time.Duration
	// OnAmountTaken: see AmountTakenMode.
	OnAmountTaken AmountTakenMode
	Description   string
	Reference     string
	CallbackURL   string
	// FixedExpireAt (ms) is the RETRY TOKEN, and it IS the expiry: with it
	// ExpiresAt is refused and the invoice's expiry is derived from it. See
	// CreateInvoice.
	FixedExpireAt int64
}

// CancelInvoiceOptions tunes CancelInvoice.
type CancelInvoiceOptions struct {
	// FixedExpireAt (ms) fixes the transaction's $expire, as for any write.
	FixedExpireAt int64
}

// InvoiceCancel is a cancelled invoice: its id and the cancel transaction.
type InvoiceCancel struct {
	ID   string
	UMID string
}

// RegisterInvoiceOptions is the scanner's display copy of a ledger invoice.
type RegisterInvoiceOptions struct {
	Name        string
	Description string
	Reference   string
	CallbackURL string
}

// RegisteredInvoice is the scanner's answer to RegisterInvoice.
type RegisteredInvoice struct {
	ID string
	// Path is the hosted page's path on the API origin ("/pay/<id>").
	Path string
}

var (
	reInvoiceStreamID  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reInvoiceTokenAddr = regexp.MustCompile(`^((0x)?[0-9a-fA-F]{20,}|T[1-9A-HJ-NP-Za-km-z]{33})$`)
	reRawAmount        = regexp.MustCompile(`^[1-9][0-9]{0,29}$`)
	reInvoiceDocAmount = regexp.MustCompile(`^[0-9]{1,40}$`)

	// reRegisterLag: the scanner's refusals that only mean "not yet": it
	// cannot see the new invoice on its node, or the ledger could not be read
	// just then, or a just-claimed wallet is not in its wallet table yet, or
	// the creating transaction is not in its ledger read yet.
	reRegisterLag = regexp.MustCompile(`(?i)may not have reached every node|could not be read just now|No such invoice on the ledger|is not one of this identity's wallets here|created that stream is not on the ledger`)

	// reInvoiceWalletRefusal: Varnir.Invoices' own refusals of THIS wallet
	// (walletRefusal): another wallet of the account may do.
	reInvoiceWalletRefusal = regexp.MustCompile(`Invoices - (the wallet (is not a deposit wallet|is a signing record|was replaced|cannot take an invoice)|\$o\.wallet is not a wallet|Bitcoin invoices are not paid)`)
)

const (
	// lateCommitWindowMs is how long after a token's $expire a transaction
	// that a node accepted may still commit: the node's contract run timeout
	// (20 minutes) plus 5 minutes (the servers' environment variables
	// GAS_MOVE_UNCONFIRMED_SUBMIT_MS, the memory-tuning notes). Only after
	// this and a clock-skew margin is a miss "no open invoice under this
	// token" (never "nothing was committed").
	lateCommitWindowMs = 25 * 60 * 1000
	clockSkewMarginMs  = 60 * 1000
	// maxTokenAheadMs is the longest a retry token may lie ahead (it is the
	// transaction's own expiry).
	maxTokenAheadMs = 30 * 60 * 1000
	// invoiceCreateAttempts is how many create transactions one call may sign
	// for one wallet while it follows the ledger's next-free-amount answers.
	invoiceCreateAttempts = 4
	ledgerTxTTLMs         = int64(LedgerTxTTL / time.Millisecond)
)

// Variables so a test can shorten the delay or fix the clock.
var (
	// invoiceRegisterRetries and invoiceRegisterRetryDelay bound how
	// RegisterInvoice retries a registration the scanner refused only
	// because its node has not seen the new invoice yet.
	invoiceRegisterRetries    = 8
	invoiceRegisterRetryDelay = 1500 * time.Millisecond
	// invoiceNowMs is the clock the invoice logic reads (ms since the epoch).
	invoiceNowMs = func() int64 { return time.Now().UnixMilli() }
)

func (c *Client) invoicesContract() (string, error) {
	if c.InvoicesContract == "" {
		return "", &Error{Code: ErrValidation, Message: "Invoices are not on the ledger on this network (Options.InvoicesContract is empty). " +
			"Pass Options.InvoicesContract (the Varnir.Invoices id) when the scanner has it switched on, " +
			"or use CreateScannerInvoice where it has not."}
	}
	return c.InvoicesContract, nil
}

func (c *Client) requireInvoiceReads(action string) error {
	if len(c.LedgerNodes) == 0 {
		return &Error{Code: ErrValidation, Message: action + " reads the wallet and invoice streams straight from the ledger nodes: pass Options.LedgerNodes (the public node URLs, in node order)."}
	}
	return nil
}

// invoiceRead is the ledger read behind the pay-to address, the amount
// recompute and the retry lookups. Its strength is the quorum of nodes
// agreeing (Options.NodeReadQuorum, default ONE node): set 2 or more for
// agreement on the address. Outside the testnet (InvoicesContract is not the
// testnet's, and Options.AllowSingleNodeInvoiceReads is off) at least 2
// agreeing nodes are required whatever the setting, and the gateway fallback is
// NEVER used here: a gateway must not be able to name the address a customer
// pays.
func (c *Client) invoiceRead(ctx context.Context, ids []string) (map[string]agreedStream, error) {
	return c.readAgreedStreamsWith(ctx, ids, c.invoiceQuorum(), false)
}

// testnetInvoicesContract is the Varnir.Invoices id of the testnet. Single
// node invoice reads are allowed only for it (or by explicit opt-in).
const testnetInvoicesContract = "6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e"

// invoiceQuorum is the number of agreeing nodes an invoice read needs: the
// client's own NodeReadQuorum on the testnet (this client's InvoicesContract is
// the testnet's) or with Options.AllowSingleNodeInvoiceReads, else at least 2.
// An explicit signal, never a guess from host names.
func (c *Client) invoiceQuorum() int {
	if c.InvoicesContract == testnetInvoicesContract || c.AllowSingleNodeInvoiceReads {
		return c.NodeReadQuorum
	}
	if c.NodeReadQuorum < 2 {
		return 2
	}
	return c.NodeReadQuorum
}

// absentOnAgreedNodes: the read says the nodes AGREE the stream does not
// exist (as opposed to a read that failed).
func absentOnAgreedNodes(why string) bool { return strings.HasPrefix(why, "not found on") }

// requireInvoiceQuorum refuses up front when too few ledger nodes are
// configured for the agreement the invoice reads need.
func (c *Client) requireInvoiceQuorum(action string) error {
	if need := c.invoiceQuorum(); len(c.LedgerNodes) < need {
		return &Error{Code: ErrValidation, Message: fmt.Sprintf("%s: outside the testnet, give at least %d Options.LedgerNodes "+
			"(invoice reads need %d agreeing nodes; Options.AllowSingleNodeInvoiceReads is only for a private dev/test ledger). Got %d.",
			action, need, need, len(c.LedgerNodes))}
	}
	return nil
}

// invoiceCall is what one CreateInvoice call has done so far: whether it has
// signed a create yet ("nothing was signed" is true only while it has not),
// and the tenancy a member-signed invoice carries (nil for a hub invoice).
type invoiceCall struct {
	signedAny bool
	tenancy   *invoiceTenancy
}

// invoiceTenancy is the tenancy a member's invoice belongs to, with the terms
// a member-signed create carries.
type invoiceTenancy struct {
	id      string
	version int64
	shardID string
	fees    InvoiceFees
}

// signedNote is what is true about this call's signatures so far: nothing
// signed, or every signed create refused (nothing committed).
func signedNote(st *invoiceCall) string {
	if st != nil && st.signedAny {
		return "Every create this call signed was refused, so nothing was committed."
	}
	return "Nothing was signed."
}

func nextAmountTooLong(st *invoiceCall) *Error {
	return &Error{Code: ErrValidation, Message: "This amount is taken on the wallet and the next free amount would have more than 30 digits, " +
		"which no invoice may have. " + signedNote(st) + " Use another amount or wallet."}
}

func noUsableWallet(st *invoiceCall) *Error {
	// A token call never claims a wallet. Not an unknown outcome (a retry
	// would loop for ever): the caller must claim one, or name the one the
	// failed first call claimed (Error.WalletID).
	return &Error{Code: ErrValidation, Message: "no usable wallet: claim one with CreateWallet() and pass WalletID (a call with " +
		"FixedExpireAt never claims a wallet, as the first call may have claimed one the wallet " +
		"list does not show yet: its failure carried it as Error.WalletID). " + signedNote(st)}
}

// invoiceCandidate is a wallet an invoice may be paid to, with its ledger
// state read lazily (nil state is "unreadable").
type invoiceCandidate struct {
	id      string
	address string
	wallet  Wallet
	state   map[string]any
	loaded  bool
	// problem is why the agreed ledger state does not bind this wallet to this
	// identity and chain ("" when it does, or when the state is unreadable).
	problem string
	// chain is the alias the invoice is for.
	chain string
	// unreadable: the read failed (no agreeing nodes), as opposed to the nodes
	// agreeing the wallet does not exist. An outage, not "unusable".
	unreadable bool
	// why is the read's own reason when it failed.
	why string
	// claimed: this call has just claimed it; the ledger may not show it yet.
	claimed bool
}

// claimedWalletReadDelays is the backoff between reads of a wallet this call
// has just claimed: AssignOwner returns when it commits, before every node has
// applied it. A variable so a test can shorten it.
var claimedWalletReadDelays = []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}

// view reads the candidate's ledger state once. st (nil before anything is
// signed) words a claimed wallet's lag.
func (c *Client) view(ctx context.Context, cand *invoiceCandidate, st *invoiceCall) error {
	if cand.loaded {
		return nil
	}
	read, err := c.invoiceRead(ctx, []string{cand.id})
	if err != nil {
		return err
	}
	cand.state = read[cand.id].doc
	why := read[cand.id].why
	lagging := func() bool { return cand.state == nil || cand.state["owner"] == nil || cand.state["owner"] == "" }
	if cand.claimed {
		// Read until the ledger shows the assignment (no owner yet is lag, not
		// a lie). A different owner, or an address other than the claim's, is
		// not retried.
		for _, delay := range claimedWalletReadDelays {
			if !lagging() {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
			read, err = c.invoiceRead(ctx, []string{cand.id})
			if err != nil {
				return err
			}
			cand.state, why = read[cand.id].doc, read[cand.id].why
		}
		if lagging() {
			return &Error{Code: ErrOutcomeUnknown, Retryable: true, WalletID: cand.id, Message: fmt.Sprintf(
				"The wallet this call claimed (%s) is not yet visible as yours on the ledger nodes. %s "+
					"Retry with WalletID set to it: never claim again.", cand.id, signedNote(st))}
		}
	}
	cand.loaded = true
	cand.problem = ""
	cand.unreadable = false
	if cand.state == nil {
		cand.unreadable = !absentOnAgreedNodes(why)
		cand.why = why
		if cand.unreadable {
			cand.problem = "its ledger state could not be read, so its pay-to address is unverified"
		} else {
			cand.problem = "the ledger nodes agree it does not exist"
		}
		return nil
	}
	// The pay-to address always comes from the agreed ledger state of the
	// wallet, never from a gateway's wallet listing: check the binding before
	// anything is signed.
	address, isStr := cand.state["address"].(string)
	net, _ := cand.state["network"].(string)
	cfg, known := ChainConfig(net)
	switch {
	case cand.state["owner"] != c.Identity:
		cand.problem = "the ledger says it belongs to another identity"
	case !isStr || address == "":
		cand.problem = "the ledger state names no address"
	case cand.address != "" && cand.address != address:
		cand.problem = "the wallet listing's address differs from the ledger's"
	case !known || (cand.chain != "" && cfg.Alias != cand.chain):
		cand.problem = "the ledger says it is on another network"
	default:
		cand.address = address
		cand.wallet.Address = address
	}
	return nil
}

func (c *Client) candidateOf(w Wallet) *invoiceCandidate {
	return &invoiceCandidate{id: w.ID, address: w.Address, wallet: w, chain: ChainAlias(w.Chain)}
}

func (c *Client) claimedCandidateOf(w Wallet) *invoiceCandidate {
	cand := c.candidateOf(w)
	cand.claimed = true
	return cand
}

// ChainAlias is the alias of a chain name or ledger code, or "" if unknown.
func ChainAlias(name string) string {
	if cfg, ok := ChainConfig(name); ok {
		return cfg.Alias
	}
	return ""
}

// invoiceHit is an invoice of this identity found on a wallet.
type invoiceHit struct {
	id     string
	umid   string
	amount string
}

// CreateInvoice creates an invoice ON THE LEDGER (Varnir.Invoices create).
//
// This identity builds and signs the create locally with its own owner key
// and sends it to the ledger; the ledger decides, and from then on the ledger
// alone decides which payment pays it. Then it registers the display copy
// with the scanner (RegisterInvoice). The scanner holds no key and creates
// nothing. Needs Options.InvoicesContract and Options.LedgerNodes.
//
// WALLET. One invoice is paid to ONE wallet, on one chain, in one asset. By
// default this reuses a wallet the account already owns on Chain (the same
// address carries invoice after invoice): the first one that is usable and
// not full, and only if there is none, or all are full, is one claimed (as
// CreateWallet). WalletID names a wallet yourself (Chain is then read from
// it). NewWallet always claims a fresh address.
//
// SAME AMOUNT TWICE. The ledger refuses a second open invoice for the same
// amount and asset on a wallet and names the next free amount. By default
// (AmountTakenRefuse) this errors and Error.NextFreeAmount is the free one.
// AmountTakenNextFree is an explicit opt-in: it uses that amount and
// CreatedInvoice.AmountAdjusted says so, so the payer must pay the returned
// Amount, not the one asked for.
//
// TENANCY MEMBERS. A member of a tenancy (an unexpired tm record on its own
// stream) whose tenancy is in membership signing and whose CURRENT invoice fee
// rule has memberSigned: true gets a tenancy invoice it signs itself: the tag
// with the fee terms that apply now (InvoiceTermsFor), its shard as an
// unsigned $o.tenant, $r.tenant, $expire within the hour, sent through the
// tenancy family's entry node; CreatedInvoice.Tenant carries the tenancy, the
// shard and the fees. Any other member is VALIDATION (the tenancy does not
// allow member-signed invoices; there is no gateway path). Without a token the tenancy is read before
// any wallet is claimed; with one only after the retry scan missed.
//
// DEPOSIT MINIMUM. An invoice is paid by one deposit of the exact amount, and
// a deposit below its asset's published minimum is never credited (about
// US$1; tiny fixed amounts on testnets; stablecoins 1 whole unit; any other
// token none): an amount below it is VALIDATION before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first).
//
// ERRORS. VALIDATION as above, NOT_OWNER when the key is not
// the identity's own owner key (stake 100), and the ledger's own refusal, as
// CONTRACT_REJECTED, for anything else (INVOICE_WALLET_FULL, a wallet that
// cannot take invoices...). Production has no invoices contract: VALIDATION.
//
// RETRYING AFTER A LOST REPLY. FixedExpireAt (ms, a few minutes ahead) is the
// RETRY TOKEN, and it IS the expiry: with it ExpiresAt is refused and the
// invoice's expiry is derived from it, so only calls with the same token are
// the same logical request. If a call fails with NODE_UNREACHABLE or
// OUTCOME_UNKNOWN the create MAY have committed: call again with the SAME
// arguments and mode (the same Chain or WalletID; NewWallet is refused with a
// token) and the SAME token. Before signing anything the SDK then scans ALL
// open entries of every candidate wallet for this network and asset, one
// wallet at a time, for this account's own open invoice with that expiry,
// whatever amount it was signed at, and returns (and registers) it instead of
// creating another. A call with a token NEVER claims a wallet (the first call
// may have claimed one the wallet list does not show yet): with no usable
// wallet it is VALIDATION; pass WalletID (a failure after a claim carries it
// as Error.WalletID). An unreadable wallet or invoice is OUTCOME_UNKNOWN,
// never "not ours". A post-quantum signature is randomised, so a resend is
// NEVER matched by bytes, only by that scan. A rebuilt create that is
// identical (classical keys at any build; every key at network build 51103 or
// more) is refused by the ledger as Transaction Exists: the SDK then finds the
// first invoice by the entry's umid and returns it, or, once it was paid,
// cancelled or expired, fails ALREADY_SETTLED with Error.InvoiceID. That
// retry makes no second invoice (same token, wallet and amount); a new order
// needs a new FixedExpireAt.
// Without a token there is no lookup: two calls are two invoices (or a
// clash), and a refusal after a node that timed out is OUTCOME_UNKNOWN. A
// call that may need a retry should pass FixedExpireAt from the start.
//
// THE TOKEN MUST BE UNIQUE PER LOGICAL REQUEST (a bare timestamp is not: add
// random milliseconds). Two different requests that share a token would be
// taken for each other: a hit at another amount than asked (lower, or any
// different in refuse mode) is VALIDATION, but one at an equal or higher
// amount in next-free mode cannot be told from an adjustment, and the display
// copy of the invoice found is registered again (last write wins). A retry
// with a different WalletID, ExpiresIn, mode or amount is a NEW request. A
// token is at most 30 minutes ahead.
//
// A node that timed out can still commit the first transaction until the
// token has passed, so the fully safe recipe is: wait until FixedExpireAt has
// passed by 25 minutes (a node's contract run timeout plus 5 minutes; plus a
// minute for clock skew), then call with the same token. A token in the past
// runs the lookup ONLY (nothing is ever signed) and returns the invoice
// found; a miss is OUTCOME_UNKNOWN naming the time to wait until, and only
// after that time NOT_FOUND ("no open invoice exists under this token": check ListInvoices before a new token).
//
// Only the identity's own owner key (stake 100) may create an invoice on the
// ledger: a scoped offledger key with invoices:create cannot.
func (c *Client) CreateInvoice(ctx context.Context, opts CreateInvoiceOptions) (inv *CreatedInvoice, err error) {
	if err := c.requireInvoiceReads("CreateInvoice"); err != nil {
		return nil, err
	}
	contract, err := c.invoicesContract()
	if err != nil {
		return nil, err
	}
	if err := c.requireInvoiceQuorum("CreateInvoice"); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.Name) == "" {
		return nil, refuse("CreateInvoice: a name is required.")
	}
	mode := opts.OnAmountTaken
	if mode == "" {
		mode = AmountTakenRefuse
	}
	if mode != AmountTakenRefuse && mode != AmountTakenNextFree {
		return nil, refuse("OnAmountTaken must be AmountTakenNextFree or AmountTakenRefuse.")
	}
	if opts.WalletID != "" && opts.NewWallet {
		return nil, refuse("Give either WalletID or NewWallet, not both.")
	}
	token := opts.FixedExpireAt != 0
	if opts.NewWallet && token {
		return nil, refuse("A retry (FixedExpireAt) must name the wallet the first call used: pass WalletID, " +
			"not NewWallet (a new call would claim another wallet).")
	}
	if opts.WalletID == "" && opts.Chain == "" {
		return nil, refuse("CreateInvoice: give a Chain, or the WalletID to pay into.")
	}
	now := invoiceNowMs()
	if token {
		if opts.ExpiresAt != 0 {
			return nil, refuse("FixedExpireAt (the retry token) already fixes the invoice's expiry: give " +
				"ExpiresIn, or nothing, with it, not ExpiresAt.")
		}
		if opts.FixedExpireAt > now+maxTokenAheadMs {
			return nil, refuse("FixedExpireAt is the transaction's expiry and the default invoice expiry derives " +
				"from it: a few minutes ahead, at most 30 minutes (the ledger allows an invoice " +
				"30 days by default).")
		}
	}
	// A token already in the past is LOOKUP ONLY: no node can still commit
	// its transaction, so a miss after the late-commit window means only "no open invoice" (it may have been paid, cancelled or expired).
	lookupOnly := token && opts.FixedExpireAt <= now
	base := now
	if token {
		base = opts.FixedExpireAt - ledgerTxTTLMs
	}
	expires, err := invoiceExpiry(now, base, opts.ExpiresAt, opts.ExpiresIn, lookupOnly)
	if err != nil {
		return nil, err
	}

	var explicit *invoiceCandidate
	chain := opts.Chain
	if opts.WalletID != "" {
		explicit, err = c.invoiceWalletFromLedger(ctx, opts.WalletID, token)
		if err != nil {
			return nil, err
		}
		net, _ := explicit.state["network"].(string)
		cfg, ok := ChainConfig(net)
		if !ok {
			return nil, refuse(fmt.Sprintf("wallet %s is on %q, a network this build does not know.", opts.WalletID, net))
		}
		if chain != "" {
			if asked, known := ChainConfig(chain); !known || asked.Alias != cfg.Alias {
				return nil, refuse(fmt.Sprintf("wallet %s is on %s, not %s.", opts.WalletID, cfg.Alias, chain))
			}
		}
		chain = cfg.Alias
	}
	cfg, ok := ChainConfig(chain)
	if !ok {
		return nil, refuse(fmt.Sprintf("unknown chain %q", chain))
	}
	tokenKey, decimals, symbol, err := c.invoiceAsset(ctx, cfg, opts.Currency)
	if err != nil {
		return nil, err
	}
	askedRaw, rawErr := ToRaw(opts.Amount, decimals)
	if rawErr != nil {
		return nil, refuse("CreateInvoice: " + rawErr.Error())
	}
	if !reRawAmount.MatchString(askedRaw) {
		return nil, refuse("CreateInvoice: the amount must be at least one smallest unit and fit 30 digits.")
	}
	// An invoice is paid by ONE deposit of the exact amount, and a deposit
	// below its asset's minimum is never credited: refused before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first).
	if problem := ledgerInvoiceMinimumProblem(cfg.LedgerCode, registryLabel(cfg.LedgerCode), tokenKey, symbol, decimals, askedRaw); problem != "" {
		return nil, refuse(problem)
	}
	keyMethod := opts.KeyMethod
	if keyMethod == "" {
		keyMethod = "standard"
	}

	st := &invoiceCall{}
	// A tenancy member's invoice carries the tenancy's fees. Read just before
	// signing: without a token now (before a wallet is claimed); with a token
	// only after the retry scan missed, so a first call's invoice is found
	// whatever the tenancy's rule says now (nothing is signed on the
	// lookup-only path).
	resolveTenancy := func() error {
		at := invoiceNowMs() + ledgerTxTTLMs
		if token {
			at = opts.FixedExpireAt
		}
		tenancy, err := c.memberTenancy(ctx, cfg, tokenKey, at)
		st.tenancy = tenancy
		return err
	}
	if !token {
		if err := resolveTenancy(); err != nil {
			return nil, err
		}
	}

	// Wallets to try, in order: the named one, or the account's own on this
	// chain, or (none usable) one claimed. Reading the wallet is what lets
	// the amount be clash-free before anything is signed; the ledger
	// re-checks it all.
	var claimedIDs []string
	claim := func() (*invoiceCandidate, error) {
		w, err := c.CreateWallet(ctx, chain, keyMethod)
		if err != nil {
			return nil, err
		}
		claimedIDs = append(claimedIDs, w.ID)
		return c.claimedCandidateOf(*w), nil
	}
	defer func() {
		var verr *Error
		if err != nil && len(claimedIDs) > 0 && errors.As(err, &verr) && verr.WalletID == "" {
			// This call claimed a wallet: say which, so the caller can look at
			// it (and pass it as WalletID).
			verr.WalletID = claimedIDs[len(claimedIDs)-1]
		}
	}()

	claimed := false
	var queue []*invoiceCandidate
	switch {
	case explicit != nil:
		queue = []*invoiceCandidate{explicit}
	case opts.NewWallet:
		cand, err := claim()
		if err != nil {
			return nil, err
		}
		queue = []*invoiceCandidate{cand}
		claimed = true
	default:
		// Listed only: each wallet's ledger state is read when it is tried.
		listed, err := c.ListWallets(ctx)
		if err != nil {
			return nil, err
		}
		for _, w := range listed {
			if w.Chain == cfg.Alias && w.KeyMethod == keyMethod {
				queue = append(queue, c.candidateOf(w))
			}
		}
		if len(queue) == 0 && token {
			return nil, noUsableWallet(nil)
		}
	}

	if token {
		// A retry (FixedExpireAt is the retry token): before anything is
		// signed, look for this call's own earlier create on EVERY candidate
		// wallet, lazily, stopping at the first hit.
		reused := ""
		for _, cand := range queue {
			if err := c.view(ctx, cand, nil); err != nil {
				return nil, err
			}
			if cand.state == nil {
				return nil, &Error{Code: ErrOutcomeUnknown, Message: fmt.Sprintf(
					"A retry could not read wallet %s to see whether the first call's invoice exists. "+
						"Nothing was signed; try again.", cand.id)}
			}
			if cand.problem != "" {
				continue
			}
			hit, clash, err := c.priorInvoice(ctx, cand.state, cand.id, cfg, tokenKey, expires, askedRaw, mode, true)
			if err != nil {
				return nil, err
			}
			if clash != "" && reused == "" {
				reused = clash
			}
			if hit != nil {
				return c.finishInvoice(ctx, finishArgs{
					id: hit.id, umid: hit.umid, cand: cand, cfg: cfg, tokenKey: tokenKey, decimals: decimals,
					amountRaw: hit.amount, adjusted: hit.amount != askedRaw, expires: expires, opts: opts,
				})
			}
		}
		if reused != "" {
			// Nothing acceptable on ANY wallet, and an invoice of this
			// identity with this token's expiry at an amount that cannot be
			// this request's: the token is another request's. Pre-sign only,
			// so nothing was signed.
			return nil, refuse(fmt.Sprintf("This FixedExpireAt is already used by another invoice request (%s, "+
				"not %s). A retry token must be unique per logical request: use a "+
				"new one (add random milliseconds, never a bare timestamp). Nothing was signed.", reused, askedRaw))
		}
	}
	if lookupOnly {
		safeAt := opts.FixedExpireAt + lateCommitWindowMs + clockSkewMarginMs
		if invoiceNowMs() >= safeAt {
			return nil, &Error{Code: ErrNotFound, Message: "No OPEN invoice exists under this retry token. The invoice may never have been " +
				"created, or it may have been created and since paid, cancelled or expired, which the open-invoice " +
				"index cannot show. Check ListInvoices (and your payments) before creating another with a new " +
				"FixedExpireAt. Nothing was signed."}
		}
		return nil, &Error{Code: ErrOutcomeUnknown, Message: fmt.Sprintf("No open invoice was found under this retry token yet, but it passed less than 25 minutes "+
			"ago and a node that timed out may still commit it. Nothing was signed. Look "+
			"again with the same FixedExpireAt after %d (ms since the epoch); only "+
			"then check ListInvoices, as a miss then still does not show an invoice that was paid, cancelled or expired.", safeAt)}
	}
	if token {
		if err := resolveTenancy(); err != nil {
			return nil, err
		}
	}

	var last *Error
	anyUnreadable, unreadableWhy := false, ""
	for {
		for _, cand := range queue {
			if err := c.view(ctx, cand, st); err != nil {
				return nil, err
			}
			if cand.unreadable {
				anyUnreadable = true
				if unreadableWhy == "" {
					unreadableWhy = fmt.Sprintf("wallet %s: %s", cand.id, cand.why)
				}
			}
			if cand.state == nil || cand.problem != "" {
				why := cand.problem
				last = &Error{Code: ErrContractRejected, Message: fmt.Sprintf("wallet %s is not used: %s. If you just claimed it, retry with WalletID: %s", cand.id, why, cand.id)}
				continue
			}
			tenantID := ""
			if st.tenancy != nil {
				tenantID = st.tenancy.id
			}
			if problem := invoiceWalletProblem(cand.state, tenantID); problem != "" {
				last = &Error{Code: ErrContractRejected, Message: fmt.Sprintf("wallet %s cannot take an invoice: %s", cand.id, problem)}
				continue
			}
			created, skip, err := c.createInvoiceOn(ctx, st, contract, cand, cfg, tokenKey, decimals, askedRaw, expires, mode, opts)
			if err != nil {
				return nil, err
			}
			if skip != nil {
				last = skip
				continue
			}
			return created, nil
		}
		if explicit != nil || claimed {
			if last != nil {
				return nil, last
			}
			return nil, &Error{Code: ErrContractRejected, Message: "no wallet could take the invoice."}
		}
		if anyUnreadable {
			// A transient read outage is not "unusable": claiming now would
			// burn the plan's wallet allowance. Claim only when every
			// candidate was read and found unusable.
			return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: "A wallet of this account could not be read from the ledger nodes (" + unreadableWhy + "), " +
				"so no wallet was claimed. " + signedNote(st) + " Try again."}
		}
		if token {
			// A retry never claims: the first call may have claimed a wallet
			// the (asynchronous) wallet list does not show yet.
			return nil, noUsableWallet(st)
		}
		// Every wallet of the account on this chain is full or unusable: one
		// fresh address, then it is a wallet like the others.
		cand, err := claim()
		if err != nil {
			return nil, err
		}
		queue = []*invoiceCandidate{cand}
		claimed = true
	}
}

// createInvoiceOn signs and sends the create for one wallet, following the
// ledger's next-free-amount answers. A non-nil skip is a refusal another
// wallet of the account could avoid (full, tenancy-fee wallet).
func (c *Client) createInvoiceOn(ctx context.Context, st *invoiceCall, contract string, cand *invoiceCandidate, cfg Chain, tokenKey string,
	decimals int, askedRaw string, expires int64, mode AmountTakenMode, opts CreateInvoiceOptions) (created *CreatedInvoice, skip *Error, err error) {

	token := opts.FixedExpireAt != 0
	state := cand.state
	amountRaw := askedRaw
	adjusted := false

	finish := func(id, umid, raw string, adj bool) (*CreatedInvoice, *Error, error) {
		inv, err := c.finishInvoice(ctx, finishArgs{
			id: id, umid: umid, cand: cand, cfg: cfg, tokenKey: tokenKey, decimals: decimals,
			amountRaw: raw, adjusted: adj, expires: expires, opts: opts, tenancy: st.tenancy,
		})
		return inv, nil, err
	}
	unknown := func(message string, cause error) *Error {
		advice := "Call CreateInvoice again with the same arguments and the same FixedExpireAt to find it. "
		if !token {
			advice = "This call had no FixedExpireAt, so it cannot be retried by lookup: check " +
				"ListInvoices() and this wallet's open entries for one at this amount; do not retry blindly " +
				"(a blind retry can create a duplicate); pass FixedExpireAt from the start if you may retry. "
		}
		return &Error{Code: ErrOutcomeUnknown, Cause: cause, Message: "An invoice create may have committed. Nothing was signed again. Do not create it " +
			"again. " + advice + message}
	}
	// lookupFresh finds our own earlier create on this wallet from a FRESH
	// read (nil if absent); OUTCOME_UNKNOWN when it cannot be read.
	lookupFresh := func(cause error) (*invoiceHit, error) {
		read, err := c.invoiceRead(ctx, []string{cand.id})
		if err != nil {
			return nil, err
		}
		fresh := read[cand.id].doc
		if fresh == nil {
			return nil, unknown("The wallet could not be read to check.", cause)
		}
		// After a submit: a mismatching entry is simply not ours, and nothing
		// is claimed about what was signed (the caller reports
		// OUTCOME_UNKNOWN on a miss).
		hit, _, err := c.priorInvoice(ctx, fresh, cand.id, cfg, tokenKey, expires, askedRaw, mode, false)
		return hit, err
	}

	for attempt := 0; attempt < invoiceCreateAttempts; attempt++ {
		if state != nil {
			if free, taken := NextFreeInvoiceAmount(state, cfg.LedgerCode, tokenKey, amountRaw, invoiceNowMs()); taken {
				if len(free) > 30 {
					return nil, nil, nextAmountTooLong(st)
				}
				if mode != AmountTakenNextFree {
					return nil, nil, amountTakenError(amountRaw, free)
				}
				if !withinAdjustment(free, askedRaw) {
					return nil, nil, &Error{Code: ErrContractRejected, Message: "Invoices - INVOICE_AMOUNT_TAKEN: the amounts from " + amountRaw +
						" up are all taken on this wallet (more than 50 units above the asked amount, or past 30 digits). Nothing was adjusted."}
				}
				amountRaw, adjusted = free, true
			}
		}
		tenancy := st.tenancy
		var tag *InvoiceTenantTag
		expire := c.expire()
		if tenancy != nil {
			tag = &InvoiceTenantTag{ID: tenancy.id, Version: tenancy.version, ShardID: tenancy.shardID, Fees: tenancy.fees, MemberSigned: true}
			// Varnir.Invoices takes a member-signed create only with $expire
			// within the next hour: the ledger's 3 minutes, whatever ExpireAfter says.
			expire = invoiceNowMs() + ledgerTxTTLMs
		}
		if token {
			expire = opts.FixedExpireAt
		}
		tx := InvoiceCreateTx(InvoiceCreateArgs{
			Contract: contract, Creator: c.Identity, Wallet: cand.id, Network: cfg.LedgerCode,
			Token: tokenKey, Amount: amountRaw, Expires: expires, Namespace: c.Namespace, Expire: expire, Tenant: tag,
		})
		tenancyID := ""
		if tenancy != nil {
			// The master is read with it, so a shard copy that has lapsed never
			// holds the invoice back (as the gateway).
			tx.Set("$r", al.NewObject().Set("tenant", tenancy.id))
			tenancyID = tenancy.id
		}
		signature, err := c.sign(tx)
		if err != nil {
			return nil, nil, err
		}
		entry := Envelope(tx, c.Identity, signature)
		st.signedAny = true
		res, serr := c.sendInvoiceEntry(ctx, entry, tenancyID)
		if serr == nil && res.UMID == "" {
			return nil, nil, &Error{Code: ErrOutcomeUnknown, Message: "The ledger accepted the invoice create but returned no transaction id to " +
				"track it by. It may exist: look at the wallet's open invoices before trying again."}
		}
		if serr != nil {
			var verr *Error
			if !errors.As(serr, &verr) {
				return nil, nil, serr
			}
			message := verr.Message
			if verr.Code == ErrNodeUnreachable && !token {
				// Every node failed the submit: the transaction may or may not
				// have landed, and without a retry token a second call cannot
				// find it (in NextFree mode it would create a duplicate at +1).
				// Not a retryable NODE_UNREACHABLE.
				return nil, nil, unknown("No node answered the submit ("+message+").", serr)
			}
			if verr.AfterTransportFailure {
				// ANY refusal after a node failed to answer: that node may have
				// committed this create, and the refusal may be caused by it.
				if token {
					hit, err := lookupFresh(serr)
					if err != nil {
						return nil, nil, err
					}
					if hit != nil {
						return finish(hit.id, hit.umid, hit.amount, hit.amount != askedRaw)
					}
					// These exact bytes are on the ledger: their umid names
					// the invoice (open, or settled since).
					if strings.Contains(message, "Transaction Exists") {
						return c.invoiceOfEntry(ctx, entry, cand, askedRaw, verr, unknown, finish)
					}
				}
				return nil, nil, unknown("The ledger said: "+message, serr)
			}
			if strings.Contains(message, "Transaction Exists") {
				// A clean "already on the ledger": these exact bytes (a rebuilt
				// identical create: classical keys at any build, every key at
				// build 51103 or more) were committed before, by the first call
				// of this token. Never a plain refusal: with the token, find
				// that invoice; without it, nothing can be matched.
				if !token {
					return nil, nil, unknown("The ledger said: "+message, serr)
				}
				hit, err := lookupFresh(serr)
				if err != nil {
					return nil, nil, err
				}
				if hit != nil {
					return finish(hit.id, hit.umid, hit.amount, hit.amount != askedRaw)
				}
				return c.invoiceOfEntry(ctx, entry, cand, askedRaw, verr, unknown, finish)
			}
			// The refusal's number is only a flag: it is one node's, unauthenticated.
			_, taken := ParseInvoiceAmountTaken(message)
			if taken && token {
				// A clean clash on a retry may be our own lost commit: check,
				// with a fresh read, before following it.
				hit, err := lookupFresh(serr)
				if err != nil {
					return nil, nil, err
				}
				if hit != nil {
					return finish(hit.id, hit.umid, hit.amount, hit.amount != askedRaw)
				}
			}
			if taken {
				// The number the refusal names comes from one unauthenticated
				// node: never followed. The next free amount is computed here
				// from an agreed read of the wallet.
				local := c.localNextFree(ctx, cand.id, cfg, tokenKey, amountRaw, askedRaw)
				if local == "" {
					return nil, nil, &Error{Code: ErrContractRejected, Cause: serr, Message: "Invoices - INVOICE_AMOUNT_TAKEN: an open invoice on this wallet already asks " +
						"for " + amountRaw + ", and no next free amount within reach could be confirmed from the ledger. Nothing was adjusted."}
				}
				if mode != AmountTakenNextFree {
					return nil, nil, amountTakenError(amountRaw, local)
				}
				amountRaw, adjusted, state = local, true, nil
				continue
			}
			if strings.Contains(message, "INVOICE_WALLET_FULL") ||
				strings.Contains(message, "carries its tenancy's deposit fee") ||
				reInvoiceWalletRefusal.MatchString(message) {
				return nil, verr, nil
			}
			if strings.Contains(message, "this tenancy approves each invoice") || strings.Contains(message, "needs a live tenancy key's signature") {
				return nil, nil, &Error{Code: ErrContractRejected, Cause: serr, Message: "This identity belongs to a tenancy that does not allow member-signed invoices, " +
					"so the ledger refused the invoice: ask the tenancy to allow member-signed invoices. The ledger said: " + message}
			}
			if strings.Contains(message, "belongs to a tenancy") {
				// The ledger read a membership this client did not: nothing about the tenancy's rule.
				return nil, nil, &Error{Code: ErrContractRejected, Cause: serr, Message: "The ledger counts this identity as a tenancy member, " +
					"so it refused the invoice: try again. The ledger said: " + message}
			}
			if strings.Contains(message, "own owner key") {
				return nil, nil, &Error{Code: ErrNotOwner, Message: message, Cause: serr}
			}
			return nil, nil, serr
		}
		return finish(InvoiceIDOf(res.UMID), res.UMID, amountRaw, adjusted)
	}
	return nil, nil, &Error{Code: ErrContractRejected, Message: fmt.Sprintf("the amount was still taken after %d tries: "+
		"another invoice keeps filling the free amounts on this wallet.", invoiceCreateAttempts)}
}

func amountTakenError(amountRaw, free string) *Error {
	return &Error{Code: ErrContractRejected, NextFreeAmount: free,
		Message: fmt.Sprintf("Invoices - INVOICE_AMOUNT_TAKEN %s: an open invoice on this wallet already asks "+
			"for %s, and nothing was adjusted. Use %s (the next free amount), "+
			"another wallet, or OnAmountTaken: AmountTakenNextFree", free, amountRaw, free)}
}

// sendInvoiceEntry sends a signed create: a tenancy's enters at the tenancy
// family's node (entrynode.go), as the tenant gateway and the minigates send
// every tenant write, so it does not race their writes; a hub one as any write.
func (c *Client) sendInvoiceEntry(ctx context.Context, entry *al.Object, tenancyID string) (*SubmitResult, error) {
	if tenancyID != "" {
		return c.Transport.SubmitToStreamNode(ctx, c.LedgerNodes, TenantEntryLabel(tenancyID), entry)
	}
	return c.Transport.SubmitDetailed(ctx, entry)
}

// invoiceOfEntry is the invoice a "Transaction Exists" create made: the
// entry's umid (either build rule), its invoice stream read with the agreed
// read. Ours and open: returned (and registered). Ours and paid, cancelled or
// expired: ALREADY_SETTLED with Error.InvoiceID (a new invoice needs a new
// FixedExpireAt). Anything else (absent, unreadable, not ours): OUTCOME_UNKNOWN.
func (c *Client) invoiceOfEntry(ctx context.Context, entry *al.Object, cand *invoiceCandidate, askedRaw string, cause *Error,
	unknown func(string, error) *Error, finish func(id, umid, raw string, adj bool) (*CreatedInvoice, *Error, error)) (*CreatedInvoice, *Error, error) {

	umids, err := InvoiceEntryUmids(entry)
	if err != nil {
		return nil, nil, unknown("The ledger said the create exists ("+cause.Message+"), but its umid could not be worked out.", cause)
	}
	ids := make([]string, len(umids))
	for i, u := range umids {
		ids[i] = InvoiceIDOf(u)
	}
	reads, err := c.invoiceRead(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	for i, id := range ids {
		doc := reads[id].doc
		if doc == nil || doc["kind"] != "varnir.invoice" || doc["creator"] != c.Identity || doc["wallet"] != cand.id {
			continue
		}
		amount, isStr := doc["amount"].(string)
		if doc["state"] == "open" && isStr && reInvoiceDocAmount.MatchString(amount) {
			return finish(id, umids[i], amount, amount != askedRaw)
		}
		if state := doc["state"]; state == "paid" || state == "cancelled" || state == "expired" {
			return nil, nil, &Error{Code: ErrAlreadySettled, InvoiceID: id, Cause: cause, Message: fmt.Sprintf(
				"This FixedExpireAt already made invoice %s, which is %v now. The ledger refused the identical create again "+
					"(Transaction Exists), so nothing new was committed. A new invoice for a new order needs a new FixedExpireAt.", id, state)}
		}
	}
	return nil, nil, unknown("The ledger said the create exists ("+cause.Message+"), but its invoice could not be read as this call's.", cause)
}

// submitInvoiceTx signs the transaction as this identity (the client's own
// signing helper) and submits it. A commit without a umid is OUTCOME_UNKNOWN.
func (c *Client) submitInvoiceTx(ctx context.Context, tx *al.Object) (*SubmitResult, error) {
	res, err := c.submitSigned(ctx, tx)
	var verr *Error
	if errors.As(err, &verr) && verr.Code == ErrOutcomeUnknown && verr.CommittedUmid == "" && verr.Cause == nil {
		return nil, &Error{Code: ErrOutcomeUnknown, Message: "The ledger accepted the invoice transaction but returned no transaction id to " +
			"track it by. It may exist: look at the wallet's open invoices before trying again."}
	}
	return res, err
}

// priorInvoice returns (hit, conflict). hit is an invoice THIS identity made
// on this wallet for this network and token with exactly this expires and an
// acceptable amount, or nil; every candidate entry is checked, and an entry
// whose amount cannot be this request's is skipped as not ours. conflict
// describes the first such entry (or ""), for the caller to report as token
// reuse only when nothing acceptable was found anywhere.
//
// ONE rule, no amount in it: every open entry of the wallet for this network
// and token whose index expires equals the token-derived expiry is read, and
// matches on kind varnir.invoice, state open, creator, wallet, network, token
// and expiry. (The amount may have been adjusted by the first call, and its
// neighbours freed or taken since.) An entry that cannot be read is an unknown
// outcome, never "not ours". Only a RETRY (FixedExpireAt) may call this:
// matching across unrelated calls would hand one caller another's invoice.
func (c *Client) priorInvoice(ctx context.Context, state map[string]any, walletID string, cfg Chain, tokenKey string,
	expires int64, askedRaw string, mode AmountTakenMode, preSign bool) (*invoiceHit, string, error) {

	prefix := InvoiceIndexKey(cfg.LedgerCode, tokenKey, "")
	conflict := ""
	for _, entry := range OpenInvoicesOf(state, invoiceNowMs()) {
		if !strings.HasPrefix(entry.Key, prefix) || entry.Expires != expires {
			continue
		}
		read, err := c.invoiceRead(ctx, []string{entry.InvoiceID})
		if err != nil {
			return nil, "", err
		}
		doc := read[entry.InvoiceID].doc
		if doc == nil {
			why := read[entry.InvoiceID].why
			if why == "" {
				why = "not found"
			}
			tail := " Do not create it again."
			if preSign {
				tail = " Nothing was signed."
			}
			return nil, "", &Error{Code: ErrOutcomeUnknown, Message: fmt.Sprintf("Invoice %s on the wallet could not be read (%s), "+
				"so whether it is this call's own earlier invoice is unknown.", entry.InvoiceID, why) + tail}
		}
		docExpires, expOK := intOf(doc["expires"])
		amount, amountOK := doc["amount"].(string)
		if doc["kind"] == "varnir.invoice" && doc["state"] == "open" && doc["creator"] == c.Identity &&
			doc["wallet"] == walletID && doc["network"] == cfg.LedgerCode && doc["token"] == InvoiceToken(tokenKey) &&
			expOK && docExpires == expires && amountOK {
			// An adjustment only ever goes UP (next_free) and never happens in
			// refuse mode: a lower or different amount is another request that
			// reused the token.
			got, gotOK := new(big.Int).SetString(amount, 10)
			asked, _ := new(big.Int).SetString(askedRaw, 10)
			if !gotOK {
				continue
			}
			cmp := got.Cmp(asked)
			if cmp != 0 && !(mode == AmountTakenNextFree && cmp > 0) {
				if conflict == "" {
					conflict = fmt.Sprintf("invoice %s, amount %s", entry.InvoiceID, amount)
				}
				continue
			}
			umid, _ := doc["umid"].(string)
			return &invoiceHit{id: entry.InvoiceID, umid: umid, amount: amount}, conflict, nil
		}
	}
	return nil, conflict, nil
}

type finishArgs struct {
	id        string
	umid      string
	cand      *invoiceCandidate
	cfg       Chain
	tokenKey  string
	decimals  int
	amountRaw string
	adjusted  bool
	expires   int64
	opts      CreateInvoiceOptions
	tenancy   *invoiceTenancy
}

// finishInvoice is the result for a committed invoice, with the display copy
// registered.
func (c *Client) finishInvoice(ctx context.Context, a finishArgs) (*CreatedInvoice, error) {
	human, err := FromRaw(a.amountRaw, a.decimals)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	base := strings.TrimRight(c.Transport.APIBaseURL, "/")
	inv := &CreatedInvoice{
		ID:             a.id,
		Path:           "/pay/" + a.id,
		URL:            base + "/pay/" + a.id,
		Wallets:        []Wallet{a.cand.wallet},
		Address:        a.cand.address,
		Chain:          a.cfg.Alias,
		Token:          a.tokenKey,
		Amount:         human,
		RawAmount:      a.amountRaw,
		AmountAdjusted: a.adjusted,
		WalletID:       a.cand.id,
		ExpiresAt:      a.expires,
		UMID:           a.umid,
		Registered:     true,
	}
	if a.tenancy != nil {
		inv.Tenant = &InvoiceTenant{ID: a.tenancy.id, ShardID: a.tenancy.shardID, Fees: a.tenancy.fees}
	}
	shown, err := c.RegisterInvoice(ctx, a.id, RegisterInvoiceOptions{
		Name: a.opts.Name, Description: a.opts.Description, Reference: a.opts.Reference, CallbackURL: a.opts.CallbackURL,
	})
	if err != nil {
		// The invoice exists and is payable. Failing here would hide its id
		// and invite a second create, so it is returned unregistered.
		inv.Registered = false
		var verr *Error
		if errors.As(err, &verr) {
			inv.RegistrationError = verr.Message
		} else {
			inv.RegistrationError = err.Error()
		}
		return inv, nil
	}
	if shown.Path != "" {
		inv.Path = shown.Path
		inv.URL = base + shown.Path
	}
	return inv, nil
}

// RegisterInvoice saves the scanner's display copy of a ledger invoice this
// identity created.
//
// POST /api/invoices with ledgerInvoiceId: the scanner reads the invoice from
// the ledger, proves it was made by Varnir.Invoices create, and keeps the
// name, description, reference and webhook URL (which the ledger does not
// hold) beside it. The amount, asset, wallet and expiry are the ledger's,
// never this request's. Retried while the scanner has not yet seen a
// just-created invoice. Safe to call again after a refusal (a reference
// already in use, a bad callback URL).
func (c *Client) RegisterInvoice(ctx context.Context, invoiceID string, opts RegisterInvoiceOptions) (*RegisteredInvoice, error) {
	body := al.NewObject().
		Set("owner", c.Identity).
		Set("ledgerInvoiceId", invoiceID).
		Set("name", opts.Name)
	if opts.Description != "" {
		body.Set("description", opts.Description)
	}
	if opts.Reference != "" {
		body.Set("reference", opts.Reference)
	}
	if opts.CallbackURL != "" {
		body.Set("callbackUrl", opts.CallbackURL)
	}
	bodyText, err := al.CanonicalJSON(body)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	for attempt := 0; ; attempt++ {
		// Signed per attempt: the signature covers a timestamp.
		headers, err := c.apiAuthHeaders(routeCreateInvoice, bodyText)
		if err != nil {
			return nil, err
		}
		headers["content-type"] = "application/json"
		var response struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		}
		err = c.Transport.APIRequest(ctx, "RegisterInvoice", http.MethodPost, "/api/invoices", bodyText, headers, &response)
		if err == nil {
			return &RegisteredInvoice{ID: response.ID, Path: response.URL}, nil
		}
		message := err.Error()
		var verr *Error
		if errors.As(err, &verr) {
			message = verr.Message
		}
		if attempt >= invoiceRegisterRetries || !reRegisterLag.MatchString(message) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(invoiceRegisterRetryDelay):
		}
	}
}

// CancelInvoice cancels an open ledger invoice this identity created
// (Varnir.Invoices cancel).
//
// Reads the invoice from the ledger for its wallet, builds and signs the
// cancel locally and sends it. The amount is free again at once. A refusal
// that follows a node that timed out re-reads the invoice: cancelled by us
// means done (InvoiceCancel), paid or expired is ALREADY_SETTLED, anything
// else is OUTCOME_UNKNOWN. The scanner's display copy follows from the
// ledger's invoice-cancelled event; nothing is sent to the scanner. NOT_FOUND
// (no such invoice), NOT_OWNER (another identity made it) or ALREADY_SETTLED
// (it is paid, cancelled or expired already).
func (c *Client) CancelInvoice(ctx context.Context, invoiceID string, options ...CancelInvoiceOptions) (*InvoiceCancel, error) {
	if err := c.requireInvoiceReads("CancelInvoice"); err != nil {
		return nil, err
	}
	contract, err := c.invoicesContract()
	if err != nil {
		return nil, err
	}
	if err := c.requireInvoiceQuorum("CancelInvoice"); err != nil {
		return nil, err
	}
	if !reInvoiceStreamID.MatchString(invoiceID) {
		return nil, refuse("CancelInvoice: the invoice id is 64 hex characters.")
	}
	var fixed int64
	if len(options) > 0 {
		fixed = options[0].FixedExpireAt
	}
	read, err := c.invoiceRead(ctx, []string{invoiceID})
	if err != nil {
		return nil, err
	}
	doc := read[invoiceID].doc
	if doc == nil {
		why := read[invoiceID].why
		if absentOnAgreedNodes(why) {
			return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf("invoice %s is not on the ledger (%s).", invoiceID, why)}
		}
		// A failed read is never "not found": the invoice may be open and payable.
		return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: fmt.Sprintf("invoice %s could not be read from the ledger nodes (%s). "+
			"Nothing was signed. Try again.", invoiceID, why)}
	}
	if doc["kind"] != "varnir.invoice" {
		return nil, &Error{Code: ErrNotFound, Message: invoiceID + " is not an invoice."}
	}
	if doc["creator"] != c.Identity {
		return nil, &Error{Code: ErrNotOwner, Message: "only the identity that created an invoice may cancel it."}
	}
	if doc["state"] != "open" {
		return nil, &Error{Code: ErrAlreadySettled, Message: fmt.Sprintf("this invoice is %v, not open.", doc["state"])}
	}
	wallet, _ := doc["wallet"].(string)
	if !reInvoiceStreamID.MatchString(wallet) {
		return nil, &Error{Code: ErrNotFound, Message: "the invoice names no wallet."}
	}
	expire := c.expire()
	if fixed != 0 {
		expire = fixed
	}
	tx := InvoiceCancelTx(InvoiceCancelArgs{
		Contract: contract, Creator: c.Identity, Invoice: invoiceID, Wallet: wallet, Namespace: c.Namespace, Expire: expire,
	})
	res, serr := c.submitInvoiceTx(ctx, tx)
	if serr != nil {
		var verr *Error
		if !errors.As(serr, &verr) || !verr.AfterTransportFailure {
			return nil, serr
		}
		again, err := c.invoiceRead(ctx, []string{invoiceID})
		if err != nil {
			return nil, err
		}
		fresh := again[invoiceID].doc
		if fresh != nil && fresh["state"] == "cancelled" && fresh["creator"] == c.Identity {
			closed, _ := fresh["closedUmid"].(string)
			return &InvoiceCancel{ID: invoiceID, UMID: closed}, nil
		}
		if fresh != nil && (fresh["state"] == "paid" || fresh["state"] == "expired" || fresh["state"] == "cancelled") {
			return nil, &Error{Code: ErrAlreadySettled, Cause: serr, Message: fmt.Sprintf("this invoice is %v, not open.", fresh["state"])}
		}
		return nil, &Error{Code: ErrOutcomeUnknown, Cause: serr, Message: "A cancel may have committed: a node did not answer and the next refused it. " +
			"Read the invoice before trying again. The ledger said: " + verr.Message}
	}
	return &InvoiceCancel{ID: invoiceID, UMID: res.UMID}, nil
}

// -- helpers for the ledger invoice -----------------------------------------

// invoiceExpiry is the invoice's own expiry (ms): ExpiresAt, or base +
// ExpiresIn, or base + the default; after now and at most 90 days ahead.
func invoiceExpiry(now, base, expiresAt int64, expiresIn time.Duration, lookupOnly bool) (int64, error) {
	if expiresAt != 0 && expiresIn != 0 {
		return 0, refuse("Give either ExpiresAt or ExpiresIn, not both.")
	}
	var expires int64
	switch {
	case expiresAt != 0:
		expires = expiresAt
	case expiresIn != 0:
		expires = base + int64(expiresIn/time.Millisecond)
	default:
		expires = base + InvoiceDefaultTTLMs
	}
	// A lookup-only call (a retry token already in the past) only derives the
	// expiry to match against: the invoice it looks for is allowed to have
	// expired already, nothing is signed.
	if expires <= now && !lookupOnly {
		return 0, refuse("The invoice's expiry must be a time (ms) after now.")
	}
	if expires > now+90*24*60*60*1000 {
		return 0, refuse("An invoice may stay open at most 90 days on any ledger (30 by default).")
	}
	return expires, nil
}

// invoiceAsset is (token key, decimals, symbol) for currency: native, an address or a
// symbol.
//
// The token's address and decimals are SIGNED into the invoice, so they come
// from the on-ledger registry read through the agreed invoice read (quorum
// rules, never the gateway): a lying or stale gateway must not be able to make
// the SDK scale an amount by the wrong decimals or sign another token's
// address. A registry that cannot be read is a retryable NODE_UNREACHABLE and
// nothing is signed.
func (c *Client) invoiceAsset(ctx context.Context, cfg Chain, currency string) (string, int, string, error) {
	text := strings.TrimSpace(currency)
	if text == "" || strings.EqualFold(text, "native") || strings.EqualFold(text, "#native") {
		return "#native", cfg.NativeDecimals, cfg.NativeSymbol, nil
	}
	isAddress := reInvoiceTokenAddr.MatchString(text)
	wanted := NormaliseTokenAddress(text)
	if isAddress && strings.HasPrefix(text, "T") {
		// The registry keys a Tron token by its hex address without the 41 prefix, not base58.
		// Decoded only on a Tron chain: elsewhere a T... string would alias an EVM token's bytes.
		if family, _ := NetworkFamily(cfg.LedgerCode); family != "tron" {
			return "", 0, "", refuse(fmt.Sprintf("a Tron address is not a token on %s.", cfg.Alias))
		}
		payload, err := base58checkDecode(text)
		// The length check is defensive: 34 base58 characters always decode to 21 bytes.
		if err != nil || len(payload) != 21 || payload[0] != 0x41 {
			return "", 0, "", refuse(fmt.Sprintf("%s is not a valid Tron address.", currency))
		}
		wanted = hex.EncodeToString(payload[1:])
	}
	tokens, err := c.invoiceRegistry(ctx)
	if err != nil {
		return "", 0, "", err
	}
	var found *Token
	if isAddress {
		for i := range tokens {
			if strings.EqualFold(tokens[i].Network, cfg.LedgerCode) && NormaliseTokenAddress(tokens[i].Address) == wanted {
				found = &tokens[i]
				break
			}
		}
		if found == nil {
			return "", 0, "", refuse(fmt.Sprintf("%s is not in the token registry for %s, so its decimals are "+
				"unknown and an amount cannot be scaled safely. See ListTokens().", currency, cfg.Alias))
		}
	} else {
		// Every entry with this symbol counts, whatever its state: one that
		// lacks decimals or is disabled makes the symbol ambiguous or unusable,
		// it is never silently skipped.
		var matches []*Token
		for i := range tokens {
			if strings.EqualFold(tokens[i].Network, cfg.LedgerCode) && strings.EqualFold(tokens[i].Symbol, text) {
				matches = append(matches, &tokens[i])
			}
		}
		if len(matches) != 1 {
			what := "not a token"
			if len(matches) > 1 {
				what = "ambiguous"
			}
			return "", 0, "", refuse(fmt.Sprintf("%q is %s on %s: give its address (ListTokens() shows them).", currency, what, cfg.Alias))
		}
		found = matches[0]
	}
	if !found.decimalsKnown {
		return "", 0, "", refuse(fmt.Sprintf("%s has no decimals in the token registry for %s, so an amount cannot be scaled safely.", currency, cfg.Alias))
	}
	if found.Decimals < 0 || found.Decimals > 36 {
		return "", 0, "", refuse(fmt.Sprintf("%s has decimals %d in the token registry for %s, outside 0 to 36: not used.", currency, found.Decimals, cfg.Alias))
	}
	if !found.Enabled {
		return "", 0, "", refuse(fmt.Sprintf("%s is disabled in the token registry for %s: no invoice is made for it.", currency, cfg.Alias))
	}
	return found.Address, found.Decimals, found.Symbol, nil
}

// invoiceRegistry reads the token registry stream through the agreed invoice
// read and parses it with the registry parser.
func (c *Client) invoiceRegistry(ctx context.Context) ([]Token, error) {
	stream := c.TokenRegistryStream
	if stream == "" {
		return nil, &Error{Code: ErrValidation, Message: "A token invoice needs the token registry stream id, which this client was not given. " +
			"Pass Options.TokenRegistryStream (it is per deployment). Nothing was signed."}
	}
	read, err := c.invoiceRead(ctx, []string{stream})
	if err != nil {
		return nil, err
	}
	got := read[stream]
	if got.doc == nil {
		if absentOnAgreedNodes(got.why) {
			return nil, &Error{Code: ErrValidation, Message: "The token registry stream is not on the ledger nodes (" + got.why +
				"): check Options.TokenRegistryStream. Nothing was signed."}
		}
		return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: "The token registry could not be read from the ledger nodes (" + got.why +
			"), so the token's decimals are unverified. Nothing was signed. Try again."}
	}
	raw, err := json.Marshal(got.doc)
	var doc registryDoc
	if err == nil {
		err = json.Unmarshal(raw, &doc)
	}
	if err != nil {
		return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: "The token registry read from the ledger nodes is unreadable (" + err.Error() +
			"). Nothing was signed."}
	}
	return tokensOfRegistry(doc), nil
}

// invoiceWalletFromLedger reads a wallet named by id from the ledger: it must
// be this identity's.
//
// Only an ABSENCE the read nodes agree on is NOT_FOUND. A read that failed is
// never "not found": with the retry token it is OUTCOME_UNKNOWN (a caller must
// not take it for "nothing was committed"), without it a retryable
// NODE_UNREACHABLE.
func (c *Client) invoiceWalletFromLedger(ctx context.Context, walletID string, hasToken bool) (*invoiceCandidate, error) {
	if !reInvoiceStreamID.MatchString(walletID) {
		return nil, refuse("WalletID is the wallet's 64-hex stream id.")
	}
	read, err := c.invoiceRead(ctx, []string{walletID})
	if err != nil {
		return nil, err
	}
	doc := read[walletID].doc
	if doc == nil {
		why := read[walletID].why
		if absentOnAgreedNodes(why) {
			return nil, &Error{Code: ErrNotFound, Message: fmt.Sprintf("wallet %s is not on the ledger (%s).", walletID, why)}
		}
		code, retry := ErrNodeUnreachable, true
		if hasToken {
			code, retry = ErrOutcomeUnknown, false
		}
		return nil, &Error{Code: code, Retryable: retry, Message: fmt.Sprintf("wallet %s could not be read from the ledger nodes (%s): this says "+
			"nothing about whether an earlier create committed. Nothing was signed. Try again.", walletID, why)}
	}
	if doc["owner"] != c.Identity {
		return nil, &Error{Code: ErrNotOwner, Message: "an invoice is paid to a wallet its creator owns."}
	}
	network, netOK := doc["network"].(string)
	address, addrOK := doc["address"].(string)
	if !netOK || !addrOK || address == "" {
		return nil, refuse(walletID + " is not a wallet.")
	}
	chainName, symbol := network, ""
	if cfg, ok := ChainConfig(network); ok {
		chainName, symbol = cfg.Alias, cfg.NativeSymbol
	}
	keyMethod, _ := doc["keyMethod"].(string)
	if keyMethod == "" {
		keyMethod = "standard"
	}
	return &invoiceCandidate{
		id: walletID, address: address, state: doc, loaded: true, chain: ChainAlias(network),
		wallet: Wallet{ID: walletID, Address: address, Chain: chainName, Symbol: symbol, KeyMethod: keyMethod},
	}, nil
}

// invoiceWalletProblem is why Varnir.Invoices would refuse this wallet state
// (the cheap checks, as its walletRefusal: a field counts when it is PRESENT,
// null included), else "". tenantID is the creator's tenancy on a
// member-signed invoice, whose own deposit fee rule does not stop the wallet.
func invoiceWalletProblem(state map[string]any, tenantID string) string {
	if state == nil {
		return ""
	}
	if role, ok := state["role"]; ok && role != "deposit" {
		return "it is not a deposit wallet"
	}
	if _, ok := state["type"]; ok {
		return "it is not a wallet"
	}
	network, _ := state["network"].(string)
	if _, ok := state["utxoBook"]; ok {
		return "Bitcoin invoices are not paid on the ledger yet"
	}
	switch strings.ToLower(network) {
	case "btc", "btc-testnet4", "btc-signet", "btc-regtest":
		return "Bitcoin invoices are not paid on the ledger yet"
	}
	for _, f := range []struct{ field, why string }{
		{"signed", "it is a signing record"},
		{"btc", "it is a signing record"},
		{"sender", "it is a signing record"},
		{"umidActual", "it is a signing record"},
		{"preSignedStream", "it is a signing record"},
		{"replacedBy", "it was replaced: use its replacement"},
		{"retired", "it is retired"},
		{"mpcFrozen", "it is frozen"},
		{"mpcPurged", "it is purged"},
	} {
		if _, ok := state[f.field]; ok {
			return f.why
		}
	}
	if _, ok := state["mpcProtocol"]; ok {
		_, canary := state["mpcCanary"]
		diff, _ := state["diffConfirmed"].(map[string]any)
		if !canary && !(diff != nil && jsTruthy(diff["sig"])) {
			return "the Advanced wallet has no canary signature or signed proof yet"
		}
	}
	if rule, ok := state["depositFeeRule"]; ok && rule != nil {
		if r, isMap := rule.(map[string]any); isMap && tenantID != "" && r["tenantId"] == tenantID {
			return ""
		}
		return "it carries a tenancy's deposit fee, so only that tenancy's gateway can invoice on it"
	}
	return ""
}

// maxAmountAdjustment is how far above the asked amount (in smallest units) a
// next-free adjustment may go.
const maxAmountAdjustment = 50

// localNextFree is the next free amount above current on the wallet, from a
// fresh agreed read and the SDK's own next-free rule, or "" when the wallet
// cannot be read or the amount lies more than maxAmountAdjustment above asked.
// It is strictly greater than current.
func (c *Client) localNextFree(ctx context.Context, walletID string, cfg Chain, tokenKey, current, asked string) string {
	read, err := c.invoiceRead(ctx, []string{walletID})
	if err != nil || read[walletID].doc == nil {
		return ""
	}
	cur, ok1 := new(big.Int).SetString(current, 10)
	if !ok1 {
		return ""
	}
	// The ledger says current is taken even if this read does not show it yet:
	// start from the amount after it.
	next := new(big.Int).Add(cur, big.NewInt(1)).String()
	if free, taken := NextFreeInvoiceAmount(read[walletID].doc, cfg.LedgerCode, tokenKey, next, invoiceNowMs()); taken {
		next = free
	}
	if !withinAdjustment(next, asked) {
		return ""
	}
	return next
}

// withinAdjustment: the amount is at most maxAmountAdjustment above asked and
// still a valid raw amount (at most 30 digits).
func withinAdjustment(amount, asked string) bool {
	n, ok1 := new(big.Int).SetString(amount, 10)
	a, ok2 := new(big.Int).SetString(asked, 10)
	return ok1 && ok2 && reRawAmount.MatchString(amount) && new(big.Int).Sub(n, a).Cmp(big.NewInt(maxAmountAdjustment)) <= 0
}

// memberTenancy is the tenancy this identity's invoice belongs to, when it is
// a member (an unexpired tm record, as Varnir.Invoices memberRecordOf reads
// it), with the terms a member-signed invoice carries; nil for a hub invoice.
// Only a tenancy in membership signing whose CURRENT invoice fee rule has
// memberSigned: true takes one: any other is VALIDATION. Read with
// the agreed invoice read; nothing is signed when it fails. expireAt is the
// create's $expire: the ledger checks the lease at most then.
func (c *Client) memberTenancy(ctx context.Context, cfg Chain, tokenKey string, expireAt int64) (*invoiceTenancy, error) {
	identity := c.Identity
	reads, err := c.invoiceRead(ctx, []string{identity})
	if err != nil {
		return nil, err
	}
	own := reads[identity]
	if own.doc == nil {
		if absentOnAgreedNodes(own.why) {
			return nil, nil // the ledger refuses a create by an identity it does not hold anyway
		}
		return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: fmt.Sprintf("This identity's own stream could not be read from the ledger nodes (%s), "+
			"so whether it belongs to a tenancy is unknown. Nothing was signed. Try again.", orNoAnswer(own.why))}
	}
	tm, _ := own.doc["tm"].(map[string]any)
	now := invoiceNowMs()
	// No membership lease (2026-11-30): any tm record is a membership; expires is not read.
	if tm == nil {
		return nil, nil
	}
	tenantID := MembershipMasterOf(tm)
	if tenantID == "" {
		return nil, refuse("This identity belongs to a tenancy (an older membership record that does not name it), so the tenancy whose fees " +
			"its invoice carries can't be found: no invoice can be created for it. Nothing was signed.")
	}
	reads, err = c.invoiceRead(ctx, []string{tenantID})
	if err != nil {
		return nil, err
	}
	read := reads[tenantID]
	master := read.doc
	if master == nil {
		if absentOnAgreedNodes(read.why) {
			return nil, &Error{Code: ErrTenantReadFailed, Message: fmt.Sprintf("The tenancy %s this identity belongs to is not on the ledger nodes (%s). Nothing was signed.", tenantID, read.why)}
		}
		return nil, &Error{Code: ErrNodeUnreachable, Retryable: true, Message: fmt.Sprintf("The tenancy %s could not be read from the ledger nodes (%s). Nothing was signed. Try again.",
			tenantID, orNoAnswer(read.why))}
	}
	if master["kind"] != "varnir.tenant" || master["tenantId"] != tenantID {
		return nil, &Error{Code: ErrTenantReadFailed, Message: tenantID + " is not a tenancy stream. Nothing was signed."}
	}
	if _, isSub := master["parentId"].(string); isSub {
		return nil, refuse("This identity belongs to a sub-tenancy, which has no invoice fees yet (v1): no invoice can be created for it. Nothing was signed.")
	}
	if jsTruthy(master["suspended"]) {
		return nil, &Error{Code: ErrContractRejected, Message: "This identity belongs to a suspended tenancy: its invoices are refused. Nothing was signed."}
	}
	mode, err := signingMode(master)
	if err != nil {
		return nil, refuse(err.Error())
	}
	if mode != "membership" {
		return nil, refuse(fmt.Sprintf("This identity belongs to tenancy %s, which signs every transaction itself "+
			"(signing mode '%s', not membership), so this tenancy does not allow member-signed invoices. Nothing was signed.", tenantID, mode))
	}
	fc, _ := master["feeConfig"].(map[string]any)
	if field(field(fc, "invoiceFee"), "memberSigned") != true {
		return nil, refuse(fmt.Sprintf("This identity belongs to tenancy %s, and this tenancy does not allow member-signed invoices: "+
			"ask the tenancy to allow them. Nothing was signed.", tenantID))
	}
	// The ledger checks the lease at its own clock, at most at $expire.
	at := now
	if expireAt > at {
		at = expireAt
	}
	if problem := membershipProblem(master, identity, own.doc, at); problem != nil {
		return nil, problem
	}
	version, versionOK := intOf(fc["version"])
	if !versionOK {
		return nil, refuse("the tenancy's invoice fee is malformed. Nothing was signed.")
	}
	fees, err := InvoiceTermsFor(master, version, cfg.LedgerCode, tokenKey)
	if err != nil {
		return nil, refuse(err.Error() + ". Nothing was signed.")
	}
	index, err := shardIndexFor(identity, fc)
	if err != nil {
		return nil, refuse(err.Error() + ". Nothing was signed.")
	}
	return &invoiceTenancy{id: tenantID, version: version, shardID: shardStreamID(tenantID, index), fees: fees}, nil
}

// orNoAnswer is a read's reason, or "no answer" when it gave none.
func orNoAnswer(why string) string {
	if why == "" {
		return "no answer"
	}
	return why
}
