package varnir

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// The exchange: resting orders signed off-ledger, and the atomic two-leg swap
// that settles them.
//
// Both sides of a trade are balances on the same ledger, so nothing is
// pooled, nothing is staked, and no third party ever holds both sides. A
// matcher can carry an order but never alter it: Varnir.Swap verifies the
// maker's signature in-contract against the maker's own stream authorities.

// DefaultMarketSlippageBps is the taker's default tolerance on a market
// order - 0.5%.
const DefaultMarketSlippageBps = 50

const bpsDenominator = 10000

var decimalInteger = regexp.MustCompile(`^[0-9]+$`)
var hexString = regexp.MustCompile(`^(0x)?[0-9a-fA-F]+$`)

// AssetAmount is one asset at one amount, in on-ledger form.
type AssetAmount struct {
	// Network is the ledger's own code, e.g. "TRX-NILE".
	Network string `json:"network"`
	// Token is the L2 PARTITION KEY - a normalised contract address, or
	// "#native".
	Token string `json:"token"`
	// Amount is raw smallest units, as a decimal string.
	Amount string `json:"amount"`
}

// OrderDomain binds an order to one deployment.
//
// THE REPLAY GUARD. Varnir.Swap rejects an order whose domain does not match
// its own namespace and contract, so an order signed for one deployment
// cannot be carried to another that happens to share the maker's key.
type OrderDomain struct {
	Namespace string `json:"namespace"`
	// Contract is the BARE swap contract id - what the contract compares
	// against its own id, without the @1 version wildcard a transaction's
	// $contract carries.
	Contract string `json:"contract"`
}

// Order is a maker's off-ledger commitment: give this, want that, until
// `Expire`.
//
// FIELD ORDER IS THE SIGNED MESSAGE, and it is not the order of this struct's
// fields that decides it - see `object`. The contract re-stringifies the
// order to verify the signature and recompute the hash, so anything that
// reorders it produces a different order.
type Order struct {
	Maker  string      `json:"maker"`
	Give   AssetAmount `json:"give"`
	Want   AssetAmount `json:"want"`
	Expire int64       `json:"expire"`
	// Salt is what makes two otherwise identical orders hash differently.
	// Supplying one on a retry reproduces the same signed bytes and the same
	// hash, which is the idempotency handle.
	Salt   string      `json:"salt"`
	Domain OrderDomain `json:"domain"`
}

// object renders an order in the exact field order the contract verifies:
// maker, give, want, expire, salt, domain.
func (o Order) object() *al.Object {
	asset := func(a AssetAmount) *al.Object {
		return al.NewObject().
			Set("network", a.Network).
			Set("token", a.Token).
			Set("amount", a.Amount)
	}
	return al.NewObject().
		Set("maker", o.Maker).
		Set("give", asset(o.Give)).
		Set("want", asset(o.Want)).
		Set("expire", o.Expire).
		Set("salt", o.Salt).
		Set("domain", al.NewObject().
			Set("namespace", o.Domain.Namespace).
			Set("contract", o.Domain.Contract))
}

// SignedOrder is an order plus the maker's signature over it and its hash.
type SignedOrder struct {
	Order Order  `json:"order"`
	Sig   string `json:"sig"`
	// OrderHash is the stable id for cancelling the order or noticing it was
	// filled - hex SHA-256 of the order's exact signed bytes, computed the
	// same way the contract does.
	OrderHash string `json:"orderHash"`
}

// OrderBookEntry is one resting order as a gateway serves it.
type OrderBookEntry struct {
	Order Order  `json:"order"`
	Sig   string `json:"sig"`
	Hash  string `json:"orderHash"`
	// ReceivedAt breaks price ties: earliest first.
	ReceivedAt int64 `json:"receivedAt"`
}

// OrderLeg is one side of an order, as a caller supplies it.
type OrderLeg struct {
	// Chain is the alias or the ledger code.
	Chain string
	// Token is the L1 contract address, or empty for the native asset.
	Token string
	// Amount is a human decimal string.
	Amount string
}

// CreateOrderOptions describes a resting order to sign.
type CreateOrderOptions struct {
	Give OrderLeg
	Want OrderLeg
	// ExpireMs is when the order stops being fillable, ms since epoch. The
	// contract rejects a fill past it.
	ExpireMs int64
	// Salt is optional - supply the previous one to reproduce an order
	// exactly on a retry. A fresh random salt is used when it is empty.
	Salt string
}

// GetOrderBook reads the resting order book from the first gateway that
// answers. Expired orders are already filtered out gateway-side.
//
// GET /book/orders first, then /orders when that answer is not a list (or
// no gateway gave one), as the reference does: on 2026-10-20 the one-segment
// /orders answered the ledger's LEVEL_NOT_FOUND without reaching the
// gateway's handler, and an older gateway has no /book/orders at all. Every
// method that reads the book - the advisory reserved guard included - reads
// it through here, so they all make the same two requests.
func (c *Client) GetOrderBook(ctx context.Context) ([]OrderBookEntry, error) {
	if raw, err := c.Transport.GetRaw(ctx, "/book/orders"); err == nil {
		if book, ok := orderBookFrom(raw); ok {
			return book, nil
		}
	}
	raw, err := c.Transport.GetRaw(ctx, "/orders")
	if err != nil {
		return nil, err
	}
	book, ok := orderBookFrom(raw)
	if !ok {
		return []OrderBookEntry{}, nil
	}
	return book, nil
}

// orderBookFrom reads a book answer: ok is false when it is not a JSON list.
// A row that does not decode as an order (a field of the wrong JSON type) is
// dropped rather than failing the whole book. This is a DELIBERATE deviation:
// the reference passes every row through untyped, and its readers skip the
// fields they cannot use. A typed Go entry cannot hold such a row, and a
// malformed row is not evidence of a reservation or a fillable order.
func orderBookFrom(raw []byte) ([]OrderBookEntry, bool) {
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return nil, false
	}
	book := make([]OrderBookEntry, 0, len(rows))
	for _, row := range rows {
		var entry OrderBookEntry
		if json.Unmarshal(row, &entry) == nil {
			book = append(book, entry)
		}
	}
	return book, true
}

// CreateOrder signs a resting order off-ledger. NO LEDGER TRANSACTION.
//
// The maker commits to giving `Give` for `Want` until the expiry, and a taker
// fills it later while the maker is offline. The returned order is a public
// artifact: post it to a matcher, and the contract - not the matcher -
// verifies it at settlement.
//
// v1 orders are FULL-RATE: a taker may fill part of one, but always at the
// maker's own signed rate.
func (c *Client) CreateOrder(ctx context.Context, opts CreateOrderOptions) (*SignedOrder, error) {
	if c.SwapContract == "" {
		return nil, &Error{Code: ErrValidation, Message: "CreateOrder needs the Varnir.Swap contract id. Pass Options.SwapContract"}
	}
	giveNetwork, giveToken, giveAmount, err := c.resolveAsset(ctx, opts.Give.Chain, opts.Give.Token, opts.Give.Amount)
	if err != nil {
		return nil, err
	}
	wantNetwork, wantToken, wantAmount, err := c.resolveAsset(ctx, opts.Want.Chain, opts.Want.Token, opts.Want.Amount)
	if err != nil {
		return nil, err
	}
	// A new order's give cannot exceed what is still AVAILABLE, or one of
	// this identity's own orders is left unfillable. Advisory - see
	// assertWithinAvailable.
	if err := c.assertWithinAvailable(ctx, giveNetwork, giveToken, giveAmount, "CreateOrder"); err != nil {
		return nil, err
	}

	salt := opts.Salt
	if salt == "" {
		salt, err = randomSalt()
		if err != nil {
			return nil, err
		}
	} else if !hexString.MatchString(salt) {
		return nil, &Error{Code: ErrValidation, Message: "CreateOrder: salt must be a hex string when supplied"}
	}

	order := Order{
		Maker:  c.Identity,
		Give:   AssetAmount{Network: giveNetwork, Token: giveToken, Amount: giveAmount},
		Want:   AssetAmount{Network: wantNetwork, Token: wantToken, Amount: wantAmount},
		Expire: opts.ExpireMs,
		Salt:   salt,
		// The BARE contract id, not a @1 reference: the contract compares it
		// against its own id.
		Domain: OrderDomain{Namespace: c.Namespace, Contract: c.SwapContract},
	}
	body := order.object()
	canonical, err := al.CanonicalJSON(body)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	sig, err := SignPayload(canonical, c.PrivateKey)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(canonical))
	return &SignedOrder{Order: order, Sig: sig, OrderHash: hex.EncodeToString(digest[:])}, nil
}

// randomSalt is 32 random bytes, hex. Random by design: it is the only thing
// distinguishing two identical orders.
func randomSalt() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", &Error{Code: ErrValidation, Message: fmt.Sprintf("could not generate a salt: %v", err)}
	}
	return hex.EncodeToString(buf), nil
}

// PostOrder publishes a signed order to EVERY gateway's matcher.
//
// Not the usual "first gateway that answers" - a resting order wants to reach
// them all, because whichever one ends up pairing it has to already hold it.
// One acceptance is enough; a matcher that is down simply does not count.
func (c *Client) PostOrder(ctx context.Context, signed *SignedOrder) error {
	body, err := al.CanonicalBytes(al.NewObject().
		Set("order", signed.Order.object()).
		Set("sig", signed.Sig).
		Set("orderHash", signed.OrderHash))
	if err != nil {
		return &Error{Code: ErrValidation, Message: err.Error()}
	}
	// Every gateway is asked; one accepting is enough. A gateway that
	// answers {status: "fail"} refused the order: its open-orders plan cap
	// (PLAN_LIMIT, with the refusal parsed) or its approval gate
	// (APPROVAL_REQUIRED, reported as TREASURY_GATED - see PlaceOrder). When
	// none accepted, a plan-limit refusal wins, then an approval one.
	var planLimit, gated *Error
	reasons := []string{}
	accepted, refused := false, false
	for _, node := range c.Transport.Nodes {
		raw, err := c.Transport.postTo(ctx, strings.TrimRight(node, "/")+"/order", body)
		if err != nil {
			reasons = append(reasons, err.Error())
			continue
		}
		var answer map[string]any
		if json.Unmarshal(raw, &answer) == nil && answer["status"] == "fail" {
			message, _ := answer["error"].(string)
			if refusal := ParsePlanLimit(answer); refusal != nil {
				if planLimit == nil {
					planLimit = &Error{Code: ErrPlanLimit, Message: refusal.Error, PlanLimit: refusal}
				}
			} else if answer["code"] == "APPROVAL_REQUIRED" {
				if message == "" {
					message = "Order needs approval"
				}
				if gated == nil {
					gated = &Error{Code: ErrTreasuryGated, Message: message}
				}
			}
			if message == "" {
				message = "order rejected"
			}
			refused = true
			reasons = append(reasons, message)
			continue
		}
		accepted = true
	}
	switch {
	case accepted:
		return nil
	case planLimit != nil:
		return planLimit
	case gated != nil:
		return gated
	case refused:
		return &Error{Code: ErrContractRejected, Message: "no gateway accepted the order: " + strings.Join(reasons, "; ")}
	}
	return &Error{
		Code:      ErrNodeUnreachable,
		Message:   fmt.Sprintf("no gateway accepted the order (tried %d): %s", len(c.Transport.Nodes), strings.Join(reasons, "; ")),
		Retryable: true,
	}
}

// PruneOrder asks every gateway to re-check one order's on-ledger marker now
// and drop it from its in-memory book if the ledger confirms it terminal.
//
// A propagation speed-up only, and safe by construction on the gateway side:
// it prunes nothing that is not already cancelled or fully filled ON-LEDGER.
// Each gateway's own periodic sweep is the backstop, so a failure here costs
// latency and nothing else.
func (c *Client) PruneOrder(ctx context.Context, orderHash string) error {
	body, err := al.CanonicalBytes(al.NewObject().Set("orderHash", orderHash))
	if err != nil {
		return &Error{Code: ErrValidation, Message: err.Error()}
	}
	return c.Transport.PostAll(ctx, "/order/prune", body)
}

// FillOptions narrows a fill.
type FillOptions struct {
	// FillAmount takes only part of the order - a portion of its WANT leg, in
	// smallest units. Empty fills the whole order. The maker's give is
	// pro-rata at the order's own signed rate, and must divide evenly.
	FillAmount string
	// MinReceive is this taker's floor: the least of the order's GIVE asset
	// it will accept, in smallest units. A fill always settles at the maker's
	// signed rate, so this only ever rejects a fill; it never improves one.
	MinReceive string
}

// FillOrder takes a maker's resting order. THIS client is the taker.
//
// One ledger transaction settles both legs or neither. A maker cannot fill
// its own order - the contract rejects that self-trade, and so does this,
// before building anything.
func (c *Client) FillOrder(ctx context.Context, signed *SignedOrder, opts FillOptions) (string, error) {
	contract, err := c.requireContract("FillOrder", c.SwapContract, "SwapContract")
	if err != nil {
		return "", err
	}
	if signed.Order.Maker == c.Identity {
		return "", &Error{
			Code:    ErrValidation,
			Message: "you cannot fill your own order (maker and taker are the same identity)",
		}
	}

	want, give := signed.Order.Want, signed.Order.Give
	fillWant := opts.FillAmount
	if fillWant == "" {
		fillWant = want.Amount
	}
	fill, err := requireRawAmount(fillWant, "fillAmount")
	if err != nil {
		return "", err
	}
	wantTotal, err := requireRawAmount(want.Amount, "the order's want amount")
	if err != nil {
		return "", err
	}
	giveTotal, err := requireRawAmount(give.Amount, "the order's give amount")
	if err != nil {
		return "", err
	}
	if fill.Cmp(wantTotal) > 0 {
		return "", &Error{
			Code:    ErrValidation,
			Message: fmt.Sprintf("fillAmount %s exceeds the order's want of %s", fillWant, want.Amount),
		}
	}
	// give x fill must divide by want exactly, or the fill would leave
	// fractional-unit dust. The contract refuses it too; this fails fast.
	product := new(big.Int).Mul(giveTotal, fill)
	if new(big.Int).Mod(product, wantTotal).Sign() != 0 {
		return "", &Error{
			Code: ErrValidation,
			Message: fmt.Sprintf(
				"a partial fill of %s does not divide the order evenly (give %s / want %s) - it would leave "+
					"fractional-unit dust. Pick a fill amount where give x fill is divisible by want",
				fillWant, give.Amount, want.Amount),
		}
	}
	if opts.MinReceive != "" {
		if _, err := requireRawAmount(opts.MinReceive, "minReceive"); err != nil {
			return "", err
		}
	}

	tx := FillTx(FillArgs{
		Taker: c.Identity, Order: *signed, Amount: fill.String(), MinReceive: opts.MinReceive,
		Contract: contract, Namespace: c.Namespace, Expire: c.expire(),
	})
	return c.submit(ctx, tx, c.Identity)
}

// MatchOrders settles two resting orders against each other, with THIS client
// as the neutral submitter.
//
// Neither party is live. Funds move only by the two verified order
// signatures; this client authorises the submission and no fund movement at
// all, which is what keeps a matcher from moving funds.
//
// v1 is FULL-FILL only: the two orders must be exact counterparts. The checks
// here fail fast; Varnir.Swap remains authoritative.
func (c *Client) MatchOrders(ctx context.Context, a, b *SignedOrder) (string, error) {
	contract, err := c.requireContract("MatchOrders", c.SwapContract, "SwapContract")
	if err != nil {
		return "", err
	}
	if a.Order.Maker == b.Order.Maker {
		return "", &Error{Code: ErrValidation, Message: "cannot match two orders from the same identity (self-trade)"}
	}
	sameAsset := func(x, y AssetAmount) bool { return x.Network == y.Network && x.Token == y.Token }
	if !sameAsset(a.Order.Give, b.Order.Want) || !sameAsset(a.Order.Want, b.Order.Give) {
		return "", &Error{
			Code:    ErrValidation,
			Message: "orders do not match: a.give/b.want and a.want/b.give must be the same assets",
		}
	}
	aWant, err := requireRawAmount(a.Order.Want.Amount, "a.want")
	if err != nil {
		return "", err
	}
	aGive, err := requireRawAmount(a.Order.Give.Amount, "a.give")
	if err != nil {
		return "", err
	}
	bWant, err := requireRawAmount(b.Order.Want.Amount, "b.want")
	if err != nil {
		return "", err
	}
	bGive, err := requireRawAmount(b.Order.Give.Amount, "b.give")
	if err != nil {
		return "", err
	}
	// Cross-multiplied, so the rates are compared exactly rather than through
	// a division that would round.
	if new(big.Int).Mul(aWant, bWant).Cmp(new(big.Int).Mul(aGive, bGive)) != 0 {
		return "", &Error{Code: ErrValidation, Message: "orders do not match: different price (only same-rate orders match)"}
	}

	tx := MatchTx(MatchArgs{
		Submitter: c.Identity, A: *a, B: *b,
		Contract: contract, Namespace: c.Namespace, Expire: c.expire(),
	})
	return c.submit(ctx, tx, c.Identity)
}

// CancelOrder consumes one of this identity's own resting orders - an
// instant, provable cancel independent of the order's expiry.
//
// Safe after a fill: the contract leaves a completed fill's marker untouched.
func (c *Client) CancelOrder(ctx context.Context, orderHash string) (string, error) {
	contract, err := c.requireContract("CancelOrder", c.SwapContract, "SwapContract")
	if err != nil {
		return "", err
	}
	tx := CancelTx(c.Identity, orderHash, contract, c.Namespace, c.expire())
	umid, err := c.submit(ctx, tx, c.Identity)
	if err != nil {
		return "", err
	}
	// Best-effort fan-out. The cancel has already committed the terminal
	// marker on-ledger, so the order can never be filled from here on - this
	// only tells each gateway to drop it from memory NOW rather than at its
	// next sweep. A failure does not un-cancel anything.
	_ = c.PruneOrder(ctx, orderHash)
	return umid, nil
}

// SwapSide is one leg of a swap, as a caller supplies it.
type SwapSide struct {
	// Identity is the party giving this asset.
	Identity string
	Chain    string
	Token    string
	Amount   string
}

// SwapTx is an atomic two-leg swap, mid-signature.
//
// Both parties are inputs, so both must sign before it can be submitted -
// which is exactly why it settles both legs or neither.
type SwapTx struct {
	// Tx is the transaction body. Signed as-is; do not rebuild it between
	// signatures, because the second party would be signing different bytes.
	Tx *al.Object
	// Sigs accumulates one signature per party, keyed by stream id.
	Sigs *al.Object
}

// BuildSwap builds an UNSIGNED atomic swap. The maker gives one leg, the
// taker the other.
//
// Flow: maker.BuildSwap -> maker.SignSwap -> taker.SignSwap -> SubmitSwap.
// Either party may build or submit.
//
// Because the assets never leave L2, the two legs can be on DIFFERENT chains:
// Tron USDT one way and Sepolia ETH the other is the same operation twice,
// not a bridge.
func (c *Client) BuildSwap(ctx context.Context, maker, taker SwapSide) (*SwapTx, error) {
	contract, err := c.requireContract("BuildSwap", c.SwapContract, "SwapContract")
	if err != nil {
		return nil, err
	}
	if maker.Identity == "" || taker.Identity == "" {
		return nil, &Error{Code: ErrValidation, Message: "a swap needs both a maker and a taker identity"}
	}
	if maker.Identity == taker.Identity {
		return nil, &Error{Code: ErrValidation, Message: "a swap needs two different identities (maker and taker cannot be the same)"}
	}
	makerLeg, err := c.resolveSwapSide(ctx, maker)
	if err != nil {
		return nil, err
	}
	takerLeg, err := c.resolveSwapSide(ctx, taker)
	if err != nil {
		return nil, err
	}
	// Only when the maker is THIS identity: reserved is computed for this
	// identity's own resting orders, so a taker building the swap has no
	// business gating the maker's leg.
	if makerLeg.Identity == c.Identity {
		if err := c.assertWithinAvailable(ctx, makerLeg.Network, makerLeg.Token, makerLeg.Amount, "BuildSwap"); err != nil {
			return nil, err
		}
	}

	return &SwapTx{
		Tx: SwapTxBody(SwapArgs{
			Maker: makerLeg, Taker: takerLeg,
			Contract: contract, Namespace: c.Namespace, Expire: c.expire(),
		}),
		Sigs: al.NewObject(),
	}, nil
}

func (c *Client) resolveSwapSide(ctx context.Context, side SwapSide) (SwapLeg, error) {
	network, token, amount, err := c.resolveAsset(ctx, side.Chain, side.Token, side.Amount)
	if err != nil {
		return SwapLeg{}, err
	}
	return SwapLeg{Identity: side.Identity, Network: network, Token: token, Amount: amount}, nil
}

// SignSwap adds THIS client's signature to a swap. Each party signs on their
// own client, and the transaction is carried between them.
func (c *Client) SignSwap(tx *SwapTx) error {
	if tx == nil || tx.Tx == nil {
		return &Error{Code: ErrValidation, Message: "SignSwap needs a swap built by BuildSwap"}
	}
	if tx.Sigs == nil {
		tx.Sigs = al.NewObject()
	}
	signature, err := c.sign(tx.Tx)
	if err != nil {
		return err
	}
	tx.Sigs.Set(c.Identity, signature)
	return nil
}

// SubmitSwap submits a swap both parties have signed.
//
// REFUSES AN UNSIGNED SWAP rather than sending it. An unsigned submit puts an
// empty `$sigs` on the wire - a well-formed transaction that authorises
// nothing - and the ledger's refusal says nothing about the missing
// signature. Forgetting SignSwap is the easy mistake here, so it is caught
// before the request. Note that BOTH parties must have signed: this can only
// see that at least one did.
func (c *Client) SubmitSwap(ctx context.Context, tx *SwapTx) (string, error) {
	if tx == nil || tx.Tx == nil {
		return "", &Error{Code: ErrValidation, Message: "SubmitSwap needs a swap built by BuildSwap"}
	}
	if tx.Sigs == nil || tx.Sigs.Len() == 0 {
		return "", &Error{
			Code: ErrValidation,
			Message: "refusing to submit a swap with no signatures - call SignSwap on both parties' clients first. " +
				"Submitting it would send an empty $sigs, which authorises nothing",
		}
	}
	return c.Transport.Submit(ctx, EnvelopeSigned(tx.Tx, tx.Sigs))
}

// MarketOrderOptions describes a market order: spend this, get that, now.
type MarketOrderOptions struct {
	// Give is what this taker spends.
	Give OrderLeg
	// WantNetwork is the chain alias or ledger code of the asset wanted.
	WantNetwork string
	// WantToken is its L1 contract address, or empty for the native asset.
	WantToken string
	// MaxSlippageBps is the taker's tolerance in basis points. Nil uses
	// DefaultMarketSlippageBps; a pointer rather than an int because 0 - no
	// slippage at all - is a legitimate value a zero default would swallow.
	MaxSlippageBps *int
}

// MarketFill is one fill a market order made.
type MarketFill struct {
	UMID      string
	OrderHash string
}

// MarketOrderResult is what a market order actually traded.
type MarketOrderResult struct {
	// Fills holds 0 or 1 entries: v1 fills at most one resting order per
	// call.
	Fills []MarketFill
	// SpentGive is raw smallest units of the give asset actually spent.
	SpentGive string
	// ReceivedWant is raw smallest units received, at the filled order's own
	// exact rate.
	ReceivedWant string
	// UnfilledGive is what was left unspent because the chosen order was
	// smaller than the requested spend.
	UnfilledGive string
}

// MarketOrder reads the book and fills the best crossing order.
//
// It THROWS when nothing crosses, rather than returning an empty result: a
// market order that traded nothing is a failure to execute, and reporting it
// as a zero-amount success is how a caller ends up believing it holds an
// asset it never bought.
func (c *Client) MarketOrder(ctx context.Context, opts MarketOrderOptions) (*MarketOrderResult, error) {
	if c.SwapContract == "" {
		return nil, &Error{Code: ErrValidation, Message: "MarketOrder needs the Varnir.Swap contract id. Pass Options.SwapContract"}
	}
	bps := DefaultMarketSlippageBps
	if opts.MaxSlippageBps != nil {
		bps = *opts.MaxSlippageBps
	}
	if bps < 0 || bps >= bpsDenominator {
		return nil, &Error{Code: ErrValidation, Message: "MaxSlippageBps must be in [0, 10000) (basis points, 10000 = 100%)"}
	}

	giveNetwork, giveToken, giveAmount, err := c.resolveAsset(ctx, opts.Give.Chain, opts.Give.Token, opts.Give.Amount)
	if err != nil {
		return nil, err
	}
	wantNetwork := ToLedgerCode(opts.WantNetwork)
	wantToken := "#native"
	if opts.WantToken != "" {
		wantToken = NormaliseTokenAddress(opts.WantToken)
	}
	budget, err := requireRawAmount(giveAmount, "the give amount")
	if err != nil {
		return nil, err
	}

	book, err := c.GetOrderBook(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	candidates := []OrderBookEntry{}
	for _, entry := range book {
		if entry.Order.Maker == c.Identity || // no self-trade, mirrors FillOrder
			entry.Order.Expire <= now || // defensive: the gateway is expected to have filtered these
			entry.Order.Want.Network != giveNetwork ||
			entry.Order.Want.Token != giveToken ||
			entry.Order.Give.Network != wantNetwork ||
			entry.Order.Give.Token != wantToken {
			continue
		}
		candidates = append(candidates, entry)
	}
	if len(candidates) == 0 {
		return nil, &Error{
			Code: ErrNotFound,
			Message: fmt.Sprintf("no crossing liquidity available: no resting order gives %s/%s for %s/%s",
				wantNetwork, wantToken, giveNetwork, giveToken),
		}
	}
	// Best price for the taker first - most give per want - compared
	// cross-multiplied so no division rounds the ranking. Ties break by
	// earliest received (price-time priority).
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		cross := new(big.Int).Sub(
			new(big.Int).Mul(mustBig(a.Order.Give.Amount), mustBig(b.Order.Want.Amount)),
			new(big.Int).Mul(mustBig(b.Order.Give.Amount), mustBig(a.Order.Want.Amount)),
		)
		if cross.Sign() != 0 {
			return cross.Sign() > 0
		}
		return a.ReceivedAt < b.ReceivedAt
	})

	sawUnsigned := false
	sawRaced := false
	for _, candidate := range candidates {
		if candidate.Sig == "" {
			sawUnsigned = true
			continue
		}
		orderGive, orderWant := mustBig(candidate.Order.Give.Amount), mustBig(candidate.Order.Want.Amount)
		if orderWant.Sign() <= 0 {
			continue
		}
		// The smallest want increment that divides the order evenly - fill in
		// multiples of it and no dust can be created.
		step := new(big.Int).Div(orderWant, new(big.Int).GCD(nil, nil, orderGive, orderWant))
		cappedWant := orderWant
		if budget.Cmp(orderWant) < 0 {
			cappedWant = budget
		}
		fillWant := new(big.Int).Mul(new(big.Int).Div(cappedWant, step), step)
		if fillWant.Sign() <= 0 {
			continue // too little budget to fill this one without dust
		}
		fillGive := new(big.Int).Div(new(big.Int).Mul(orderGive, fillWant), orderWant)
		minReceive := new(big.Int).Div(
			new(big.Int).Mul(fillGive, big.NewInt(int64(bpsDenominator-bps))),
			big.NewInt(bpsDenominator),
		)

		signed := &SignedOrder{Order: candidate.Order, Sig: candidate.Sig, OrderHash: candidate.Hash}
		umid, err := c.FillOrder(ctx, signed, FillOptions{FillAmount: fillWant.String(), MinReceive: minReceive.String()})
		if err != nil {
			// The chosen order was consumed between our book read and this
			// fill - the book can lag the on-ledger marker, and a live
			// matcher may settle a resting maker before us. Skip to the next
			// best crossing maker. Any OTHER error is real.
			if ve, ok := err.(*Error); ok && ve.Code == ErrAlreadySettled {
				sawRaced = true
				continue
			}
			return nil, err
		}
		return &MarketOrderResult{
			Fills:        []MarketFill{{UMID: umid, OrderHash: candidate.Hash}},
			SpentGive:    fillWant.String(),
			ReceivedWant: fillGive.String(),
			UnfilledGive: new(big.Int).Sub(budget, fillWant).String(),
		}, nil
	}

	switch {
	case sawRaced:
		return nil, &Error{
			Code: ErrAlreadySettled,
			Message: fmt.Sprintf(
				"crossing liquidity for %s/%s existed, but every fillable order was consumed before this market "+
					"order could take it - the book raced us. Retry against the refreshed book", wantNetwork, wantToken),
		}
	case sawUnsigned:
		return nil, &Error{
			Code: ErrNotFound,
			Message: fmt.Sprintf(
				"crossing liquidity exists for %s/%s, but the gateway's book carried no maker signature for any "+
					"of it, so it cannot be filled directly", wantNetwork, wantToken),
		}
	}
	return nil, &Error{
		Code: ErrValidation,
		Message: fmt.Sprintf(
			"crossing orders exist for %s/%s, but none can accept a fill of %s without leaving fractional-unit dust",
			wantNetwork, wantToken, giveAmount),
	}
}

// assertWithinAvailable is the ADVISORY phantom-order guard.
//
// It refuses a debit only when it can POSITIVELY prove it would strand one of
// this identity's own open resting orders - amount > total - reserved.
//
// Deliberately conservative in both directions. Fund safety is the contract's
// job and it re-checks at fill, so any failure reading the book leaves the
// operation to PROCEED: a flaky gateway must not block a send. And the total
// balance is only read when something actually IS reserved, so a caller with
// no open orders makes exactly the requests it made before this existed.
//
// An APPROVED order's give is already out of the balance, in its hold
// (orderHold), so it reserves nothing more: when the stream names approved
// orders, the book is re-read without them - the reference's second
// reservedByPartition call.
func (c *Client) assertWithinAvailable(ctx context.Context, network, tokenKey, amountRaw, action string) error {
	key := network + ":" + tokenKey
	reservedMap, err := c.reservedByPartition(ctx, nil)
	if err != nil {
		return nil // best-effort: see above
	}
	reserved := reservedMap[key]
	if reserved == nil || reserved.Sign() <= 0 {
		return nil
	}

	stream, err := c.GetIdentityStream(ctx)
	if err != nil {
		return nil
	}
	total := partitionBalance(stream, network, tokenKey)
	if held := heldOrderHashes(stream); len(held) > 0 {
		reservedMap, err := c.reservedByPartition(ctx, held)
		if err != nil {
			return nil
		}
		reserved = reservedMap[key]
		if reserved == nil || reserved.Sign() <= 0 {
			return nil
		}
	}
	available := new(big.Int).Sub(total, reserved)
	if available.Sign() < 0 {
		available = big.NewInt(0)
	}
	amount, ok := new(big.Int).SetString(amountRaw, 10)
	if !ok || amount.Cmp(available) <= 0 {
		return nil
	}
	return &Error{
		Code: ErrInsufficientBalance,
		Message: fmt.Sprintf(
			"%s: amount %s exceeds the available balance of %s on %s/%s. Your total is %s, but %s is committed "+
				"to your own open resting orders, which would be left unfillable. Cancel an order or reduce the "+
				"amount. (Advisory: Varnir.Swap still guarantees fund safety regardless.)",
			action, amountRaw, available, network, tokenKey, total, reserved),
	}
}

// partitionBalance digs this identity's raw balance for one partition out of
// its stream document. 0 when absent, which is the honest reading: the
// contract only writes a partition once something lands in it.
func partitionBalance(stream map[string]any, network, tokenKey string) *big.Int {
	zero := big.NewInt(0)
	layer2, ok := stream["layer2"].(map[string]any)
	if !ok {
		return zero
	}
	networks, ok := layer2[network].(map[string]any)
	if !ok {
		return zero
	}
	partition, ok := networks[tokenKey].(map[string]any)
	if !ok {
		return zero
	}
	raw, ok := partition["balance"].(string)
	if !ok {
		return zero
	}
	value, ok := new(big.Int).SetString(raw, 10)
	if !ok {
		return zero
	}
	return value
}

// requireRawAmount parses a smallest-unit amount, refusing anything that is
// not a positive decimal integer.
func requireRawAmount(value, what string) (*big.Int, error) {
	if !decimalInteger.MatchString(value) {
		return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("%s must be a decimal integer string in smallest units, got %q", what, value)}
	}
	parsed, _ := new(big.Int).SetString(value, 10)
	if parsed.Sign() <= 0 {
		return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("%s must be greater than 0", what)}
	}
	return parsed, nil
}

// mustBig parses an amount already known to be a decimal integer, treating
// anything else as 0 - used only on rows the caller has already filtered.
func mustBig(value string) *big.Int {
	parsed, ok := new(big.Int).SetString(value, 10)
	if !ok {
		return big.NewInt(0)
	}
	return parsed
}
