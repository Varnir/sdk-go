package varnir

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"

	al "github.com/activeledger/SDK-Golang/v2"
)

// pregenClaim is a pool gateway's answer to a claim. It signals "nothing
// here" with an error field on a 200, not with a status code.
type pregenClaim struct {
	ID        string `json:"id"`
	Address   string `json:"address"`
	KeyMethod string `json:"key_method"`
	Error     string `json:"error"`
	// Code is "plan_limit" when the account is already past its wallet cap.
	Code string `json:"code"`
}

// Wallet is one L1 address assigned to this identity.
//
// The user does NOT hold its key. A Varnir wallet is an address deposits
// arrive at; the balance lives on L2, and which wallet signs a withdrawal is
// the gateway's choice at signing time.
type Wallet struct {
	// ID is the wallet's own ledger stream id - what an invoice names.
	ID string
	// Address is the L1 address people actually pay into.
	Address string
	// Chain is the alias ("niles", "sep", "tbnb").
	Chain string
	// Symbol is the chain's native ticker, for display.
	Symbol string
	// KeyMethod is "standard" or "mpc-tss".
	KeyMethod string
}

// WalletL1Balance is what one wallet's own L1 address actually holds.
type WalletL1Balance struct {
	Wallet Wallet
	// Raw is smallest units, or empty when NO PROVIDER COULD ANSWER. Empty is
	// "we do not know", which is not the same as "empty" and must not be
	// rendered as zero.
	Raw string
	// Amount is the human decimal form of Raw, or empty when Raw is.
	Amount string
}

// ListWallets reads every wallet currently assigned to this identity.
//
// An unsigned API read - see api_transport.go on why it sends no headers.
func (c *Client) ListWallets(ctx context.Context) ([]Wallet, error) {
	rows := []struct {
		ID        string `json:"id"`
		Network   string `json:"network"`
		Symbol    string `json:"symbol"`
		Address   string `json:"address"`
		KeyMethod string `json:"key_method"`
	}{}
	raw, err := c.Transport.GetRaw(ctx, "/users/"+EncodePathSegment(c.Identity)+"/wallets")
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}

	wallets := []Wallet{}
	for _, row := range rows {
		cfg, ok := ChainConfig(row.Network)
		if !ok {
			// A chain this SDK build does not know about - added to the pool
			// before a release caught up. Dropping it is right: nothing here
			// could act on one anyway, and guessing its decimals would be
			// worse than not listing it.
			continue
		}
		wallets = append(wallets, Wallet{
			ID: row.ID, Address: row.Address, Chain: cfg.Alias,
			Symbol: cfg.NativeSymbol, KeyMethod: row.KeyMethod,
		})
	}
	return wallets, nil
}

// GetWallet returns this identity's wallet on a chain, claiming and assigning
// a fresh one if it has none. The usual entry point: calling it repeatedly is
// safe and cheap.
func (c *Client) GetWallet(ctx context.Context, chain string) (*Wallet, error) {
	cfg, ok := ChainConfig(chain)
	if !ok {
		return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("unknown chain %q", chain)}
	}
	wallets, err := c.ListWallets(ctx)
	if err != nil {
		return nil, err
	}
	for i := range wallets {
		if wallets[i].Chain == cfg.Alias {
			return &wallets[i], nil
		}
	}
	return c.CreateWallet(ctx, chain, "")
}

// CreateWallet claims a pregenerated L1 wallet from the pool and assigns it
// to this identity on-chain.
//
// TWO STEPS, and only the first is in the recorded vectors: the recorder's
// claim came back empty, so the write that follows was never issued and
// `requests.json` pins the GET alone. The AssignOwner transaction below is
// transcribed from the reference - see AssignOwnerTx.
//
// The gateway only says which wallet is currently free; it never signs the
// assignment. Ownership is established by this identity's own signature, so
// nothing server-side decides who owns what, and AssignOwner's vote() rejects
// an already-owned wallet - which makes a race against another caller surface
// as an error to retry rather than needing a reservation layer. That refusal
// ("Key already assigned") is retried with a fresh claim - see claimAndAssign.
//
// EVERY GATEWAY IS ASKED, not just the first that answers. Each serves from
// its own watchlist, those drift apart in practice, and a gateway with
// nothing left replies 200 with an error body - so the usual failover never
// triggers and the claim fails with wallets sitting on the gateway next door.
func (c *Client) CreateWallet(ctx context.Context, chain, keyMethod string) (*Wallet, error) {
	if _, ok := ChainConfig(chain); !ok {
		return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("unknown chain %q", chain)}
	}
	wallets, err := c.claimAndAssign(ctx, []walletSpec{{Chain: chain, KeyMethod: keyMethod}})
	if err != nil {
		return nil, err
	}
	// No wait-for-index here, unlike the reference. Varnir's wallet index is
	// fed asynchronously, so an invoice raised against this wallet within a
	// few seconds can still be refused - poll ListWallets if that matters.
	return &wallets[0], nil
}

// walletSpec is one wallet for claimAndAssign to claim: its chain and key
// method ("" means "standard").
type walletSpec struct {
	Chain     string
	KeyMethod string
}

// assignAttempts is how many times claimAndAssign sends AssignOwner when the
// contract keeps answering "Key already assigned".
const assignAttempts = 3

// keyAlreadyAssigned is the contract's refusal when a claimed wallet was
// taken by another caller between the claim and the AssignOwner.
var keyAlreadyAssigned = regexp.MustCompile(`(?i)key already assigned`)

// claimAndAssign claims one pool wallet per spec and assigns them all to this
// identity in ONE AssignOwner transaction (the contract assigns every $o
// stream), so several wallets cost one ledger round and lock this identity
// once rather than once per wallet. The wallets come back in spec order.
//
// Read-after-write tolerates lag: a gateway marks a pool wallet assigned only
// when the AssignOwner event reaches it, so a claim can pick one another
// caller just took. The contract refuses the whole transaction ("Key already
// assigned"); nothing is assigned twice. The gateway leases a wallet it hands
// out, so claiming again gets a different one: that refusal is retried with
// fresh claims for every wallet, up to assignAttempts sends in all. Any other
// error, or the last refusal, is returned.
func (c *Client) claimAndAssign(ctx context.Context, specs []walletSpec) ([]Wallet, error) {
	contract, err := c.requireContract("CreateWallet", c.AssignOwnerContract, "AssignOwnerContract")
	if err != nil {
		return nil, err
	}
	configs := make([]Chain, len(specs))
	methods := make([]string, len(specs))
	for i, spec := range specs {
		cfg, ok := ChainConfig(spec.Chain)
		if !ok {
			return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("unknown chain %q", spec.Chain)}
		}
		configs[i] = cfg
		methods[i] = spec.KeyMethod
		if methods[i] == "" {
			methods[i] = "standard"
		}
	}

	for attempt := 1; ; attempt++ {
		claims := make([]pregenClaim, len(specs))
		streams := make([]string, len(specs))
		for i := range specs {
			claim, err := c.claimFromAnyGateway(ctx, configs[i], methods[i])
			if err != nil {
				return nil, err
			}
			claims[i] = claim
			streams[i] = claim.ID
		}

		// The owner is an INPUT, not an output - see assignOwnerTx. The
		// envelope's signature is keyed by the STREAM ID being signed for
		// (this identity), not by the $i object key "owner", and $expire is
		// stamped into the body BEFORE it is signed.
		tx := assignOwnerTx(c.Identity, streams, contract, c.Namespace, c.expire())
		if _, err := c.submit(ctx, tx, c.Identity); err != nil {
			if attempt < assignAttempts && keyAlreadyAssigned.MatchString(err.Error()) {
				continue
			}
			return nil, err
		}

		wallets := make([]Wallet, len(specs))
		for i, claim := range claims {
			method := claim.KeyMethod
			if method == "" {
				method = methods[i]
			}
			wallets[i] = Wallet{ID: claim.ID, Address: claim.Address, Chain: configs[i].Alias,
				Symbol: configs[i].NativeSymbol, KeyMethod: method}
		}
		return wallets, nil
	}
}

// claimFromAnyGateway claims one pregenerated wallet, asking EVERY gateway
// rather than only the first that answers - see CreateWallet.
func (c *Client) claimFromAnyGateway(ctx context.Context, cfg Chain, keyMethod string) (pregenClaim, error) {
	path := "/pregen-pool/claim/" + EncodePathSegment(cfg.Alias) +
		"/" + EncodePathSegment(cfg.PoolSymbol) +
		"/" + EncodePathSegment(keyMethod) +
		// ?identity= lets the gateway refuse an account already past its wallet cap.
		"?identity=" + url.QueryEscape(c.Identity)

	lastAnswer := "none"
	for _, node := range c.Transport.Nodes {
		raw, err := c.Transport.getFrom(ctx, node, path)
		if err != nil {
			lastAnswer = err.Error()
			continue
		}
		var answer pregenClaim
		if err := json.Unmarshal(raw, &answer); err != nil {
			lastAnswer = err.Error()
			continue
		}
		if answer.Code == "plan_limit" {
			// The account's refusal, not this gateway's: every gateway would say the same.
			return pregenClaim{}, &Error{Code: ErrPlanLimit, Message: answer.Error}
		}
		if answer.Error != "" {
			// A 200 carrying an error is this route's way of saying "not
			// here" - node-local, so the next gateway is worth asking.
			lastAnswer = answer.Error
			continue
		}
		if answer.ID != "" && answer.Address != "" {
			return answer, nil
		}
		lastAnswer = node + " returned no wallet"
	}
	return pregenClaim{}, &Error{
		Code: ErrNotFound,
		Message: fmt.Sprintf("no %s wallet could be claimed from any of the %d gateways. Last answer: %s",
			cfg.Alias, len(c.Transport.Nodes), lastAnswer),
	}
}

// GetWalletL1Balances reads what each of this identity's wallets on a chain
// actually holds ON L1.
//
// Not the same number as GetBalances, and the difference matters: that is the
// identity's pooled L2 book-keeping, summed across all its wallets. This is
// per-address, live from the chain. The pool can say 100 while no single
// wallet holds more than 20; the gateway consolidates pool wallets itself.
func (c *Client) GetWalletL1Balances(ctx context.Context, chain string) ([]WalletL1Balance, error) {
	cfg, ok := ChainConfig(chain)
	if !ok {
		return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("unknown chain %q", chain)}
	}
	wallets, err := c.ListWallets(ctx)
	if err != nil {
		return nil, err
	}
	mine := []Wallet{}
	addresses := []al.Value{}
	for _, w := range wallets {
		if w.Chain == cfg.Alias {
			mine = append(mine, w)
			addresses = append(addresses, w.Address)
		}
	}
	if len(mine) == 0 {
		return []WalletL1Balance{}, nil
	}

	body, err := al.CanonicalBytes(al.NewObject().
		Set("network", cfg.Alias).
		Set("addresses", addresses))
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	var response struct {
		Status   string            `json:"status"`
		Balances map[string]string `json:"balances"`
		Error    string            `json:"error"`
	}
	if err := c.Transport.PostJSON(ctx, "/l1-native-balance", body, &response); err != nil {
		return nil, err
	}
	if response.Status != "ok" {
		message := response.Error
		if message == "" {
			message = "reading L1 wallet balances failed"
		}
		return nil, &Error{Code: ErrNodeUnreachable, Message: message, Retryable: true}
	}

	out := make([]WalletL1Balance, 0, len(mine))
	for _, w := range mine {
		balance := WalletL1Balance{Wallet: w}
		if raw, ok := response.Balances[w.Address]; ok {
			balance.Raw = raw
			if human, err := FromRaw(raw, cfg.NativeDecimals); err == nil {
				balance.Amount = human
			}
		}
		out = append(out, balance)
	}
	return out, nil
}
