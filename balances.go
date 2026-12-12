package varnir

import (
	"context"
	"encoding/json"
	"math/big"
	"strings"
)

// Balance is one L2 balance of this identity, per partition (network and
// token), as GetBalances derives it.
type Balance struct {
	// Chain is the alias ("niles", "sep"), or nil for a network this SDK's
	// chain table does not know.
	Chain *string `json:"chain"`
	// Token is the partition key: nil for the native asset, else the token's
	// contract address (or a legacy symbol key such as "USDT").
	Token *string `json:"token"`
	// Symbol is for display: the native symbol, the registry's symbol, or
	// the key itself when nothing better is known.
	Symbol string `json:"symbol"`
	// Raw is the exact balance in smallest units.
	Raw string `json:"raw"`
	// Amount and Decimals are nil when the scale is unknown (a token the
	// registry does not list, or the registry could not be read).
	Amount   *string `json:"amount"`
	Decimals *int    `json:"decimals"`
	// Reserved is what this identity's own open resting orders commit from
	// this partition; Available is Raw minus that (never below 0).
	Reserved  string `json:"reserved"`
	Available string `json:"available"`
	// ReservedKnown is false when the order book could not be read (Reserved
	// is then 0 and Available is Raw - neither is a promise).
	ReservedKnown bool `json:"reservedKnown"`
	// Held is what this identity's approved orders hold, already out of Raw.
	Held string `json:"held"`
}

// legacySymbolDecimals is the reference's LEGACY_SYMBOL_DECIMALS: balances
// keyed by a symbol rather than a contract address, from before the
// registry.
var legacySymbolDecimals = map[string]struct {
	symbol   string
	decimals int
}{
	"USDT":   {"USDT", 6},
	"TETHER": {"USDT", 6},
}

// GetBalances derives this identity's L2 balances from its own ledger
// stream - the running totals Varnir.Deposit maintains, summed across every
// wallet that fed them - one entry per partition, in the order the stream
// lists them, plus any partition only an approved order holds.
//
// Three reads, as the reference makes them: the identity stream, the token
// registry (for scale and symbol; its failure leaves the scale unknown, not
// the balance), and the order book (for Reserved; its failure leaves
// ReservedKnown false). L2, not L1: an L1 transfer the ledger never saw is
// not reflected here.
func (c *Client) GetBalances(ctx context.Context) ([]Balance, error) {
	raw, err := c.Transport.GetChecked(ctx, "/console/stream/"+EncodePathSegment(c.Identity))
	if err != nil {
		return nil, err
	}
	var stream map[string]any
	_ = json.Unmarshal(raw, &stream)

	registry, err := c.ListTokens(ctx)
	if err != nil {
		registry = nil
	}
	reserved, reservedErr := c.reservedByPartition(ctx, heldOrderHashes(stream))
	held, heldOrder := heldByPartition(stream, raw)

	// Every partition with a balance, in the stream's order, then any that is
	// only held - after its network's own, or under a network of its own at
	// the end, as the reference adds it to its partitions object.
	type partition struct{ network, token string }
	var networks []string
	tokens := map[string][]string{}
	present := map[string]bool{}
	add := func(network, token string) {
		if _, ok := tokens[network]; !ok {
			networks = append(networks, network)
			tokens[network] = []string{}
		}
		if !present[network+":"+token] {
			present[network+":"+token] = true
			tokens[network] = append(tokens[network], token)
		}
	}
	layer2, _ := stream["layer2"].(map[string]any)
	for _, network := range objectKeys(raw, "layer2") {
		if _, ok := tokens[network]; !ok {
			networks = append(networks, network)
			tokens[network] = []string{}
		}
		if _, ok := layer2[network].(map[string]any); !ok {
			continue
		}
		for _, token := range objectKeys(raw, "layer2", network) {
			add(network, token)
		}
	}
	for _, key := range heldOrder {
		sep := strings.Index(key, ":")
		add(key[:sep], key[sep+1:])
	}
	partitions := []partition{}
	for _, network := range networks {
		for _, token := range tokens[network] {
			partitions = append(partitions, partition{network, token})
		}
	}

	balances := make([]Balance, 0, len(partitions))
	for _, p := range partitions {
		rawBalance := "0"
		if data, ok := layer2[p.network].(map[string]any); ok {
			if entry, ok := data[p.token].(map[string]any); ok {
				if s, ok := entry["balance"].(string); ok {
					rawBalance = s
				}
			}
		}
		key := p.network + ":" + p.token
		b := Balance{Raw: rawBalance, Held: "0", Reserved: "0", Available: rawBalance}
		if h, ok := held[key]; ok {
			b.Held = h.String()
		}
		reservedRaw := new(big.Int)
		if r, ok := reserved[key]; ok && reservedErr == nil {
			reservedRaw = r
		}
		if rawBig, ok := safeBigInt(rawBalance); ok {
			available := new(big.Int)
			if rawBig.Cmp(reservedRaw) > 0 {
				available.Sub(rawBig, reservedRaw)
			}
			b.Reserved = reservedRaw.String()
			b.Available = available.String()
			b.ReservedKnown = reservedErr == nil
		}
		cfg, known := ChainConfig(p.network)
		if known && strings.EqualFold(cfg.LedgerCode, strings.TrimSpace(p.network)) {
			alias := cfg.Alias
			b.Chain = &alias
		} else {
			known = false
		}
		if p.token == "#native" {
			b.Symbol = p.network
			if known {
				b.Symbol = cfg.NativeSymbol
				decimals := cfg.NativeDecimals
				b.Decimals = &decimals
				if amount, err := FromRaw(rawBalance, decimals); err == nil {
					b.Amount = &amount
				}
			}
			balances = append(balances, b)
			continue
		}
		token := p.token
		b.Token = &token
		b.Symbol = token
		var decimals *int
		if meta := registryMatch(registry, p.network, token); meta != nil {
			b.Symbol = meta.Symbol
			d := meta.Decimals
			decimals = &d
		} else if legacy, ok := legacySymbolDecimals[strings.ToUpper(token)]; ok {
			b.Symbol = legacy.symbol
			d := legacy.decimals
			decimals = &d
		}
		if decimals != nil {
			b.Decimals = decimals
			if amount, err := FromRaw(rawBalance, *decimals); err == nil {
				b.Amount = &amount
			}
		}
		balances = append(balances, b)
	}
	return balances, nil
}

// registryMatch is the registry entry for a balance's partition, matched as
// the reference matches it (network case-insensitively, address normalised).
func registryMatch(registry []Token, network, token string) *Token {
	wanted := NormaliseTokenAddress(token)
	for i := range registry {
		if strings.EqualFold(registry[i].Network, network) && NormaliseTokenAddress(registry[i].Address) == wanted {
			return &registry[i]
		}
	}
	return nil
}

// safeBigInt parses a raw decimal-string amount, ok false when it is not a
// plain non-negative integer - a malformed row degrades instead of failing.
func safeBigInt(value string) (*big.Int, bool) {
	if !decimalInteger.MatchString(value) {
		return nil, false
	}
	n, ok := new(big.Int).SetString(value, 10)
	return n, ok
}

// reservedByPartition sums THIS identity's OWN open resting orders' give
// amounts per partition ("<network>:<token>"): the `reserved` half of the
// advisory reserved/available guard. held names the approved orders (their
// give already left the balance at approval), which are not counted again.
// Reads the book through GetOrderBook, so it can fail; every caller treats
// that as best-effort.
func (c *Client) reservedByPartition(ctx context.Context, held map[string]bool) (map[string]*big.Int, error) {
	book, err := c.GetOrderBook(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]*big.Int{}
	for _, entry := range book {
		if entry.Order.Maker != c.Identity {
			continue
		}
		if entry.Hash != "" && held[entry.Hash] {
			continue
		}
		amount, ok := safeBigInt(entry.Order.Give.Amount)
		if !ok {
			continue // a malformed row is not evidence of a reservation
		}
		key := entry.Order.Give.Network + ":" + entry.Order.Give.Token
		if out[key] == nil {
			out[key] = new(big.Int)
		}
		out[key].Add(out[key], amount)
	}
	return out, nil
}
