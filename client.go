package varnir

import (
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Client acts for exactly one Varnir identity.
//
// It holds a private key and an identity, and every write is signed with that
// key. It cannot be pointed at another identity - construct a second client
// for that.
type Client struct {
	// A switch-off refusal of a self-added tenancy tag, remembered in memory
	// for the membership record it was seen with (tenant.go).
	tagFreeOffMu    sync.Mutex
	tagFreeOffUntil time.Time
	tagFreeOffTm    string

	Identity   string
	PrivateKey string
	PublicKey  string

	Transport *Transport

	// Contract stream ids, per deployment. No defaults: a wrong contract id
	// is a transaction sent to the wrong code, and guessing one would be worse
	// than refusing to start.
	TransferContract    string
	KeysContract        string
	OnboardContract     string
	SwapContract        string
	AssignOwnerContract string
	// TenantsContract (Varnir.Tenants), RecoveryContract (Varnir.Recovery),
	// PlansContract (Varnir.Plans) and PlansConfig (its config stream): see
	// Options. Each is needed only by the methods that name it.
	TenantsContract  string
	RecoveryContract string
	PlansContract    string
	PlansConfig      string
	// InvoicesContract (Varnir.Invoices): see Options.
	InvoicesContract string
	// AllowSingleNodeInvoiceReads: see Options.
	AllowSingleNodeInvoiceReads bool
	// AllowSingleNodeRecoveryReads: see Options.
	AllowSingleNodeRecoveryReads bool
	Namespace                    string

	// TokenRegistryStream is the stream the on-ledger token registry lives
	// on. Per DEPLOYMENT, not a constant - see Options.
	TokenRegistryStream string

	// ExpireAfter is how far ahead $expire is stamped. A transaction the
	// network is slow to see should lapse rather than land late.
	ExpireAfter time.Duration

	// LedgerNodes, NodeReadQuorum, NodeReadGatewayFallback and
	// NodeReadTimeout: see Options. Only a tenant-tagged TransferOnLedger
	// uses them.
	LedgerNodes             []string
	NodeReadQuorum          int
	NodeReadGatewayFallback bool
	NodeReadTimeout         time.Duration

	// apiKey is the separate key UseApiKey attached for Varnir's API, or nil
	// to sign API requests with PrivateKey. Never persisted.
	apiKey *KeyPair
	// knownHolds remembers, by umid, the holds this client's own sends
	// reported, so WaitForTransfer(umid) refuses a held payment even when
	// only the umid is passed. See WaitForTransfer. Bounded: see
	// rememberHoldAt. All three are guarded by mu.
	mu             sync.Mutex
	knownHolds     map[string]*list.Element
	knownHoldOrder *list.List
	knownHoldUmids map[string]string
}

// LedgerTxTTL is how long an unsubmitted transaction stays valid, and the
// default for Options.ExpireAfter.
//
// Three minutes, matching the reference's LEDGER_TX_TTL_MS and the Python
// port. This port defaulted to fifteen, which nothing caught: the request
// vectors normalise $expire away, so a transaction that stayed replayable
// five times longer than every other client intends looked identical in
// every test.
const LedgerTxTTL = 3 * time.Minute

// Options configures a Client.
type Options struct {
	Identity   string
	PrivateKey string
	// Nodes are the minigate gateways, tried in order.
	Nodes []string
	// ApiBaseUrl is scanner-web's origin, for the /api routes (wallets,
	// invoices, webhooks). Optional: a client that only moves money on the
	// ledger needs none, and the API methods refuse clearly when it is unset
	// rather than aiming a request at a gateway.
	ApiBaseUrl string

	TransferContract    string
	KeysContract        string
	OnboardContract     string
	SwapContract        string
	AssignOwnerContract string
	// TenantsContract is Varnir.Tenants' id, for LeaveTenant. The testnet
	// config does not carry one.
	TenantsContract string
	// RecoveryContract is Varnir.Recovery's id, for social recovery
	// (testnet: 23e033bb...ce79). Recovery sends go to Options.LedgerNodes and
	// its reads need 2 agreeing LedgerNodes (see recovery.go).
	RecoveryContract string
	// PlansContract and PlansConfig are Varnir.Plans and its config stream,
	// which a wallet check signs its credit hold against. CheckWallet refuses
	// (CHECK_NOT_ENABLED) unless both are 64-hex ids.
	PlansContract string
	PlansConfig   string
	// InvoicesContract is Varnir.Invoices' id, for CreateInvoice and
	// CancelInvoice (invoices on the ledger). Testnet:
	// 6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e.
	// Production has none yet: CreateInvoice then refuses (VALIDATION) and
	// CreateScannerInvoice is the explicit scanner-only path. Reads of the
	// wallet and invoice streams go to Options.LedgerNodes.
	InvoicesContract string
	// AllowSingleNodeInvoiceReads lets the invoice reads (pay-to address, next
	// free amount, retry lookups, cancel) use Options.NodeReadQuorum, even 1,
	// off the testnet. Without it, only the testnet's Varnir.Invoices id gets
	// that: everywhere else invoice reads need at least 2 agreeing nodes and so
	// at least 2 LedgerNodes. ONLY for a private dev/test ledger.
	AllowSingleNodeInvoiceReads bool
	// AllowSingleNodeRecoveryReads lets the social recovery reads (a guardian
	// config, a record, the bond in force) use Options.NodeReadQuorum, even 1.
	// Without it they need at least 2 agreeing LedgerNodes. ONLY for a private
	// dev/test ledger.
	AllowSingleNodeRecoveryReads bool
	Namespace                    string

	// TokenRegistryStream is the token registry's own stream id.
	//
	// PER DEPLOYMENT, and that is why it is an option rather than a constant
	// baked into this file. The registry is a document, not a contract, and
	// every network seeds its own - so a hardcoded id points a private or
	// local deployment at testnet's registry, and it does not fail: it reads
	// a real document full of the wrong decimals and the wrong symbols, on
	// the money path. ListTokens and GetToken refuse without it.
	TokenRegistryStream string

	ExpireAfter time.Duration

	// LedgerNodes are the PUBLIC Activeledger node URLs, in node order
	// (testnet: https://node1-testnet.varnir.site through node4). Distinct
	// from Nodes, which are the minigate gateways. Needed only by a
	// tenant-tagged TransferOnLedger (LedgerTransferOptions.Tenant), which
	// reads the tenant master and this identity's membership from them
	// (POST /a/stream) and submits the tagged transfer to them itself, so the
	// ORDER matters: the entry node is chosen from the label by position, and
	// every Varnir service lists node1..node4 in that order.
	LedgerNodes []string
	// NodeReadQuorum: 1 (zero means 1, the default) reads from ONE node, the
	// first in LedgerNodes order that gives a usable answer; 2 or more is
	// strict mode, that many nodes must return the same state. Below 1 is
	// refused.
	NodeReadQuorum int
	// NodeReadGatewayFallback, default false: when a node read cannot reach
	// NodeReadQuorum, read that one stream through the gateways instead
	// (GET /console/stream/<id>). Off, no gateway is contacted on that path.
	NodeReadGatewayFallback bool
	// NodeReadTimeout is the per-node wait for a node read. Zero means 10 s.
	NodeReadTimeout time.Duration

	// HTTPClient carries every gateway, ledger and API request. Nil means a
	// client with a 30 s timeout. Also what StartRecovery's new client uses.
	HTTPClient *http.Client
}

// New builds a client for an identity that already exists. Use Onboard to
// mint one.
//
// Falcon-512 is rejected here rather than at the first signature: a client
// that constructs and then fails every write has told the caller nothing
// useful at the point they could still choose a different key. Every method
// added since inherits that one check - there is deliberately no second
// per-method guard, and nothing downgrades a Falcon key silently.
//
// That is the WHOLE of the Falcon limitation, and it is narrower than it
// reads: this SDK cannot act for an identity whose owner key is Falcon-512,
// because Activeledger's Go SDK cannot sign with one. It has nothing to say
// about onboarding. Mint the key as ml-dsa-65 or secp256k1 (GenerateKey does
// by default) and Go does the whole flow itself, owner key included.
func New(opts Options) (*Client, error) {
	if opts.Identity == "" {
		return nil, &Error{Code: ErrValidation, Message: "an identity is required"}
	}
	if opts.PrivateKey == "" {
		return nil, &Error{Code: ErrValidation, Message: "a private key is required"}
	}
	if KeyTypeOf(opts.PrivateKey) == Falcon512 {
		return nil, ErrFalconUnsupported("New")
	}
	if len(opts.Nodes) == 0 {
		return nil, &Error{Code: ErrValidation, Message: "at least one node URL is required"}
	}

	public, err := PublicKeyFor(opts.PrivateKey)
	if err != nil {
		return nil, err
	}

	expireAfter := opts.ExpireAfter
	if expireAfter == 0 {
		expireAfter = LedgerTxTTL
	}
	namespace := opts.Namespace
	if namespace == "" {
		namespace = "varnir"
	}

	quorum := opts.NodeReadQuorum
	if quorum == 0 {
		quorum = DefaultNodeReadQuorum
	}
	if quorum < 1 {
		return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf(
			"NodeReadQuorum must be a whole number of at least 1 (1 = one node, 2 or more = that many nodes must agree); got %d", opts.NodeReadQuorum)}
	}

	transport := NewTransport(opts.Nodes...)
	transport.APIBaseURL = opts.ApiBaseUrl
	if opts.HTTPClient != nil {
		transport.HTTP = opts.HTTPClient
	}

	return &Client{
		Identity:                     opts.Identity,
		PrivateKey:                   opts.PrivateKey,
		PublicKey:                    public,
		Transport:                    transport,
		TransferContract:             opts.TransferContract,
		KeysContract:                 opts.KeysContract,
		OnboardContract:              opts.OnboardContract,
		SwapContract:                 opts.SwapContract,
		AssignOwnerContract:          opts.AssignOwnerContract,
		TenantsContract:              opts.TenantsContract,
		RecoveryContract:             opts.RecoveryContract,
		PlansContract:                opts.PlansContract,
		PlansConfig:                  opts.PlansConfig,
		InvoicesContract:             opts.InvoicesContract,
		AllowSingleNodeInvoiceReads:  opts.AllowSingleNodeInvoiceReads,
		AllowSingleNodeRecoveryReads: opts.AllowSingleNodeRecoveryReads,
		Namespace:                    namespace,
		TokenRegistryStream:          opts.TokenRegistryStream,
		ExpireAfter:                  expireAfter,

		LedgerNodes:             opts.LedgerNodes,
		NodeReadQuorum:          quorum,
		NodeReadGatewayFallback: opts.NodeReadGatewayFallback,
		NodeReadTimeout:         opts.NodeReadTimeout,
	}, nil
}

// Onboard mints an identity from a key and hands back a client bound to it.
//
// GO CAN ONBOARD, and the earlier claim that it could not was wrong. The
// ledger takes the key type from the transaction's own $i.otk.type - it
// imposes none - so an identity minted here as ml-dsa-65 is one this SDK can
// then act for as the OWNER. Falcon-512 is Varnir's default in its other
// clients, not a requirement of the chain; the real limit is narrower than it
// looked and is stated in New: this SDK cannot act for an identity that was
// ALREADY onboarded with a Falcon key.
//
// IDEMPOTENT, and cheaply so: the identity id is a pure function of the
// public key, so this computes it, asks whether it already exists, and
// submits nothing if it does. Running it twice with the same key costs one
// read.
//
// Options.Identity must be empty - the identity is computed here, not
// supplied, and accepting one would let a caller onboard a key under a name
// that is not its own.
func Onboard(ctx context.Context, opts Options) (*Client, error) {
	if opts.Identity != "" {
		return nil, &Error{
			Code: ErrValidation,
			Message: "Onboard computes the identity from the key it is given - leave Options.Identity " +
				"empty. Use New to build a client for an identity that already exists",
		}
	}
	if opts.PrivateKey == "" {
		return nil, &Error{Code: ErrValidation, Message: "a private key is required"}
	}
	public, err := PublicKeyFor(opts.PrivateKey)
	if err != nil {
		return nil, err
	}
	identity, err := ComputeIdentity(public)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}

	opts.Identity = identity
	client, err := New(opts)
	if err != nil {
		return nil, err
	}
	if client.IdentityExists(ctx, identity) {
		return client, nil
	}

	contract, err := client.requireContract("Onboard", client.OnboardContract, "OnboardContract")
	if err != nil {
		return nil, err
	}
	keyType, onWire, err := OnWirePublicKey(public)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}

	// The UNTAGGED public key and its type as two fields, which is also what
	// the identity hash is taken over - so the stream the contract names is
	// the one computed above.
	tx := OnboardTx(onWire, keyType, contract, client.Namespace, client.expire())
	signature, err := client.sign(tx)
	if err != nil {
		return nil, err
	}

	// "otk", not the identity: there is no stream id to key $sigs by yet.
	// That is the one case where the keying rule does not apply.
	if _, err := client.Transport.Submit(ctx, EnvelopeSelfSigned(tx, "otk", signature)); err != nil {
		// The key was onboarded between the check above and this submission.
		// Rare, but real - and the answer is just the computed id, because
		// onboarding is single-use and, once done, terminal. The ledger says
		// so as "Deterministic Stream Name Exists", which classifies to
		// ALREADY_SETTLED.
		if ve, ok := err.(*Error); ok && ve.Code == ErrAlreadySettled {
			return client, nil
		}
		return nil, err
	}

	// Deliberately not read back off $streams.new: the stream Varnir.Onboard
	// creates IS sha256(publicKey + "identity"), which is what ComputeIdentity
	// returned and what the shared core.json vectors pin. There is nothing in
	// the response this does not already know.
	return client, nil
}

func (c *Client) expire() Expire {
	return time.Now().Add(c.ExpireAfter).UnixMilli()
}

// contractRef renders a contract id as a transaction should reference it.
//
// Deploying an edited contract UPDATES it in place at the same stream id and
// adds the new source as a new version. A transaction naming a bare id can
// then go on resolving to a stale, already-loaded version indefinitely; `@1`
// matches any 1.x and always picks up the current source. The ids in the
// options stay bare, because bare is the contract's actual address.
func contractRef(id string) string {
	if strings.Contains(id, "@") {
		return id
	}
	return id + "@1"
}

// requireContract returns a contract reference, or an error naming the option
// to set. A contract id this deployment does not carry is a refusal, never a
// guess.
func (c *Client) requireContract(action, id, option string) (string, error) {
	if id == "" {
		return "", &Error{
			Code:    ErrValidation,
			Message: fmt.Sprintf("%s needs the %s contract id, which this client was not given. Pass Options.%s", action, option, option),
		}
	}
	return contractRef(id), nil
}

// readStream reads one ledger stream document through a gateway.
//
// REFUSES A :volatile ID. Those documents hold key-share material. The
// gateway blocks them too, but catching it here means a bug that fed a
// volatile id into a read never puts a key share on the wire at all.
func (c *Client) readStream(ctx context.Context, id string, out any) error {
	if strings.Contains(id, ":volatile") {
		return &Error{
			Code:    ErrValidation,
			Message: "refusing to read a volatile document: it holds key-share material",
		}
	}
	return c.Transport.GetJSON(ctx, "/console/stream/"+EncodePathSegment(id), out)
}

// GetIdentityStream reads this identity's on-ledger stream.
//
// This is the primitive the balances are derived FROM, and it is deliberately
// what is exposed rather than a `GetBalances` that half-derives them.
//
// An earlier version of this file had `GetBalances` calling
// `/api/balances/{identity}` and `ListTokens` calling `/api/tokens`. NEITHER
// ENDPOINT EXISTS. The reference reads the identity stream here and the token
// registry from a configured stream id, then computes balances from both. The
// tests passed because they used a fake transport and asserted the RESPONSE -
// nothing ever checked the path. `testdata/requests.json` now pins it.
func (c *Client) GetIdentityStream(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.readStream(ctx, c.Identity, &out)
	return out, err
}

// IdentityExists reports whether an identity exists on the ledger - a
// ground-truth read of the ledger's own document store, not of an index.
//
// SWALLOWS ERRORS AND RETURNS FALSE, matching the reference. That is a real
// trap and it is deliberate: an unreachable gateway is indistinguishable here
// from an identity that is not there. Do not use this to decide whether to
// onboard a key that already exists - onboarding is idempotent precisely
// because this answer cannot be trusted under failure.
func (c *Client) IdentityExists(ctx context.Context, identity string) bool {
	var body struct {
		Exists bool `json:"exists"`
	}
	if err := c.Transport.GetJSON(ctx, "/identity/"+EncodePathSegment(identity)+"/exists", &body); err != nil {
		return false
	}
	return body.Exists
}

// Token is one asset this network credits, as the on-ledger registry
// describes it.
type Token struct {
	// Network is the ledger's own code, e.g. "TRX-NILE".
	Network string
	// Address is the L1 contract address, normalised. Also the L2 partition
	// key - a ticker names a different contract on every chain, so the
	// address is the only safe identifier.
	Address string
	// Symbol is for display. Never trust it to identify a token.
	Symbol string
	// Decimals scales this token's amounts.
	Decimals int
	// decimalsKnown is whether the registry carried decimals for this token
	// (a missing value reads as Decimals 0, which must not scale an amount).
	decimalsKnown bool
	// Chargeable marks a token whose transfers bear the Varnir fee.
	Chargeable bool
	// Enabled is false for a token that keeps its balances readable but takes
	// no new deposits.
	Enabled bool
}

// ListTokens reads the on-ledger token registry.
//
// Read straight off the stream rather than through an index, so it is
// consensus state and not a cache that can drift from what the deposit
// detector is actually using.
func (c *Client) ListTokens(ctx context.Context) ([]Token, error) {
	stream := c.TokenRegistryStream
	if stream == "" {
		return nil, &Error{
			Code: ErrValidation,
			Message: "ListTokens needs the token registry stream id, which this client was not given. " +
				"Pass Options.TokenRegistryStream - it is per deployment, and reading another network's " +
				"registry would return real entries with the wrong decimals",
		}
	}

	var doc registryDoc
	if err := c.readStream(ctx, stream, &doc); err != nil {
		return nil, err
	}
	return tokensOfRegistry(doc), nil
}

// registryDoc is the token registry stream's document.
type registryDoc struct {
	Tokens map[string]map[string]struct {
		Symbol     *string `json:"symbol"`
		Decimals   *int    `json:"decimals"`
		Chargeable bool    `json:"chargeable"`
		Enabled    *bool   `json:"enabled"`
	} `json:"tokens"`
}

// tokensOfRegistry is the registry parser: ListTokens (gateway read) and the
// invoice path (agreed node read) both use it.
func tokensOfRegistry(doc registryDoc) []Token {
	tokens := []Token{}
	for network, entries := range doc.Tokens {
		for address, meta := range entries {
			token := Token{Network: network, Address: address, Symbol: address, Chargeable: meta.Chargeable, Enabled: true}
			if meta.Symbol != nil {
				token.Symbol = *meta.Symbol
			}
			if meta.Decimals != nil {
				token.decimalsKnown = true
				token.Decimals = *meta.Decimals
			}
			// ABSENT MEANS ENABLED. Entries written before the field existed
			// are live tokens, and defaulting them off would stop crediting
			// deposits that are already arriving.
			if meta.Enabled != nil {
				token.Enabled = *meta.Enabled
			}
			tokens = append(tokens, token)
		}
	}
	// Sorted because Go map iteration is deliberately random, and a list that
	// reorders between two reads of the same document is a poor thing to show
	// a user or diff in a test.
	sort.Slice(tokens, func(i, j int) bool {
		if tokens[i].Network != tokens[j].Network {
			return tokens[i].Network < tokens[j].Network
		}
		return tokens[i].Address < tokens[j].Address
	})
	return tokens
}

// GetToken finds one token by network and contract address, or nil if this
// network does not credit it.
//
// Matching is case-insensitive and tolerates an 0x or Tron 41 prefix, because
// callers get addresses from chain data in every spelling. It reads the same
// registry stream ListTokens does - there is no per-token route.
func (c *Client) GetToken(ctx context.Context, network, address string) (*Token, error) {
	wanted := NormaliseTokenAddress(address)
	tokens, err := c.ListTokens(ctx)
	if err != nil {
		return nil, err
	}
	for i := range tokens {
		if strings.EqualFold(tokens[i].Network, network) && NormaliseTokenAddress(tokens[i].Address) == wanted {
			return &tokens[i], nil
		}
	}
	return nil, nil
}

// resolveAsset turns a chain plus an optional token contract address into the
// on-ledger form: the ledger's network code, the L2 partition key, and the
// raw smallest-unit amount.
//
// An unknown token is REFUSED rather than scaled by a guess. Decimals come
// from the registry, and the wrong ones move a millionth or a million times
// what the caller wrote.
func (c *Client) resolveAsset(ctx context.Context, chain, token, amount string) (network, tokenKey, raw string, err error) {
	cfg, ok := ChainConfig(chain)
	if !ok {
		return "", "", "", &Error{Code: ErrValidation, Message: fmt.Sprintf("unknown chain %q", chain)}
	}
	decimals := cfg.NativeDecimals
	tokenKey = "#native"
	if token != "" && token != "#native" {
		normalised := NormaliseTokenAddress(token)
		described, err := c.GetToken(ctx, cfg.LedgerCode, normalised)
		if err != nil {
			return "", "", "", err
		}
		if described == nil {
			return "", "", "", &Error{
				Code: ErrValidation,
				Message: fmt.Sprintf(
					"%s is not in the token registry for %s, so its decimals are unknown and an amount "+
						"cannot be scaled safely. Use ListTokens to see what this network credits", token, chain),
			}
		}
		tokenKey = normalised
		decimals = described.Decimals
	}
	raw, rawErr := ToRaw(amount, decimals)
	if rawErr != nil {
		return "", "", "", &Error{Code: ErrValidation, Message: rawErr.Error()}
	}
	return cfg.LedgerCode, tokenKey, raw, nil
}

// ListTransactions reads an identity's recent transactions from the
// gateway's own /transactions route - the value movements it took part in
// (l2 transfers, each leg of a swap, withdrawals, deposits), served by the
// scanner's D1 activity feed, the same store the explorer renders.
//
// The identity read is this client's own, which is the SDK contract's
// default and what the recorded vectors pin. `from` and `limit` default to
// 0 and 25, and those defaults are inside the recorded path - part of the
// contract rather than a local convenience. `limit` is capped at 100
// server-side regardless.
func (c *Client) ListTransactions(ctx context.Context, from, limit int, identity ...string) (txs []map[string]any, indexed bool, err error) {
	if from < 0 {
		from = 0
	}
	if limit <= 0 {
		limit = 25
	}
	// A supplied identity overrides this client's own; absent one, it reads
	// this client's own, which is what the recorded vectors pin. The override
	// is a filter (the feed is public), not a credential swap.
	who := c.Identity
	if len(identity) > 0 && identity[0] != "" {
		who = identity[0]
	}
	raw, err := c.Transport.GetRaw(
		ctx,
		fmt.Sprintf("/transactions?identity=%s&from=%d&limit=%d", url.PathEscape(who), from, limit),
	)
	if err != nil {
		return nil, false, err
	}
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, false, nil
	}
	return list, true, nil
}

// GetTransfer reads one submitted transfer's receipt, or nil while it is
// still working its way through the gateway's presign queue.
//
// "Not found" and "not finished yet" are the same answer from this route by
// design, so both come back as nil rather than as an error - as does the bare
// plain-text `Invalid UMID` the route sends instead of a 404.
//
// Once non-nil, READ `success`. Varnir.ConfirmWithdraw writes the terminal
// outcome whether or not it worked, so a refunded, FAILED withdrawal is a
// receipt too - not the absence of one.
func (c *Client) GetTransfer(ctx context.Context, umid string) (map[string]any, error) {
	raw, err := c.Transport.GetRaw(ctx, "/receipt/"+EncodePathSegment(umid))
	if err != nil {
		if ve, ok := err.(*Error); ok && ve.Code == ErrNotFound {
			return nil, nil
		}
		return nil, err
	}
	var receipt map[string]any
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return nil, nil
	}
	return receipt, nil
}

// DepositStatus is what two independent, best-effort signals say about one L1
// deposit.
type DepositStatus struct {
	// Chain is the alias spelling ("niles", "sep", "tbnb").
	Chain  string
	TxHash string
	// Status is "confirmed" once Varnir has credited it, "pending" when only
	// the chain has seen it, and "unknown" when neither answered.
	//
	// UNKNOWN IS NOT PROOF IT NEVER HAPPENED. No configured provider may
	// cover this chain, and the credit may simply not have run yet.
	Status string
	// UMID is the ledger transaction that credited the deposit - set only
	// when Status is "confirmed".
	UMID string
	// UserStream is the depositing identity, read out of that transaction.
	UserStream string
	// L1 is an independent chain-side cross-check, when one answered.
	L1 *DepositL1Check
}

// DepositL1Check is minigate's own RPC cross-check of a deposit.
type DepositL1Check struct {
	Provider    string
	BlockNumber *int64
	// Status is "success", "failed", or empty when the provider did not say.
	Status string
}

// GetDeposit reads one L1 deposit's status - the read-side counterpart to a
// webhook a receiving agent never gets to see.
//
// Two requests, both best-effort:
//
//   - `/d/{txHash}` resolves only once the credit has actually run on the
//     ledger. It is node-local, so every gateway is asked in turn rather than
//     stopping at the first that answers.
//   - `/pull-verify/{chain}/{txHash}` asks the chain directly, which answers
//     even for a deposit Varnir has not credited yet.
func (c *Client) GetDeposit(ctx context.Context, chain, txHash string) (*DepositStatus, error) {
	cfg, ok := ChainConfig(chain)
	if !ok {
		return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("unknown chain %q", chain)}
	}
	status := &DepositStatus{Chain: cfg.Alias, TxHash: txHash, Status: "unknown"}

	for _, node := range c.Transport.Nodes {
		raw, err := c.Transport.getFrom(ctx, node, "/d/"+EncodePathSegment(txHash))
		if err != nil {
			continue
		}
		var doc struct {
			UMID struct {
				UMID string `json:"$umid"`
				Tx   struct {
					I struct {
						Admin struct {
							Multi []struct {
								UserStream string `json:"userStream"`
							} `json:"multi"`
						} `json:"admin"`
					} `json:"$i"`
				} `json:"$tx"`
			} `json:"umid"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil || doc.UMID.UMID == "" {
			continue
		}
		status.Status = "confirmed"
		status.UMID = doc.UMID.UMID
		if multi := doc.UMID.Tx.I.Admin.Multi; len(multi) > 0 {
			status.UserStream = multi[0].UserStream
		}
		return status, nil
	}

	var verify struct {
		Provider string `json:"provider"`
		Lookup   *struct {
			Found       bool   `json:"found"`
			BlockNumber *int64 `json:"blockNumber"`
			Status      string `json:"status"`
		} `json:"lookup"`
	}
	if err := c.Transport.GetJSON(ctx, "/pull-verify/"+EncodePathSegment(cfg.Alias)+"/"+EncodePathSegment(txHash), &verify); err == nil && verify.Lookup != nil {
		status.Status = "pending"
		status.L1 = &DepositL1Check{Provider: verify.Provider, BlockNumber: verify.Lookup.BlockNumber, Status: verify.Lookup.Status}
	}
	return status, nil
}

// submit serialises once, signs those exact bytes, and sends them.
//
// Serialising twice is the trap: re-serialising is not guaranteed to reproduce
// the same bytes, and a caller who signs one serialisation and sends another
// has built a transaction the ledger refuses for reasons that look like
// anything but that.
func (c *Client) submit(ctx context.Context, tx *al.Object, sigKey string) (string, error) {
	signature, err := c.sign(tx)
	if err != nil {
		return "", err
	}
	return c.Transport.Submit(ctx, Envelope(tx, sigKey, signature))
}

// submitSigned signs a transaction as this identity and submits it, keyed by
// the identity in $sigs, and reports what the ledger did. A commit without a
// umid is refused: there would be nothing to track it by.
func (c *Client) submitSigned(ctx context.Context, tx *al.Object) (*SubmitResult, error) {
	signature, err := c.sign(tx)
	if err != nil {
		return nil, err
	}
	res, err := c.Transport.SubmitDetailed(ctx, Envelope(tx, c.Identity, signature))
	if err != nil {
		return nil, err
	}
	if res.UMID == "" {
		return nil, &Error{Code: ErrOutcomeUnknown, Message: "the ledger accepted the transaction but returned no transaction id to track it by"}
	}
	return res, nil
}

// readDocChecked reads one stream document through the gateways the way the
// reference's readStreamDoc does: every gateway is tried, a 404 included,
// and a document that is not an object, or says notFound/error, is nil. A
// read no gateway answered is an error. raw is the body as served, for
// callers that need its key order.
func (c *Client) readDocChecked(ctx context.Context, id string) (doc map[string]any, raw []byte, err error) {
	if strings.Contains(id, ":volatile") {
		return nil, nil, &Error{Code: ErrValidation, Message: "refusing to read a volatile document: it holds key-share material"}
	}
	raw, err = c.Transport.GetChecked(ctx, "/console/stream/"+EncodePathSegment(id))
	if err != nil {
		return nil, nil, err
	}
	if json.Unmarshal(raw, &doc) != nil || doc == nil || jsTruthy(doc["notFound"]) || jsTruthy(doc["error"]) {
		return nil, raw, nil
	}
	return doc, raw, nil
}

// sign produces this client's signature over a transaction body.
func (c *Client) sign(tx *al.Object) (string, error) {
	message, err := Canonical(tx)
	if err != nil {
		return "", &Error{Code: ErrValidation, Message: err.Error()}
	}
	return SignPayload(message, c.PrivateKey)
}
