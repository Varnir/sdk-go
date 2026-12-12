package varnir

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Invoice is a request for payment this identity has raised.
type Invoice struct {
	ID    string
	Owner string
	// WalletIDs are every wallet it can be paid on. A payment into any of
	// them settles it.
	WalletIDs []string
	// Address is the first wallet's L1 address, resolved server-side.
	Address     string
	Name        string
	Description string
	Reference   string
	// Amount is a human decimal string.
	Amount string
	// Currency is "native", or a token's L1 contract address.
	Currency    string
	CallbackURL string
	// CreatedAt is ms since epoch.
	CreatedAt int64
	// Paid is true once confirmed deposits cover Amount.
	Paid bool
}

// CreatedInvoice is a freshly raised invoice - always unpaid. Poll
// ListInvoices or GetInvoice to learn it was paid.
//
// From CreateInvoice (an invoice on the ledger) every field is filled; from
// CreateScannerInvoice only ID, Path, URL and Wallets.
type CreatedInvoice struct {
	ID string
	// Path is the hosted page's path on the API origin.
	Path string
	// URL is the full hosted payment page.
	URL string
	// Wallets are the wallets created for this invoice, when it was raised
	// with NewWallets - their Address is what the payer pays into. Nil
	// otherwise. For a ledger invoice, the one wallet it is paid to.
	Wallets []Wallet

	// Address is the address the payer pays into (the invoice's wallet).
	Address string
	// Chain is the chain alias ("niles") the invoice is on.
	Chain string
	// Token is "#native" or the token's address, as the ledger keys it.
	Token string
	// Amount is what the invoice asks, as a human decimal, and RawAmount in
	// raw units. When the requested amount was already open on the wallet
	// and OnAmountTaken allowed it, this is the NEXT FREE amount, not the one
	// asked for: AmountAdjusted says so, and the payer must pay exactly this.
	Amount         string
	RawAmount      string
	AmountAdjusted bool
	// WalletID is the invoice's wallet stream id and ExpiresAt its expiry
	// (ms since the epoch).
	WalletID  string
	ExpiresAt int64
	// UMID is the create transaction that made it (the invoice id derives
	// from it).
	UMID string
	// Registered is whether the scanner holds the display copy (name,
	// description, reference, webhook URL). False means the invoice EXISTS on
	// the ledger and is payable, but the scanner would not take its display
	// copy: RegistrationError says why; fix it and call RegisterInvoice
	// (never create the invoice again). Always true from CreateScannerInvoice
	// (the field is only meaningful for a ledger invoice).
	Registered        bool
	RegistrationError string
	// Tenant is set on a tenancy (member-signed) invoice: the tenancy, the
	// member's shard and the fee terms signed into it. Nil for a hub invoice.
	Tenant *InvoiceTenant
}

// InvoiceTenant is the tenancy of a member-signed invoice.
type InvoiceTenant struct {
	ID      string
	ShardID string
	Fees    InvoiceFees
}

// CreateInvoiceNewWallets asks for brand-new wallets for one invoice.
type CreateInvoiceNewWallets struct {
	// Chains lists one chain per new wallet, e.g. []string{"sep", "niles"}.
	// Each gets a wallet nobody has paid into before. Duplicates (by ledger
	// code) are dropped.
	Chains []string
	// KeyMethod is the kind of key the new wallets use, as in CreateWallet.
	// Empty means "standard".
	KeyMethod string
}

// CreateScannerInvoiceOptions describes a scanner-only invoice to raise (see
// CreateScannerInvoice).
type CreateScannerInvoiceOptions struct {
	// Wallets are wallet ids of this identity's own wallets. At least one,
	// unless NewWallets is set. Give either this or NewWallets, not both.
	Wallets []string
	// NewWallets gives this invoice its own brand-new wallets instead of
	// existing ones: one per chain listed, claimed and assigned to this
	// identity first (exactly as CreateWallet does), then used for this
	// invoice only. Because a wallet payment only matches that wallet's
	// invoices, two open invoices for the same amount never get mixed up.
	//
	// The wallets are permanently yours and count towards your plan's wallet
	// allowance, even if the invoice itself is then refused. With currency
	// "native" only one chain is allowed, since a native coin belongs to one
	// network.
	NewWallets *CreateInvoiceNewWallets
	Name       string
	// Amount is a human decimal string.
	Amount string
	// Currency is "native" (the default) or a token's L1 contract address.
	Currency    string
	Description string
	// Reference is your own id for this invoice. Must be unique across your
	// invoices.
	Reference string
	// CallbackURL is an HTTPS endpoint called when this invoice is paid. It
	// wins over the identity's global webhook.
	CallbackURL string
}

// WebhookSettings is this identity's default deposit-notification callback.
type WebhookSettings struct {
	// CallbackURL is empty until SetWebhookUrl has been called at least once.
	CallbackURL string
	// Secret signs the delivered payloads. Generated once, the first time any
	// callback URL is set, and never rotated by a later URL change - so a
	// receiver's verification code does not have to change every time the
	// URL does.
	Secret string
}

// CreateScannerInvoice raises a SCANNER-ONLY invoice (POST /api/invoices), the
// pre-ledger path - a SIGNED API write.
//
// A FALLBACK, NOT THE DEFAULT. CreateInvoice creates the invoice on the
// ledger; this one makes a row in the scanner's database and nothing on the
// ledger, so the scanner (not the ledger) decides what pays it. Use it only
// on a deployment whose scanner has not switched invoices onto the ledger (no
// InvoicesContract, as on the production network today). A scanner that HAS
// switched (testnet, from 2026-11-26) refuses it with INVOICE_ON_LEDGER.
//
// `owner` is in the body deliberately, and it is now REQUIRED rather than
// merely harmless: with the API-key table retired there is no
// lookup-by-public-key left, so a request naming no owner has nothing to
// check the signature against and is refused.
//
// The body is built ONCE and that exact string is both signed and sent.
// Re-serialising a parsed object is not guaranteed to round-trip identically
// (key order), and the mismatch comes back as a 401 that reads like a bad
// key.
func (c *Client) CreateScannerInvoice(ctx context.Context, opts CreateScannerInvoiceOptions) (*CreatedInvoice, error) {
	if opts.Wallets != nil && opts.NewWallets != nil {
		return nil, &Error{Code: ErrValidation, Message: "Give either wallets or newWallets, not both."}
	}
	currency := opts.Currency
	if currency == "" {
		currency = "native"
	}
	ids := opts.Wallets
	var created []Wallet
	if opts.NewWallets != nil {
		var err error
		created, err = c.createInvoiceWallets(ctx, *opts.NewWallets, currency)
		if err != nil {
			return nil, err
		}
		ids = make([]string, 0, len(created))
		for _, wallet := range created {
			ids = append(ids, wallet.ID)
		}
	}
	if len(ids) == 0 {
		return nil, &Error{Code: ErrValidation, Message: "CreateScannerInvoice needs at least one wallet"}
	}
	walletIDs := make([]al.Value, 0, len(ids))
	for _, id := range ids {
		walletIDs = append(walletIDs, id)
	}

	body := al.NewObject().
		Set("owner", c.Identity).
		Set("walletIds", walletIDs).
		Set("name", opts.Name).
		Set("amount", opts.Amount).
		Set("currency", currency)
	// Absent, not empty: an optional field the caller left out is left out of
	// the request too.
	if opts.Description != "" {
		body.Set("description", opts.Description)
	}
	if opts.Reference != "" {
		body.Set("reference", opts.Reference)
	}
	if opts.CallbackURL != "" {
		body.Set("callbackUrl", opts.CallbackURL)
	}
	// Last, and only for new wallets: marks them as this invoice's own (the
	// scanner records them as invoice wallets, and refuses one any other
	// invoice uses). Absent otherwise, so that body is unchanged.
	if created != nil {
		body.Set("newWallets", true)
	}
	bodyText, err := al.CanonicalJSON(body)
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}

	var response struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	for attempt := 0; ; attempt++ {
		// Signed per attempt: the signature covers a timestamp.
		headers, err := c.apiAuthHeaders(routeCreateInvoice, bodyText)
		if err != nil {
			return nil, err
		}
		headers["content-type"] = "application/json"
		err = c.Transport.APIRequest(ctx, "CreateScannerInvoice", http.MethodPost, "/api/invoices", bodyText, headers, &response)
		if err == nil {
			break
		}
		// CreateWallet does not wait for Varnir's wallet index, which is
		// what the invoice route checks ownership against. For wallets this
		// call just created, that refusal is index lag rather than a real
		// ownership problem: wait, then send the same body again.
		if created == nil || attempt >= newWalletInvoiceRetries || !walletIndexLag.MatchString(err.Error()) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(newWalletInvoiceRetryDelay):
		}
	}
	if response.ID == "" || response.URL == "" {
		return nil, &Error{Code: ErrValidation, Message: "the API accepted the invoice but returned no id or URL for it"}
	}
	return &CreatedInvoice{
		ID:         response.ID,
		Path:       response.URL,
		URL:        strings.TrimRight(c.Transport.APIBaseURL, "/") + response.URL,
		Wallets:    created,
		Registered: true,
	}, nil
}

// newWalletInvoiceRetries and newWalletInvoiceRetryDelay bound how
// CreateScannerInvoice retries a new-wallets invoice the API refused only because
// the wallets have not reached Varnir's wallet index yet. Variables so a test
// can shorten the delay.
var (
	newWalletInvoiceRetries    = 10
	newWalletInvoiceRetryDelay = 1500 * time.Millisecond
)

// walletIndexLag matches the invoice route's refusal while a just-assigned
// wallet has not reached the wallet index it checks ownership against.
var walletIndexLag = regexp.MustCompile(`(?i)every wallet must belong to this identity`)

// createInvoiceWallets makes the fresh wallets for CreateScannerInvoice: one per
// distinct chain, all claimed and assigned in one AssignOwner transaction
// signed by this identity (claimAndAssign). The shape is checked before
// anything is claimed, so an obviously invalid request uses up no wallets; a
// refusal only the invoice route can make (a plan cap, a currency the chain
// does not offer) still comes after the wallets exist.
func (c *Client) createInvoiceWallets(ctx context.Context, spec CreateInvoiceNewWallets, currency string) ([]Wallet, error) {
	seen := map[string]bool{}
	chains := []string{}
	for _, chain := range spec.Chains {
		cfg, ok := ChainConfig(chain)
		if !ok {
			return nil, &Error{Code: ErrValidation, Message: fmt.Sprintf("unknown chain %q", chain)}
		}
		if seen[cfg.LedgerCode] {
			continue
		}
		seen[cfg.LedgerCode] = true
		chains = append(chains, chain)
	}
	if len(chains) == 0 {
		return nil, &Error{Code: ErrValidation, Message: "newWallets needs at least one chain."}
	}
	if currency == "native" && len(chains) > 1 {
		return nil, &Error{Code: ErrValidation,
			Message: "A native-coin invoice belongs to one network - give one chain, or use currency 'USDT'."}
	}
	keyMethod := spec.KeyMethod
	if keyMethod == "" {
		keyMethod = "standard"
	}
	specs := make([]walletSpec, len(chains))
	for i, chain := range chains {
		specs[i] = walletSpec{Chain: chain, KeyMethod: keyMethod}
	}
	// No wait-for-index, as with CreateWallet: CreateScannerInvoice retries the POST
	// while the wallet index lags instead.
	return c.claimAndAssign(ctx, specs)
}

// ListInvoices reads every invoice this identity has raised, each carrying
// its own paid/unpaid status - what a selling agent polls to learn it got
// paid.
//
// SIGNED: identity ids are public, so the route authenticates the read
// rather than hand any caller a merchant's invoices. The key must be the
// identity's own or an attached key granted invoices:create; a refusal comes
// back classified (e.g. SCOPE_DENIED) from the server's own message.
func (c *Client) ListInvoices(ctx context.Context) ([]Invoice, error) {
	var rows []struct {
		ID          string `json:"id"`
		Owner       string `json:"owner"`
		WalletIDs   string `json:"wallet_ids"`
		WalletID    string `json:"wallet_id"`
		Address     string `json:"address"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Reference   string `json:"reference"`
		Amount      string `json:"amount"`
		Currency    string `json:"currency"`
		CallbackURL string `json:"callback_url"`
		CreatedAt   int64  `json:"created_at"`
		Paid        bool   `json:"paid"`
	}
	headers, err := c.apiAuthHeaders(routeListInvoices, "")
	if err != nil {
		return nil, err
	}
	if err := c.Transport.APIRequest(ctx, "ListInvoices", http.MethodGet,
		"/api/users/"+EncodePathSegment(c.Identity)+"/invoices", "", headers, &rows); err != nil {
		return nil, err
	}

	invoices := []Invoice{}
	for _, row := range rows {
		ids := []string{}
		// wallet_ids is the multi-wallet form; wallet_id is what rows written
		// before it carried.
		if row.WalletIDs != "" {
			for _, id := range strings.Split(row.WalletIDs, ",") {
				if id != "" {
					ids = append(ids, id)
				}
			}
		} else if row.WalletID != "" {
			ids = append(ids, row.WalletID)
		}
		invoices = append(invoices, Invoice{
			ID: row.ID, Owner: row.Owner, WalletIDs: ids, Address: row.Address,
			Name: row.Name, Description: row.Description, Reference: row.Reference,
			Amount: row.Amount, Currency: row.Currency, CallbackURL: row.CallbackURL,
			CreatedAt: row.CreatedAt, Paid: row.Paid,
		})
	}
	return invoices, nil
}

// GetInvoice returns one invoice by id, or nil if this identity has none with
// that id.
//
// THERE IS NO SINGLE-INVOICE ROUTE. The hosted payment page reads straight
// off the database rather than through an API, so this is ListInvoices
// filtered here - the same one request a caller doing it themselves would
// make, and worth knowing before polling it in a loop.
func (c *Client) GetInvoice(ctx context.Context, id string) (*Invoice, error) {
	invoices, err := c.ListInvoices(ctx)
	if err != nil {
		return nil, err
	}
	for i := range invoices {
		if invoices[i].ID == id {
			return &invoices[i], nil
		}
	}
	return nil, nil
}

// GetWebhookSettings reads this identity's default deposit callback.
//
// SIGNED: the response carries the signing secret, so the route
// authenticates every method on it.
func (c *Client) GetWebhookSettings(ctx context.Context) (*WebhookSettings, error) {
	headers, err := c.apiAuthHeaders(routeGetWebhook, "")
	if err != nil {
		return nil, err
	}
	return c.webhookRequest(ctx, "GetWebhookSettings", http.MethodGet, "", headers)
}

// SetWebhookUrl sets or replaces this identity's global default callback URL.
//
// Delivered for any deposit without a more specific per-invoice callback.
func (c *Client) SetWebhookUrl(ctx context.Context, callbackURL string) (*WebhookSettings, error) {
	// Signed over this exact string - built once, sent once. See
	// CreateScannerInvoice.
	bodyText, err := al.CanonicalJSON(al.NewObject().Set("callbackUrl", callbackURL))
	if err != nil {
		return nil, &Error{Code: ErrValidation, Message: err.Error()}
	}
	headers, err := c.apiAuthHeaders(routeSetWebhook, bodyText)
	if err != nil {
		return nil, err
	}
	headers["content-type"] = "application/json"
	return c.webhookRequest(ctx, "SetWebhookUrl", http.MethodPut, bodyText, headers)
}

// DeleteWebhookUrl removes the global default callback.
//
// Per-invoice callbacks already set are unaffected - each is its own row, not
// derived from this one.
func (c *Client) DeleteWebhookUrl(ctx context.Context) error {
	headers, err := c.apiAuthHeaders(routeDeleteWebhook, "")
	if err != nil {
		return err
	}
	return c.Transport.APIRequest(ctx, "DeleteWebhookUrl", http.MethodDelete,
		"/api/users/"+EncodePathSegment(c.Identity)+"/webhook", "", headers, nil)
}

func (c *Client) webhookRequest(ctx context.Context, action, method, bodyText string, headers map[string]string) (*WebhookSettings, error) {
	var body struct {
		CallbackURL string `json:"callback_url"`
		Secret      string `json:"secret"`
	}
	path := "/api/users/" + EncodePathSegment(c.Identity) + "/webhook"
	if err := c.Transport.APIRequest(ctx, action, method, path, bodyText, headers, &body); err != nil {
		return nil, err
	}
	return &WebhookSettings{CallbackURL: body.CallbackURL, Secret: body.Secret}, nil
}
