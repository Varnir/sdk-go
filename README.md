# `site.varnir/sdk` — the Varnir SDK for Go

The Go sibling of [`@varnir/chain-client`][ts], [`varnir` for Python][py],
[`Varnir.Sdk` for .NET][net], [the Kotlin/Java SDK][jvm], [the PHP SDK][php],
[the Rust SDK][rust], [the Dart SDK][dart] and [the Swift SDK][swift].
All nine implement
[the SDK core contract][core], so an amount, a network code, a transaction's
bytes and an error code mean the same thing in every language.

## Why it exists

A business that builds Varnir payments and settlement into its own product does
it through an SDK: send across chains (settling on the ledger when the
recipient is on Varnir, over the chain when not), raise invoices, and verify
webhook deliveries, with every transaction signed by a key that stays in the
caller's own process. That integration is how customers on the paid plans
(Hobbyist, Trader) use Varnir, and what it moves is metered in plan credits
([credits](https://docs.varnir.site/commercial/credits)). This
port exists so a Go backend can do it natively, held to the same bytes as
the TypeScript reference by the shared golden vectors.

## ⚠️ Falcon-512, and what it does *not* stop

Activeledger's Go SDK implements **ML-DSA-65** and **secp256k1**, not
Falcon-512. One thing follows from that, and one only: **this SDK cannot act
for an identity whose owner key is Falcon-512.** Such a key is refused when
the client is constructed, not at the first signature, with a message naming
the alternative.

It does **not** stop Go generating a key, onboarding, or recovering from a
phrase — an earlier version of this file said it did, and that was wrong.
Falcon-512 is the default Varnir's *other* clients choose, not a requirement
of the chain: the onboard transaction names its key type in `$i.otk.type`, so
an identity minted here as `ml-dsa-65` is one Go owns outright.

So there are two honest paths, and both are whole:

- **Mint the identity here.** `GenerateKey()` defaults to `ml-dsa-65` for
  exactly this reason, and `Onboard` returns a client holding its owner key.
- **Act for an existing Falcon identity** through a scoped `ml-dsa-65` or
  `secp256k1` key added to it — a scoped key's type is chosen when it is
  added.

A Falcon *seed* can still be derived for another SDK to consume, through
upstream's own `recovery.DeriveSeed` — not through this package, which mints
and recovers only what it can sign with.

## It implements no cryptography — literally none

This is the first Varnir port where that is exactly true. Signing, key
handling, **canonical JSON**, and even public-key derivation come from
[Activeledger's own Go SDK][algo].

Two of those are worth calling out, because the other ports could not do them:

- **Canonical JSON is upstream's.** `al.CanonicalJSON` reproduces the reference
  bytes exactly — checked against the shared golden vectors before a line of
  our own was written. The .NET, Kotlin and Python ports each had to implement
  this and get it byte-perfect. Field order *is* the signed message, and a
  disagreement surfaces as `1220 Signature Incorrect`, which says nothing about
  serialisation.
- **So is the public-key derivation.** .NET and Kotlin each keep their own,
  because `FromKeys` there wants both halves. Go has `eckeys.FromSeed`, and for
  secp256k1 the seed *is* the private scalar.

What's left is the Varnir half: amounts, networks, the error taxonomy, the
identity hash, the transaction shapes, and the client over them.

The **identity hash** is ours on purpose. `sha256(publicKey + "identity")` is a
*Varnir* contract, not an Activeledger default — upstream deliberately does not
fix a public-key-to-identity map, because doing so would pigeonhole the
multi-key support it advertises.

## Install

`site.varnir/sdk` is a module path, not a download location: `site.varnir`
does not resolve, so `go get site.varnir/sdk` fails, and the module is not on
the Go module proxy. Require it and point it at a
checkout of this repository with a `replace`:

```go
// go.mod
require site.varnir/sdk v0.0.0-00010101000000-000000000000

replace site.varnir/sdk => path/to/sdk-go
```

Go 1.27.1 or later (the `go` line in `go.mod`). The Activeledger dependency,
`github.com/activeledger/SDK-Golang/v2`, resolves normally from its module
path and is pinned at v2.3.0; no `v2` tag of it was installable before
v2.2.1.

## Use it

```go
import varnir "site.varnir/sdk"

client, err := varnir.New(varnir.Options{
    Identity:         myIdentity,
    PrivateKey:       myAgentKey,          // ml-dsa-65 or secp256k1
    Nodes:            []string{gatewayURL},
    TransferContract: transferContractID,
    // Only for what needs them: ApiBaseUrl for wallets/invoices/webhooks,
    // TokenRegistryStream for anything token-denominated. Both are per
    // deployment, and neither is guessed.
    ApiBaseUrl:          scannerOrigin,
    TokenRegistryStream: registryStreamID,
})

res, err := client.Send(ctx, "niles", "TSC9KBw...", "1.5", "")
if err != nil {
    return err
}
switch {
case res.Settled:
    log.Printf("sent: %s", res.UMID)
case res.Held:
    // Over the key's co-sign threshold. NO MONEY HAS MOVED.
    log.Print("held for a co-signature — approval needed")
case res.Hold != nil:
    // The first payment to this recipient: debited, held for 24 hours.
    // The owner can CancelHeldTransfer or SpeedUpTransfer with the emailed code.
    log.Printf("held until %s (hold %s)", res.Hold.Until, res.Hold.ID)
}
```

Starting from nothing instead? Mint the key and the identity here:

```go
key, err := varnir.GenerateKey("")            // ml-dsa-65 by default

// Computes the identity from the key, checks whether it already exists, and
// submits only if it does not — so calling it twice with the same key costs
// one read. Options.Identity must be empty: it is computed, not supplied.
client, err := varnir.Onboard(ctx, varnir.Options{
    PrivateKey:      key.PrivateKey,
    Nodes:           []string{gatewayURL},
    OnboardContract: onboardContractID,
})
```

`Send` returns a `SendResult` rather than a bare umid because **a send can
succeed without moving money**: over the signing key's co-sign threshold the
ledger records a proposal instead of executing, and nothing is returned as an
error either way. Treating "no error" as "money moved" reports a payment that
has not happened.

## The repeat-payment guard: `Ref` and `Repeat`

`SendOptions` and `LedgerTransferOptions` both carry an optional `Ref` and
`Repeat`, taken by `SendWithOptions` and `TransferOnLedger`. `SendWithOptions`
is `Send` with Ref/Repeat also available - `Send` itself keeps its original
signature (`settlement ...Settlement`) unchanged, since Go permits only one
variadic parameter and it already carries `Settlement`. The contract refuses
an identical payment (same sender, asset, raw amount, recipient and `Ref`)
sent again within 10 minutes:

```go
res, err := client.SendWithOptions(ctx, "niles", other, "1.5", "", varnir.SendOptions{Ref: "invoice-42"})
if err != nil {
    if ve, ok := err.(*varnir.Error); ok && ve.Code == varnir.ErrRepeatPayment {
        log.Printf("already sent as %s at %s", ve.PriorUmid, ve.PriorAt)
    }
}
```

* `Ref` distinguishes an otherwise-identical payment — two sends that differ
  only in `Ref` are not a repeat. Any key may set it. Outside 1-256
  characters it returns `ErrValidation` **before any request is made** — no
  network call, no signature.
* `Repeat: true` deliberately resends an identical payment made in the last
  10 minutes. Only the stake-100 **owner** key may set it; any other key gets
  `ErrNotOwner` (`"Repeat override needs the owner key"`).
* On the wire, `ref` then `repeat` are appended to `$i.owner` after every
  other field, and `repeat` is written only when `true` — a caller that sets
  neither signs exactly the same bytes as before.

`*Error` also carries `AfterTransportFailure`, set on a rejection from
`SubmitDetailed`'s node failover: `true` when an EARLIER node in the same
call failed at the transport level (connect error, timeout, or an
unreadable/non-JSON reply) before this rejection came back. A non-2xx HTTP
status with a parseable JSON body is still an answer, not a transport
failure — the loop never resubmits an already-rejected transaction's bytes
to another node. When `AfterTransportFailure` is `true`, an earlier node may
have committed and only lost the reply, so the rejection's outcome should be
treated as unknown rather than a clean refusal safe to edit and retry.

## Committed but not confirmed: `ErrOutcomeUnknown`

A send can commit on the ledger and still return an error: if the stream it
created can't be read back within the retry budget (read-after-write lag,
more likely under Activeledger v5's P2P commit), the client doesn't know
whether it moved money or is held for co-sign. **Never resend** on this
error — confirm first:

```go
res, err := client.SendWithOptions(ctx, "niles", other, "1.5", "", varnir.SendOptions{Ref: "invoice-42"})
if err != nil {
    var ve *varnir.Error
    if errors.As(err, &ve) && ve.Code == varnir.ErrOutcomeUnknown {
        log.Printf("commit unknown: umid=%s cause=%v", ve.CommittedUmid, ve.Cause)
        // ve.Message names the created stream to check with GetTransferProposal,
        // or look ve.CommittedUmid up in the transaction history.
    }
}
```

A cancelled or expired `ctx` during the read-back also ends in
`ErrOutcomeUnknown`, with `ve.Cause` wrapping `ctx.Err()` — never a bare
timeout, since the transaction already committed and a timeout invites a
retry that would pay twice. See [the error taxonomy](https://docs.varnir.site/sdk/core-contract#6-error-taxonomy).

## Payout speed on `Send`

`SendOptions.Speed` (a `PayoutSpeed`: `PayoutSpeedEconomy`,
`PayoutSpeedStandard`, `PayoutSpeedInstant`; `PayoutSpeeds()` lists them
slowest first) asks how quickly an **L1 withdrawal** goes out. Empty means
omitted, and an omitted speed is Economy:

```go
res, err := client.SendWithOptions(ctx, "niles", "TSC9KBw...", "1.5", "",
    varnir.SendOptions{Speed: varnir.PayoutSpeedInstant})
// res.Speed == varnir.PayoutSpeedInstant
// res.SpeedRecorded: nil unless Speed was set; then whether the API stored it
```

* Payout speeds are not built on the network yet — every withdrawal still
  goes out immediately at the Standard rate. The choice is only recorded.
* Never signed into the `$tx`: the umid and the repeat-payment fingerprint
  are unchanged.
* Validated first: anything other than empty or the three values returns
  `ErrValidation` before any request, whichever route the send would take.
* `Speed` is set only on an L1 withdrawal that went out — empty on a ledger
  settlement and on a `Held` result, which also send no record.
* An **explicit** speed is then posted, best-effort, to
  `POST /api/withdrawals/speed` with body `{"umid":"…","speed":"…"}`, signed
  with the X-Varnir-* headers by the client's own ledger key (the route
  accepts only the identity's onboarding key). One retry after ~2 s on a 503
  or a network error, 10 s per attempt. It never returns an error:
  `*res.SpeedRecorded == false` does **not** mean the send failed.

## Paying as a tenant member: `LedgerTransferOptions.Tenant`

An identity that joined a tenant (in the tenant's `membership` signing mode)
can pay with the tenant's fee tag **without the tenant gateway**:

```go
client, _ := varnir.New(varnir.Options{
    // ...as before, plus the PUBLIC ledger nodes, in node order:
    LedgerNodes: []string{
        "https://node1-testnet.varnir.site", "https://node2-testnet.varnir.site",
        "https://node3-testnet.varnir.site", "https://node4-testnet.varnir.site",
    },
})
res, err := client.TransferOnLedger(ctx, "sep", recipientIdentity, "0.5", "",
    varnir.LedgerTransferOptions{Tenant: &varnir.TenantRef{ID: tenantMasterID}})
// res.Tenant.ShardID, res.Tenant.Quote.Fee / .Total (amount + fee)
```

* The tenant master, a sub-tenant's parent and this identity's own `tm`
  record are read from the ledger nodes (`POST /a/stream`) and accepted only
  from **one** node by default (`NodeReadQuorum` 1: the first in `LedgerNodes`
  order that gives a usable answer; the next is asked, for the ids still
  unanswered, only when a node gives none). Set `NodeReadQuorum` to 2 or more
  for strict mode, where that many nodes must return the same state. The reply
  is unsigned, but the ledger re-checks the tenant, shard, fee and membership
  and refuses a fee above the signed `maxFee`, so a wrong single-node read
  costs a refusal, never funds.
  No gateway is asked unless `NodeReadGatewayFallback` is true.
* Refused **before anything is signed**, by code: `ErrTenantNotMember` (no
  record, or a revoked one; no membership lease), `ErrTenantNeedsGateway` (a `live` tenant: its
  key must sign every transfer, so use its gateway), `ErrTenantReadFailed`
  (retryable; a read that did not complete, **not** a verdict on membership),
  `ErrNotFound`, `ErrContractRejected` (suspended), `ErrValidation`.
* The fee is charged on top of the amount, in the same asset. The signed
  `maxFee` is the fee quoted now; the ledger recomputes it.
* The transaction carries one signature, the sender's. It is submitted to
  `LedgerNodes` through the tenant family's entry node (rendezvous hashing
  over node **positions**, so list node1..node4 in order), retrying a
  lock refusal up to four sends in all.
* `LeaveTenant` clears this identity's own membership record; it needs `Options.TenantsContract`.

## Invoices on the ledger

`CreateInvoice` makes the invoice on the ledger (`Varnir.Invoices`), signed
with your own owner key and sent to the nodes by the SDK. The scanner holds no
key and creates nothing: it keeps a display copy (name, description,
reference, webhook URL), sends webhooks and serves the pay page. The ledger
holds only the wallet, `network`, `token`, `amount` and the expiry, and the
ledger alone decides which payment pays it. It needs `Options.InvoicesContract`
(testnet: `6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e`),
`Options.LedgerNodes` (the ledger reads) and `Options.ApiBaseUrl` (the display
copy). With no invoices contract configured, `CreateInvoice` returns
`ErrValidation` naming `InvoicesContract`.

```go
invoice, err := client.CreateInvoice(ctx, varnir.CreateInvoiceOptions{
    Chain:       "niles",
    Name:        "Order 1042",
    Amount:      "25",           // a human decimal, scaled at the token's decimals
    Currency:    "USDT",         // "native", a token address, or its symbol
    Reference:   "order-1042",
    CallbackURL: "https://shop.example/hook",
})
fmt.Println(invoice.URL)                       // the pay page
fmt.Println(invoice.Address, invoice.Amount)   // where, and what the payer pays
```

A token may be named by its symbol or its contract address. On a Tron network the address may also be in Tron's base58 form (`T...`): it is decoded (base58check, version byte `0x41`) to the hex form the token registry uses, and a bad checksum is refused. On any other chain a `T...` address is refused with `ErrValidation` before anything is signed.

* **One wallet, reused.** An invoice is paid to one wallet in one asset. The
  SDK reuses a wallet you already own on `Chain` (the first that is usable and
  not full), so one address carries invoice after invoice. It claims a wallet
  only when you have none or all are full; `NewWallet: true` always claims a
  fresh address (counts towards your plan's wallet allowance). `WalletID` names
  a wallet yourself.
* **Same amount twice.** The ledger refuses a second open invoice for the same
  amount and asset on a wallet. By default the SDK declines it (never
  adjusted) and returns an `*Error` with the next free amount on
  `NextFreeAmount`. That number is computed by the SDK from an agreed read of
  the wallet, never taken from a node's refusal text, and an adjustment more
  than 50 units above the asked amount is not followed. `OnAmountTaken: varnir.AmountTakenNextFree` opts in to using
  that amount: it sets `invoice.AmountAdjusted`, and **the payer must pay
  `invoice.Amount`**, which differs from what you asked.
* **Agreed reads.** The pay-to address, the owner and the network of a wallet,
  and the next free amount, come from the wallet's ledger state read with
  `Options.NodeReadQuorum` nodes agreeing, never from the gateway's wallet
  listing or a node's refusal text. That is only as strong as the quorum: the
  default is 1 (one node), so set `NodeReadQuorum` to 2 or more where a lying
  node is a concern. Invoice reads never use `NodeReadGatewayFallback`. A single agreeing
  node is allowed only when `Options.InvoicesContract` is the testnet's id, or
  with `Options.AllowSingleNodeInvoiceReads` (only for a private dev/test
  ledger); everywhere else they need at least 2 agreeing nodes, and
  `CreateInvoice`/`CancelInvoice` refuse (`ErrValidation`) with fewer than 2
  `LedgerNodes`. Host names are never used to guess a testnet. A wallet
  whose state cannot be read is not signed for; right after a claim on a lagging
  node, retry with `WalletID` (the error names it).
* **Expiry.** `ExpiresIn` or `ExpiresAt` (ms); at most 30 days on the ledger's
  clock, 30 days minus an hour by default. A wallet holds at most 20 open
  invoices by default.
* **Retrying after a lost reply.** `FixedExpireAt` (ms, a few minutes ahead, at
  most 30 minutes) is the retry token and it is the invoice's expiry
  (`ExpiresAt` is refused with it). Pass it from the start on any call that may
  need a retry, and make it **unique per logical request** (add random
  milliseconds; a bare timestamp is not enough). If a call fails with
  `ErrNodeUnreachable` or `ErrOutcomeUnknown` the invoice may exist (with a
  token; without one see the last sentence of this item). Call again
  with the same arguments and mode (the same `Chain` or `WalletID`;
  `NewWallet` is refused with a token) and the same `FixedExpireAt`: the SDK
  scans all open entries of your candidate wallets for your own invoice with
  that expiry and returns it (registered again, last write wins) instead of
  creating another. A hit at an amount that cannot be this request's (lower,
  or any other in refuse mode) is another request that reused the token:
  `ErrValidation`. A different `WalletID`, `ExpiresIn`, mode or amount is a new
  request. A call with a token never claims a wallet: with none usable it is
  `ErrValidation` ("claim one with `CreateWallet()` and pass `WalletID`"; a
  failure after a claim carries `Error.WalletID`). **Known
  limit:** a node that timed out can still commit the first transaction until
  the token has passed. The fully safe recipe is to wait until `FixedExpireAt`
  has passed by 25 minutes (a node's contract run timeout plus 5 minutes, plus
  a minute for clock skew), then call with the same token. A token in the past
  runs the lookup only (nothing is signed) and returns the invoice found; a
  miss is `ErrOutcomeUnknown` naming the time to wait until, and only after
  that time `ErrNotFound` ("no OPEN invoice exists under this token"): that does
  not mean nothing was committed (the invoice may have been paid, cancelled or
  expired, which the open index cannot show), so check `ListInvoices` and your
  payments, and create again with a new token only if no invoice for that order
  exists.
  Without a token there is no lookup: a refusal that follows a node that
  timed out, and a submit where every node failed, are both `ErrOutcomeUnknown`
  (never a retryable `ErrNodeUnreachable`: calling again in `AmountTakenNextFree`
  mode would create a duplicate at the next amount). Check `ListInvoices` and
  the wallet's open entries, do not retry blindly, and pass `FixedExpireAt` from
  the start if you may retry.
* **"Transaction Exists" on a retry** (not yet proven live). A retry whose
  rebuilt create is identical to the first (same token, wallet and amount;
  classical keys at any network build, every key from build 51103) is refused
  by the ledger as `Transaction Exists`. That is never a plain refusal: with
  the token the SDK re-reads the wallet, then computes the entry's two possible
  umids (sha256 of the `$tx` bytes it sent, and of the whole entry as sent:
  the client cannot know the nodes' build) and reads the invoice each names
  with the agreed read. Yours and open: it is returned and registered. Yours
  and paid, cancelled or expired: `ErrAlreadySettled` with the invoice's id on
  `Error.InvoiceID` (a new invoice for a new order needs a new
  `FixedExpireAt`). Anything else, or no token: `ErrOutcomeUnknown`. The same
  lookup runs when the refusal follows a node that timed out. A retry makes
  no second invoice when the rebuilt create is identical (same token, wallet and
  amount; classical keys at any build, every key at build 51103 or more).
* **Deposit minimum** (not yet proven live). An invoice is paid by one deposit
  of the exact amount, and a deposit below its asset's minimum is never
  credited, so an amount below it is `ErrValidation` ("The minimum payment on
  Tron Nile is 0.1 TRX. ... Nothing was signed.") before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first).
  These are the published defaults of `@varnir/network-codes`
  (deposit-minimum.ts): about US$1 of a native coin (a small fixed amount on a
  testnet), one whole unit of a dollar stablecoin (USDT, Tether, USDC, VUSDC,
  any case, at the token's decimals); any other token, Bitcoin and Solana are
  not gated. A gateway's own override is server config the SDK cannot see.
* **Token registry.** A token invoice signs the token's address and decimals,
  so both are read from the on-ledger registry (`Options.TokenRegistryStream`)
  through the same agreed invoice read as the wallet, never from the gateway.
  An unreadable registry is a retryable `ErrNodeUnreachable` and nothing is
  signed; a disabled token, one without decimals, or a symbol with more than one
  entry on the chain (give its address) is `ErrValidation`.
* **Display copy.** If the scanner refuses it (a reference already in use) the
  invoice still exists and is payable: you get it back with
  `invoice.Registered == false` and `invoice.RegistrationError`; fix it and
  call `RegisterInvoice(ctx, invoice.ID, varnir.RegisterInvoiceOptions{...})`.
  Never create it again.
* **Cancel.** `CancelInvoice(ctx, invoice.ID)` builds, signs and sends the
  ledger `cancel`; the amount is free again at once. `ErrNotFound`,
  `ErrNotOwner` and `ErrAlreadySettled` are answered before anything is signed.
* **Pay.** `PayInvoice(ctx, invoice.ID)` pays an open hub or tenancy invoice
  from your balance (`Varnir.CryptoTransfer` `payinvoice`; needs
  `Options.TransferContract`). It is refused before signing as `ErrNotFound`,
  `ErrAlreadySettled`, `ErrValidation` (own or held invoice), or
  `ErrInsufficientBalance` (the amount plus a member's own tenancy fee). A
  tenancy invoice names its creator's shard (`$o.invoiceTenant`) and the result
  carries `ServiceFee` (about the most the invoice's tenancy takes), `PayerFee`
  and `Shards`. A tenancy MEMBER always pays tagged: automatically for the
  invoice's own tenancy, otherwise with `PayInvoiceOptions{Tenant: id}`
  (`ErrValidation` without it). `ErrTenantNeedsGateway` for a tenancy that signs
  every transfer itself; `ErrValidation` when the payment would need a
  co-signer's or the treasury's approval, or a governed key would pay tagged;
  `ErrNodeUnreachable` (retry) when the invoice's tenancy cannot price the
  payment now. `PayInvoiceOptions{AsMember: "refuse"}` is for a surface that
  cannot name a tenancy. Not yet proven live: the ledger switch is off.
* **Keys.** Only your own owner key (stake 100) may create or cancel an
  invoice on the ledger; a scoped `offledger` key with `invoices:create`
  cannot (`ErrNotOwner`).
* **Tenancy members: member-signed invoices** (not yet proven live). A member
  (an unexpired `tm` record on its own stream) of a tenancy in membership
  signing whose current invoice fee rule has `memberSigned: true` gets a
  tenancy invoice it signs itself: the SDK reads its stream and the tenancy
  with the agreed read, snapshots the fee terms that apply now
  (`InvoiceTermsFor`), names its shard as an unsigned `$o.tenant`, adds
  `$r.tenant` and an `$expire` within the hour (the token, or 3 minutes), and
  sends it through the tenancy family's entry node. `invoice.Tenant` carries
  the tenancy, the shard and the fees. A wallet carrying that tenancy's own
  deposit fee rule may take it; another tenancy's may not. Any other member is
  `ErrValidation` (the tenancy does not allow member-signed invoices; every
  invoice is member-signed, there is no gateway path); an older membership
  record or a tenancy that signs every transaction itself too. A revoked membership is `ErrTenantNotMember` (there is no membership
  lease), a sub-tenancy `ErrValidation`, a suspended
  one `ErrContractRejected`, an unreadable identity or tenancy a retryable
  `ErrNodeUnreachable`; nothing is signed in any of these. Without a token the
  tenancy is read before any wallet is claimed; with one only after the retry
  scan missed, so a retry finds its first invoice even if the tenancy has
  turned member-signed invoices off since.
* **"Nothing was signed."** An error says so only when the call signed
  nothing. After a create this call signed was refused (a full wallet, then no
  usable or an unreadable one), it says "Every create this call signed was
  refused, so nothing was committed." instead.
* `ListInvoices`, `GetInvoice` and the webhook helpers are unchanged.

### The scanner-only fallback

`CreateScannerInvoice` (`CreateScannerInvoiceOptions{Wallets: ...}` or
`NewWallets: &varnir.CreateInvoiceNewWallets{Chains: ...}`) is the old
`POST /api/invoices` path: a row in the scanner's database, nothing on the
ledger. Use it only where the scanner has not switched invoices onto the
ledger, i.e. a client with no `InvoicesContract`. A scanner that has switched (testnet, from 2026-11-26) answers it
`INVOICE_ON_LEDGER`. It is explicit rather than an automatic fallback so a
deployment never drifts back to scanner-decided payments unnoticed.

## Verifying webhooks

Standalone — only the webhook secret, no `Client`:

```go
raw, _ := io.ReadAll(r.Body) // the RAW body, before any JSON parsing
if !varnir.VerifyWebhookRequest(secret, raw, r.Header) {
    http.Error(w, "unauthorized", http.StatusUnauthorized)
    return
}
```

`VerifyWebhookSignature(secret, body, timestamp, signature, opts...)` takes
the header values directly. `body` is a `string` or `[]byte` (bytes are
never decoded). Checks: `X-Varnir-Timestamp` is unix seconds, digits only,
within `WebhookToleranceSeconds` (300) either way, inclusive;
`X-Varnir-Signature` is `v1=` + hex HMAC-SHA256 (Go's `crypto/hmac`) of
`"<timestamp>." + body`, compared in constant time. Returns `false`, never
panics. `WebhookVerifyOptions{ToleranceSeconds, Now}` overrides the window
and the clock (zero values mean the defaults). The header lookup is
case-insensitive, and a header sent twice counts as missing.

## What is here

| | |
|---|---|
| Amounts | `ToRaw` / `FromRaw`, string arithmetic only |
| Networks | aliases, ledger codes, native decimals and gas reserve |
| Keys | generation, phrase recovery, type detection, on-wire form, the Varnir identity hash |
| Onboarding | `Onboard` mints an identity and returns a client holding its owner key |
| Errors | the full stable code taxonomy, with classification, including `REPEAT_PAYMENT` |
| Transactions | every `$tx` shape, byte-identical to the reference |
| Signing | delegated, dispatching on the key's own tag |
| Transport | gateway failover, the commit-decides submission rule, and the signed `X-Varnir-*` API path |
| Client | per-token balances (`GetBalances`: reserved, available, held), tokens, send (with an optional payout speed), transfer, `WaitForTransfer` |
| Keys | `AddKey`, `AddKeyWithOptions` (every role, scopes, spend policy, expiry), `RemoveKey`, thresholds, `ListLedgerKeys`, `UseApiKey` / `UseOwnKey` |
| Holds | new-recipient holds: the hold on a send result, `GetTransferHold`, `SpeedUpTransfer`, `CancelHeldTransfer`, `GetWithdrawalHoldSetting`, `SetWithdrawalHold`, `LearnKnownAddresses` |
| Wallet check | `CheckWallet` (TronGrid read from this host, signed proxy fallback, Varnir.Plans credit hold), `QuoteWalletCheck`, `ListWalletChecks`, `GetWalletCheck`, `ShareWalletCheck`, `RevokeWalletCheckShare` |
| Recovery | social recovery with guardian identities (Varnir.Recovery, `identity-v1`): `SetupRecovery`, `UpdateRecovery` (`RecoveryUpdate{Revert: true}` drops a staged change), `DisableRecovery`, `CancelRecovery`, `AcknowledgeGuardian`, `GetRecoveryBond`, `BondRecovery`, `ReleaseRecoveryBond`, `StartRecovery` (with the payer), `ApproveRecovery`, `FinalizeRecovery`, `ExpireRecovery`, `GetRecovery`, `GetRecoveryConfig`, `RecoveryIDs`; the pure inputs (`Recovery*Input`, `RecoveryTxBody`) and helpers (`EffectiveRecoveryConfig`, `AcknowledgedGuardians`, `IsRecoveryProtected`, `RecoveryEpochOf`, `RecoveryBondSplit`, `RecoveryRefusal`). Sends go to `LedgerNodes`; reads need 2 agreeing nodes and fail `NODE_UNREACHABLE`, never "no recovery" |
| Helpers | `SignMessage` / `VerifyMessage` (Varnir Signed Message), `FindLookalike`, `PayoutStatus`, `ParsePlanLimit`, `AdvancedOfferedOn`, `MarketsAccessMessage`, `MembershipMasterOf`, `OrderNeedsApproval` |
| Tenants | `LeaveTenant`, the `Tenant` option on `TransferOnLedger`, node reads (`ReadStreamsFromNodes`, one node by default), `BuildMembershipTransfer`, entry-node routing |
| Treasury | proposals, pending approvals (and `WatchPendingApprovals`), confirm and void |
| Exchange | orders, fills, matches, cancels, swaps and market orders; approved orders (`PlaceOrder`, `ProposeOrder`, `ApproveOrder`, `VoidOrderProposal`, `ReleaseOrderHold`, `GetOrderProposal`, `ListPendingOrderApprovals`) |
| Commerce | wallets, invoices and webhooks, plus a standalone webhook signature verifier |

**Two base URLs.** `Nodes` are the minigate gateways, walked until one
answers. `ApiBaseUrl` is scanner-web's single origin, where the wallet,
invoice and webhook routes live, signed with `X-Varnir-*` headers over a
fixed route tag. That includes the reads: `ListInvoices` (and `GetInvoice`,
which filters it) is signed because identity ids are public, and an unsigned
read would expose any merchant's invoices; the key must be the identity's own
or an attached key granted `invoices:create`. A client without an `ApiBaseUrl` refuses those methods by name rather
than aiming them at a gateway.

**Phrase recovery covers both key types this SDK can use** — `ml-dsa-65`
through `activeledger-seed-v1`, `secp256k1` through the BIP-32 master scalar
— and the derivation is upstream's in both cases. secp256k1 used to be
refused here, because Varnir took one further BIP-32 step to the child at
`m/44'/1'/0'/0/0` and so answered differently from every other SDK; that step
is gone from Varnir's signing code, so a phrase now opens the same identity
everywhere. The cost, paid once while nothing was live: **a phrase issued
before that change opens a different identity now** — a private key is
unaffected, only a words-only backup. No phrase *generator*, in any
Activeledger SDK — keep the key.

**New-recipient withdrawal holds.** With the protection on, the first
payment to a recipient is debited but held for 24 hours: `SendResult.Hold` is
set and `Settled` is false. `WaitForTransfer` refuses a held payment at once
(`WITHDRAWAL_HELD`) rather than poll for a day; the client remembers the
holds its own sends reported. Speeding one up needs the owner key and the
emailed code; turning the protection off needs the owner key and takes 24
hours. The hold is off by default on the network: it is a kill switch in
`Varnir.CryptoTransfer`
([the new-recipient hold](https://docs.varnir.site/sdk/backends#payout-speed-and-the-new-recipient-hold)).

**Balances are derived.** `GetBalances` reads the identity stream, the token
registry and the order book, and returns one entry per partition with
`Reserved` (committed to this identity's own open orders), `Available` and
`Held` (in approved orders). A failed book read leaves `ReservedKnown` false
rather than failing the balances.

**What is still missing:** Falcon-512 signing (above). Everything else the
TypeScript client exposes is here; a few calls are shaped for Go rather than
copied (options structs instead of option objects, a context instead of an
abort signal, `RecoveryUpdate{Revert: true}` instead of `updateRecovery({revert:
true})`, `StartRecovery` as a package function). One difference is deliberate:
a book row that does not decode as an order is dropped, where the reference
passes it through. The recovery calls take guardian identities, as
Varnir.Recovery does; the old emailed-code calls (guardian emails, codes,
resends) are gone, and `testdata/recovery-guardian.json` pins every recovery input,
statement and request to the reference. Behaviour that no shared
vector can check is marked `NOT PINNED` in the source and covered by this
package's own tests.

**The vectors pin the requests, not just the maths.** `testdata/requests.json`
records the verb, base URL, path, body and header names of every request the
reference client issues, and `requests_test.go` drives each method through a
fake transport and compares. A recorded method with no test case is a
failure, not a silence.

### Where methods run

`ListTransactions` is served by any gateway and does **not** need the
centralized scanner: the gateway answers from the scanner's D1 activity feed
when it can reach it, and from its own rolling ~7-day cache otherwise.
Balances, transfers, deposits and the order book are gateway answers too.
Only the scanner's API origin is a hard dependency — invoices, webhooks and
the wallet index are signed `X-Varnir-*` calls to it, with no gateway
fallback. The full picture is
[docs.varnir.site/sdk/backends](https://docs.varnir.site/sdk/backends).

## Three things to get right

**Amounts are strings, and there is no `float64` overload.** A `float64`
cannot hold 18 decimal places; at wei scale the rounding error is whole tokens.
Excess precision is an error rather than truncation — truncating moves a
different amount than the caller wrote.

**Field order is the contract.** Transactions are built with `al.Object`, whose
`Set` preserves insertion order, never a Go `map`, whose iteration order is
deliberately random. `$expire` is appended **last**; `onboard` and key-change
omit `$entry` **entirely**; an unsupplied optional field is **absent**, never
present-and-empty.

**`$sigs` is keyed by stream id**, never by the `$i` object key — keying it
`"owner"` fails with `Input Signature Incorrect`. Onboard is the one exception,
using the literal `"otk"` because no identity exists yet to key by.

## Bitcoin addresses

Check a Bitcoin address before paying it. Networks are `btc`, `btc-testnet4` and `btc-regtest`; anything else, an address for the other network, a bad checksum or a witness version we do not pay is refused with `VALIDATION`. Bech32 comes back lower-case. Amounts need nothing new: Bitcoin is 8 decimal places, so `"0.0001"` is `"10000"` satoshis, and `send()` returns the ledger `umid` as on every chain (core contract section 5.1). `send()` itself refuses a destination that is not valid for the requested network (EVM with its EIP-55 checksum, Tron, Bitcoin) with `VALIDATION`, before the Varnir-known lookup and before anything is signed (section 5.2). The cases are generated from the TypeScript reference.

```go
ok := varnir.IsValidBtcAddress("btc-testnet4", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx") // true
canonical, err := varnir.NormaliseBtcAddress("btc-testnet4", "TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX") // lower-case
family, _ := varnir.NetworkFamily("btc-testnet4") // "bitcoin", even while the network is disabled
```

## Build and test

```bash
go build ./...
go test ./...
```

The tests read the shared golden vectors, generated from the TypeScript
reference client, so this SDK is pinned to the same bytes, amounts and error
codes as every other Varnir SDK. They are read from `testdata/`.

## Related docs

- [SDK core contract][core]: the language-agnostic spec every port implements
- [Go guide](https://docs.varnir.site/sdk/go): the public guide for this SDK
- [SDK overview and backends](https://docs.varnir.site/sdk/backends)
- [`CHANGELOG.md`](CHANGELOG.md)

## Licence

Licensed under the MIT licence; see [`LICENSE`](LICENSE).

[ts]: https://www.npmjs.com/package/@varnir/chain-client
[py]: https://docs.varnir.site/sdk/python
[net]: https://docs.varnir.site/sdk/dotnet
[jvm]: https://docs.varnir.site/sdk/kotlin
[core]: https://docs.varnir.site/sdk/core-contract
[algo]: https://github.com/activeledger/SDK-Golang
[php]: https://docs.varnir.site/sdk/php
[rust]: https://docs.varnir.site/sdk/rust
[dart]: https://docs.varnir.site/sdk/dart
[swift]: https://docs.varnir.site/sdk/swift

## Tenancy members: the shard and the optional fee cap

When this identity's own membership record names a tenancy that is live, not
stopped, signs in `membership` mode and still counts it a member (the ledger's
own rule), `TransferOnLedger` and `Send` name that tenancy's one valid shard for it, so the ledger
can take the tenancy's fee in the same transaction. Anyone else (no record, a
record without the tenancy id, a revoked membership, a stopped or `live`
tenancy) sends exactly as before. A tenancy you name yourself (`Tenant`) works
as before.

The fee cap `MaxTenantFee` is **optional and highly recommended**: pass the fee you
showed the user, in the asset's smallest unit.

- No cap: the send processes, unless the fee is above 3% of the amount or the
  tenancy raised its fee a few minutes ago (then it is refused until a cap is
  signed).
- Fee at or below the cap: the send processes.
- Fee above the cap: the send fails. A cap below the fee the SDK quotes is
  refused before anything is signed.

While the ledger's tag-free fee switch is off, a send the SDK tagged on its own
that the ledger refuses only for that reason is sent once more untagged, as
before (never after a transport failure, when the first send may have
committed), and the client then sends untagged for a few minutes without
reading the tenancy (in memory only; a change in the membership record ends
it). A tenancy whose fee config the SDK cannot use is sent untagged too: the
ledger decides.
