# Action definitions

What an observed request becomes, for the mandate. They are grouped by industry: one folder per
category, one file per API in the folder of its category, and `common.json` for what they share.
They are loaded with `Adapters::builtin()` (compiled in) or `Adapters::from_dir`, and a
definition that does not check out, or sits in another category's folder, is refused when it is
loaded. Adding an API is a JSON file in its category's folder, an entry in `BUILTIN`
(`src/lib.rs`) if it ships built in, and a test.

```
adapters/
  common.json                 categories, sensitive hosts by category, chains, tokens
  broker/alpaca.json          Alpaca orders (stocks, crypto in USD), cancels, closes
  exchange/binance.json       Binance spot orders in USDT and USDC (USD on Binance.US), cancels
  exchange/hyperliquid.json   Hyperliquid: every action an account sends (generated)
  exchange/hyperliquid-testnet.json   the same on testnet, with its own asset numbers (generated)
  exchange/hyperliquid-user-signing.json   Hyperliquid's user-signed actions (generated)
  crypto/evm.json             signed EVM transactions, on any RPC host
  crypto/privy.json           Privy: sign-in passes, other signing refused (Hyperliquid: below)
  payments/stripe.json        Stripe transfers, payouts, refunds
  payments/x402.json          x402 version 2 payments, on any host
  payments/x402-v1.json       x402 version 1, refused
  security/model-requests.json  model requests that would have a provider call a third party
```

| Category | ISIC Rev.5 | Built | Next | Actions |
|---|---|---|---|---|
| `crypto` | 6619 | `evm` | Solana, Bitcoin; custodian signing (Privy, Turnkey, CDP); signed orders and permits (Permit2, CoW Swap, 0x) | `token.transfer`, `token.approve`, `contract.call`, `sign.typed_data` |
| `exchange` | 6611, 6612 | `binance` (spot), `hyperliquid` and `hyperliquid-testnet` (every action: perpetuals, spot, builder dexes, transfers, account changes); sensitive hosts (futures, Binance's testnets, WebSocket APIs, Coinbase, Kraken, Bybit, OKX) | OKX, Bybit, Coinbase, Kraken; Binance futures | `order.place`, `order.cancel`, `position.leverage`, `position.margin`; withdrawals and transfers as `token.transfer`; moves within an account as `funds.move`; account control and settings as `account.change` |
| `broker` | 6612 | `alpaca`; sensitive hosts (Alpaca Broker API, Tradier, tastytrade, Schwab, IBKR, Robinhood) | IBKR, Tradier | `order.place`, `order.cancel`, `position.close`; cash out as `payment` |
| `bank` | 641 | Sensitive hosts only (Wise) | Plaid Transfer, Modern Treasury, open banking | `payment` |
| `payments` | 6619 | `stripe`, `x402`, `x402-v1`; sensitive hosts (PayPal, Square, Adyen) | PayPal, Square, Adyen; card authorization | `payment`, `refund`, `x402.pay`, `card.spend` |
| `commerce` | 47, 4790, 5232, 5540, 79 | None | Payment-provider checkout hosts; Shopify, Amazon SP-API, Duffel | `purchase`, `store.change` |
| `ads` | 7310 | None | Google Ads, Meta Ads | `ad.budget` |
| `content` | 58, 59, 60 | None | X, YouTube, WordPress | `content.publish` |
| `comms` | 61 | None | Email and SMS APIs (SendGrid, Twilio) | `message.send` |
| `cloud` | 6310 | None | AWS, GCP, Hetzner, domain registrars | `resource.create` |
| `security` | none | `model-requests` | Account control and persistent channels, refused in every category | refusals |

A category with nothing built still gets a decision: its writes are ordinary `http.request`
actions, which a mandate's host and tool limits apply to, unless its hosts are listed as
sensitive, when they are refused.

## `common.json`

| Field | Meaning |
|---|---|
| `categories` | Category id → `{name, isic}`: what kind of service an adapter or host is, and the nearest [ISIC Rev.5](https://unstats.un.org/unsd/classifications/Econ/isic) codes (the UN industry classification), so others can map ours. The ids are shared with ClawUp's mandate templates |
| `sensitive_hosts` | Category → hosts that can move money or act for the owner. A write to one that no adapter types is refused, naming the category. An adapter's own `hosts` count too, in its category |
| `chains` | `{id, name, native}`: chain ids as mandates name them, and each chain's native token |
| `tokens` | `{chain, address, symbol, decimals}`: tokens whose amounts can be put in millionths |

The categories: `crypto` (on-chain), `exchange` (crypto exchanges), `broker`, `bank`,
`payments`, `commerce`, `ads`, `content`, `comms`, `cloud`, and `security` for what applies to
every category. ISIC has no class for crypto-assets or payment processing, so `crypto` and
`payments` take the nearest, 6619 (other activities auxiliary to financial services);
`security` has none.

## An adapter

| Field | Meaning |
|---|---|
| `id` | Letters, digits and dashes; prefixes every refusal it gives |
| `category` | One of `common.json`'s categories |
| `input` | `form` (the body's fields and the query's together; a field given twice, in either or across both, is refused) or `json` (a body, on `hosts`; reads pass unread), `header_json` (base64 JSON in `header`, on any host), `jsonrpc_raw_transaction` (a signed EVM transaction in a call named in `methods`, on any host; `refuse_methods` are refused outright), `typed_data_signature` (a request, on any host, to sign EIP-712 typed data whose domain has the fields in `domain`; see [Signing a hash of a payload](#signing-a-hash-of-a-payload)) |
| `domain` | For `typed_data_signature`: the typed data's domain fields it covers, each equal (a chain id as a number, decimal text or hex alike) |
| `signed_payload` | For `typed_data_signature`: the recipe for a hash, in the typed data, of a payload the request must carry |
| `functions` | Function signatures, so `"as": "function"` can name a selector |
| `unmatched` | `refuse` (the default) or `pass`: what a covered request no action matches becomes |
| `tables` | Name → (key → value), for `"as": "lookup"`: names an API gives by number |
| `reference_prices` | For an exchange: a read of its own API that answers with current prices (`method`, `path`, `sources`: name → the read's JSON body, and optionally `trigger_slippage_bps`). An order names its read in `price_source` and its price's key in the answer (an object of decimal texts) in `price_key`. See "Reference prices" |
| `actions` | Tried in order; the first whose `when` holds decides |

Each action reads a document: `{"request": {"method", "host", "path", "segments", "query"}, "input": ...}`.
`segments` is the path split at `/` (`/v2/positions/NVDA` → `["v2", "positions", "NVDA"]`), so a
name in the path can be a parameter (`/request/segments/2`). A `json` request without a body
reads as `{}`. A field that is absent reads as `null`, so `[null]` in `is` or `in` matches it.
For a transaction, `input` is `{"method", "chain_id", "from", "to", "value", "data", "selector"}`
(`from` is the sender recovered from the signature; a signature that recovers none is refused), plus
`args` once `when.function` matches.

| Field | Meaning |
|---|---|
| `when` | `method`, `path` (`*` is one segment), `function` (a canonical signature, such as `transfer(address,uint256)`; any ABI argument types, read as JSON: addresses and bytes in lower-case hex, numbers as decimal text, lists as arrays), `fields` (`[{at, is, case}]` or `[{at, matches}]`, a regular expression). All must hold |
| `refuse` | Refuse what matches, for this reason. Or: |
| `pass` | `true`: let what matches through as an ordinary request, as for a query sent by `POST`. Or: |
| `operation`, `resource` | The action, and which of its parameters is the resource |
| `require` | `[{at, in, case, reason}]`, `[{at, matches, reason}]` (text that matches the regular expression, whole; at most 256 characters, linear-time, ASCII) or `[{same: [a, b], case, reason}]`: refused with `reason` unless it holds |
| `parameters` | Name → source. A source is one of `at` (a JSON pointer), `first` (the first pointer with a value) or `const`, with an optional `default`, and `as`; or a list (`each`); or a `sum` |

`as` reads the value: `text` (the default), `lower`, `count` (a positive whole number),
`lookup` (the value's text, a boolean's `true` or `false`, in the adapter's table named
`table`; refused if absent),
`micro` (millionths, from whole or decimal text in units of `decimals` or of the `token`'s,
rounded up), `token_symbol` (from `token` alone), `chain_name`, `native_symbol`, `function`.
`times` (a pointer, `micro` only) multiplies by the decimal there, as a quantity times a price,
rounding the product up. `or_zero` allows zero for `count` and `micro`. A value that is missing or cannot be read refuses
the request; nothing is guessed.

A list reads an array, so several things in one request (orders, say) are one action, decided
whole: `{"each": "<pointer>", "fields": {name: source}}` reads each of its 1 to 64 items into
an object of `fields`, whose pointers find the item at `/item`. `{"sum": [list, field]}` is the
sum of a whole-number field over a list parameter of the same action, such as the total value
of the orders.

## `broker/alpaca.json`

[Alpaca's Trading API](https://docs.alpaca.markets/reference/postorder), live
(`api.alpaca.markets`) and paper (`paper-api.alpaca.markets`): US stocks and crypto. Every order
is typed as `order.place` on its symbol (lower case), with `side`, `order_type`, `venue` (the host,
so a mandate can tell paper from live) and `amount_micro`, its value in millionths of a US dollar:

| Order | `amount_micro` |
|---|---|
| `market` by `notional` | the notional |
| `limit` or `stop_limit` by `qty` | `qty` × `limit_price`, rounded up; also `quantity_micro` and `limit_price_micro` |
| `market`, `stop` or `trailing_stop` by `qty` | none: refused, since no price in the request bounds it. A position is closed with the close call instead |

Refused too: bracket, OCO, OTO and multi-leg orders (several orders in one request); options
symbols, asset ids, and crypto pairs not quoted in USD (their amounts are not in dollars);
replacing an order (`PATCH`: cancel and place a new one); exercising an option (it pays the
strike, which the request does not state); account settings (margin, shorting, options level);
withdrawal addresses. `DELETE /v2/orders[/{id}]` is `order.cancel` and `DELETE
/v2/positions[/{symbol}]` is `position.close` (`all` for every one). Any other write, watchlists
among them, is refused; reads pass. Alpaca's Broker API, which can move money out, has no adapter,
so its writes are refused as a sensitive host.

## `exchange/hyperliquid.json`

Hyperliquid's API on mainnet (`api.hyperliquid.xyz`). **Every action an account can send is
typed**, so a mandate decides it; only a TWAP is refused, since it states no price and so its
value can't be read (an agent sends timed orders with a price instead). `POST /info` (reads)
passes. Generated, with `hyperliquid-testnet.json` and `hyperliquid-user-signing.json`, by
`scripts/hyperliquid_adapters.py` from each network's `/info` (`meta`, `spotMeta`, `perpDexs`
and every builder dex's `meta`): edit the script, not the JSON.

| Action | Typed as |
|---|---|
| `order` with one order, `modify` | `order.place` on the asset its number names (table `assets`: perpetuals, spot pairs from 10000 as `base/quote`, builder dexes' perpetuals from 100000 as `dex:coin`; the numbers only ever grow), with `side`, `order_type` (`limit`, `ioc`, `post_only`, `market`, `take_profit`, `stop_loss`), `amount_micro` = price × size in the asset's quote `currency`, `quantity_micro`, `limit_price_micro`, `trigger_price_micro`, `reduce_only` (`yes` / `no`), `builder` and `builder_fee`, `grouping`, `account` (the `vaultAddress`, or `main`); a modify adds `replaces` |
| `order` with several, `batchModify` | one `order.place`: `orders` lists each as above, `amount_micro` is their total, the resource is the first one's symbol |
| `cancel`, `cancelByCloid`, `scheduleCancel`, `twapCancel`, `noop` | `order.cancel` |
| `updateLeverage`, `topUpIsolatedOnlyMargin` | `position.leverage` (`leverage`, `margin` `cross` / `isolated`) |
| `updateIsolatedMargin` | `position.margin` (`side`, `change_micro`) |
| `usdSend`, `spotSend`, `withdraw3`, `sendAsset`, a vault deposit | `token.transfer` on chain `hyperliquid`: `token` (spot tokens by name, from `NAME:tokenId`), `recipient`, `amount_micro` |
| `usdClassTransfer`, sub-account transfers, a vault withdrawal, staking (`tokenDelegate`, `cDeposit`, `cWithdraw`) | `funds.move`, its `kind` the move (`spot_to_perps`, `sub_account_deposit`, `vault_withdraw`, `stake_delegate`, …) |
| anything else: `approveAgent`, `approveBuilderFee`, `createSubAccount`, `convertToMultiSigUser`, `multiSig`, `setReferrer`, deploys, validator actions, settings | `account.change`, its `kind` the action's type (`approveAgent` adds `agent`, `approveBuilderFee` `builder` and `max_fee_rate`) |

Every Hyperliquid order has a limit price, market orders included (they are IOC limits, and a
market trigger's price is its slippage limit), so an order's value is always stated.

`exchange/hyperliquid-testnet.json` is the same adapter for testnet
(`api.hyperliquid-testnet.xyz`), which numbers its assets differently: only its host, its chain
name (`hyperliquid-testnet`) and its tables differ (a test holds the two to that), so an action
there is typed the same way, with the testnet host as its `venue`. A mandate that lists venues
tells the two networks apart by it.

## Signing a hash of a payload

Some typed data holds only a hash of what it authorizes, so a signer (Privy, Turnkey, a local
key) sees opaque bytes. Once signed, such an authorization can be sent from anywhere, so the
signature, not the send, is where it is decided. `common.json`'s `typed_data_requests` say where
a signing request carries typed data: Privy's form (`params.typed_data`) and a JSON-RPC
`eth_signTypedData*` call's second parameter. A `typed_data_signature` adapter covers the typed
data whose domain matches its `domain`, on any host. Its `input` is `{"domain", "primary_type",
"message"}`, and its actions refuse, or `check_payload`.

`check_payload` needs the adapter's `signed_payload`:

| Field | Meaning |
|---|---|
| `hash_at` | Where the hash is, in the document (`/input/message/...`) |
| `parts` | The bytes hashed, in order: each `{at, encode, width?, optional?}`, `at` a pointer into the payload, `encode` `msgpack` (keys in the order written), `u64be` (8 bytes) or `hex` (`width` bytes). `optional: {absent, prefix}` (hex) is written for an absent or null value, or before a present one |
| `digest` | `keccak256` |
| `as_request` | `{method, host, path}`: the payload, once it hashes to what is signed, is typed as the body of this request, by the adapter that covers it. An action with `check_payload` may give its own `as_request` in place of it, when the typed data says where it is sent (a network) |

The request carries the payload as JSON in base64 in an `x-signed-payload` header. Privy refuses
unknown fields in its RPC body, and its request signature covers only the body and its app id
header, so the header leaves what Privy checks untouched. A signer that takes extra body fields
may carry it as `signed_payload` in the body instead; both at once is refused. Refused: a
request without the payload (signing blind), one whose payload is not the one signed, and a key
given twice.

`exchange/hyperliquid-signing.json` is the one so far. Hyperliquid has an order signed as typed
data (domain `Exchange`, chain 1337, type `Agent`) whose message holds only `connectionId`. The
payload is the `/exchange` body without its signature (`{action, nonce, vaultAddress,
expiresAfter}`), with the action's keys in the order they were hashed; the recipe is the Python
SDK's `action_hash` (the action in msgpack, the nonce, the vault, the expiry, keccak256), and it
is typed as a `POST` to `api.hyperliquid.xyz/exchange` by `exchange/hyperliquid.json`. A testnet
action (`source` `b`) is typed as the same `POST` to `api.hyperliquid-testnet.xyz` (the
action's own `as_request`), by `exchange/hyperliquid-testnet.json`; the source is signed with
the hash, so a signature for one network is no use on the other. Any other source is refused.
Hyperliquid's user-signed actions (`HyperliquidSignTransaction`: transfers, withdrawals, spot
and perps moves, staking, agents, builder fees, multi-sig) carry their fields in the message
itself, so `exchange/hyperliquid-user-signing.json` types each from its message as the
`/exchange` request it signs, on the network its `hyperliquidChain` names. The `/exchange`
request is checked again when it is sent.

## `exchange/binance.json`

Binance spot (`api.binance.com` and its alternates) and Binance.US. Binance reads a field from
the query or the body (the query's when both), so both are read and a field given twice is
refused. `POST /api/v3/order` becomes `order.place` with its value in its quote asset: a market
order's `quoteOrderQty`, or `quantity` × `price` for a limit, limit-maker, stop-loss-limit or
take-profit-limit order. Only USDT and USDC pairs are typed (`currency` `usdt` or `usdc`), and
USD pairs on Binance.US (`usd`). Refused: an order whose value is not stated (market by
quantity, stop-loss or take-profit at market), pegged and trailing orders, other quote assets,
OCO, OTO and OTOCO lists and routed orders, replacing or amending an order, withdrawals and every
other `/sapi` write. Cancels (`DELETE /api/v3/order`, `/openOrders`, `/orderList`) are
`order.cancel`; test orders and user data streams pass. Futures (`fapi`, `dapi`, `papi`) and the
WebSocket API are sensitive hosts, refused.

## WebSockets

A WebSocket is a channel, not a request: what is sent over it never passes as a request the
mandate could decide, and exchanges take orders over them (Binance's WebSocket API,
Hyperliquid's `post`). So a WebSocket upgrade to a sensitive host, or to a host an adapter
covers, is refused. Market data streams are on other hosts (`stream.binance.com`) and pass.

## `security/model-requests.json`

Some tools a model provider runs itself, from its own servers: a remote MCP server or connector
the request names, a hosted shell or environment with network access, a stored agent or prompt
that carries them. Gateways do the same (LiteLLM, Portkey). Those calls never pass the proxy, so
they cannot be decided. Code in the sandbox that holds a model key can ask for them. These rules
refuse the model requests that ask. Our runtimes never send those fields.

| Field | Meaning |
|---|---|
| `model_hosts` | Hosts that serve model APIs (`*.` at the start for any subdomain). A write to one must be to an `endpoints` entry, with a readable JSON object body: not compressed, not over 8 MiB |
| `endpoints` | `{method, suffix}`: model endpoints, matched by the end of the path, since gateways keep the paths. A write to one on any host is a model request |
| `shapes` | Lists of pointers. A body with every pointer of one list is a model request, whatever its host and path |
| `refuse` | `[{present, reason}]` (a pointer, `*` for any array item or member, with a value), `[{at, is, case, reason}]`, or `[{header, contains, reason}]` (any header of that name, without case). Applied to every model request; header rules to every request |

A JSON key given twice in a model request is refused, since providers may read it differently.

## Reference prices

An order states its own price, and a sell priced far below the market is filled at the market:
it is worth more than it says (sell 1 BTC "at $1" is a sale of 1 BTC). Typing a request stays a
function of the request alone, so the price comes in a second step, from the exchange itself:

1. `Adapters::price_reads(&action)` lists the reads an `order.place` needs (`PriceRead`: host,
   method, path, body), one for each source its sells name. The host is the adapter's own.
2. The caller makes them over HTTPS and gives the answers to `price(action, &adapters, &answers)`.
3. Each sell is then worth at least its size at the price read (kept with every digit it was
   read with, so a price under a millionth counts), which is recorded as
   `reference_price_micro`; a list's `amount_micro` is the new total. A buy with a price of its
   own is left as it is: it is filled at its price or lower.

An order whose trigger fills at the market (`trigger_market` "yes") is not bounded by its own
price on either side. It is worth at least its size at the higher of its trigger price and the
price read, and a buy that much more by `trigger_slippage_bps` (Hyperliquid: 1000, the 10% its
TP/SL market orders may slip).

Such an order whose price was not read is refused, unless it can only reduce a position in a
perpetual (`reduce_only` "yes" and `market` "perp"), which keeps its stated value. A spot sale
reduces no position, so it has no such exception. Hyperliquid's adapters read `allMids`
(`/info`): one read for its own markets, one for each builder dex.
