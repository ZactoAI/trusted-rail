#!/usr/bin/env python3
"""Writes Hyperliquid's adapters: hyperliquid.json (mainnet), hyperliquid-testnet.json
and hyperliquid-user-signing.json, in enforce/adapters/exchange/.

    scripts/hyperliquid_adapters.py [--meta DIR]

Every action a Hyperliquid account can send is typed, so a mandate decides it; none is
refused for not being read. The one refusal is a TWAP, which states no price, so its value
can't be read: an agent sends timed orders with a price instead. The two networks share
their actions and differ in host, chain name and tables, which come from each network's
/info (`meta`, `spotMeta`, `perpDexs`, and `meta` of every builder dex), or from the files
`<network>-meta.json`, `-spotMeta.json`, `-perpDexs.json` and `-dexmeta.json` in DIR.

What an action becomes:
- an order (`order`, `modify`, and in a batch each of them) is `order.place`, valued at
  price times size in its quote currency; a batch is one action listing its `orders`, with
  their total `amount_micro`;
- `cancel`, `cancelByCloid`, `scheduleCancel`, `twapCancel` and `noop` are `order.cancel`;
- `updateLeverage` and `topUpIsolatedOnlyMargin` are `position.leverage`, and
  `updateIsolatedMargin` is `position.margin`;
- money sent to another address (`usdSend`, `spotSend`, `withdraw3`, `sendAsset`, a vault
  deposit) is `token.transfer` on chain `hyperliquid` (or `hyperliquid-testnet`);
- money moved within the account (spot and perps, sub-accounts, a vault withdrawal,
  staking) is `funds.move`;
- anything else (agents, builder fees, sub-accounts, multi-sig, referrer, deploys,
  validator actions, settings) is `account.change`, its `kind` the action's type.
"""
import argparse
import json
import pathlib
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "enforce" / "adapters" / "exchange"
NETWORKS = {
    "mainnet": {"host": "api.hyperliquid.xyz", "chain": "hyperliquid", "id": "hyperliquid", "chain_name": "Mainnet"},
    "testnet": {"host": "api.hyperliquid-testnet.xyz", "chain": "hyperliquid-testnet", "id": "hyperliquid-testnet",
                "chain_name": "Testnet"},
}
FLAGS = {
    "sides": {"true": "buy", "false": "sell"},
    "yes_no": {"true": "yes", "false": "no"},
    "margin_modes": {"true": "cross", "false": "isolated"},
    "class_moves": {"true": "spot_to_perps", "false": "perps_to_spot"},
    "order_types": {"Gtc": "limit", "Ioc": "ioc", "Alo": "post_only", "FrontendMarket": "market",
                    "LiquidationMarket": "market", "tp": "take_profit", "sl": "stop_loss"},
}


def info(host: str, body: dict):
    request = urllib.request.Request(f"https://{host}/info", data=json.dumps(body).encode(),
                                     headers={"content-type": "application/json"})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:
                return json.load(answer)
        except OSError:
            time.sleep(3 * (attempt + 1))
    raise SystemExit(f"{host}: /info {body['type']} did not answer")


def metadata(network: str, meta_dir: pathlib.Path | None) -> dict:
    if meta_dir:
        read = lambda name: json.loads((meta_dir / f"{network}-{name}.json").read_text())  # noqa: E731
        return {"meta": read("meta"), "spotMeta": read("spotMeta"), "dexmeta": read("dexmeta")}
    host = NETWORKS[network]["host"]
    dexes, dexmeta = info(host, {"type": "perpDexs"}), {}
    for i, dex in enumerate(dexes):
        if dex:
            dexmeta[str(i)] = {"name": dex["name"], "meta": info(host, {"type": "meta", "dex": dex["name"]})}
            time.sleep(0.4)
    return {"meta": info(host, {"type": "meta"}), "spotMeta": info(host, {"type": "spotMeta"}), "dexmeta": dexmeta}


def tables(m: dict) -> dict:
    """assets: asset number -> symbol; quotes: asset number -> the currency its prices are in;
    tokens: a spot token as transfers name it (NAME:tokenId) -> its name."""
    assets, quotes, price_keys, price_sources, markets = {}, {}, {}, {}, {}
    for i, perp in enumerate(m["meta"]["universe"]):
        assets[str(i)], quotes[str(i)] = perp["name"].lower(), "usdc"
        price_keys[str(i)], price_sources[str(i)], markets[str(i)] = perp["name"].lower(), "main", "perp"
    tokens = {t["index"]: t for t in m["spotMeta"]["tokens"]}
    for pair in m["spotMeta"]["universe"]:
        base, quote = (tokens[i]["name"] for i in pair["tokens"])
        asset = str(10000 + pair["index"])
        assets[asset], quotes[asset] = f"{base}/{quote}".lower(), quote.lower()
        # allMids names a spot pair as spotMeta does: `@<index>`, or PURR/USDC.
        price_keys[asset], price_sources[asset], markets[asset] = pair["name"].lower(), "main", "spot"
    for dex_index, dex in m["dexmeta"].items():
        for i, perp in enumerate(dex["meta"]["universe"]):
            asset = str(100000 + int(dex_index) * 10000 + i)
            # A builder dex quotes in its own collateral token.
            collateral = tokens.get(dex["meta"].get("collateralToken", 0), {"name": "USDC"})["name"]
            assets[asset], quotes[asset] = perp["name"].lower(), collateral.lower()
            price_keys[asset], price_sources[asset], markets[asset] = perp["name"].lower(), dex["name"], "perp"
    named = {f"{t['name']}:{t['tokenId']}": t["name"] for t in m["spotMeta"]["tokens"]}
    return {"assets": assets, "quotes": quotes, "price_keys": price_keys, "price_sources": price_sources,
            "markets": markets,
            "tokens": named, **FLAGS}


def reference_prices(t: dict) -> dict:
    """The mids of every market, read from /info: one read for the exchange's own markets and
    one for each builder dex. An order names its read (`price_source`) and its key in the
    answer (`price_key`)."""
    dexes = sorted(set(t["price_sources"].values()) - {"main"})
    # A TP/SL market order is filled within 10% of the market, whatever price it states.
    return {"method": "POST", "path": "/info", "trigger_slippage_bps": 1000,
            "sources": {"main": {"type": "allMids"}, **{d: {"type": "allMids", "dex": d} for d in dexes}}}


def order_fields(at: str) -> dict:
    """One order's parameters, its wire form at `at` (`/input/action/orders/0`, `/item`)."""
    return {
        "symbol": {"at": f"{at}/a", "as": "lookup", "table": "assets"},
        "side": {"at": f"{at}/b", "as": "lookup", "table": "sides"},
        "order_type": {"first": [f"{at}/t/trigger/tpsl", f"{at}/t/limit/tif"], "as": "lookup",
                       "table": "order_types"},
        "amount_micro": {"at": f"{at}/p", "as": "micro", "decimals": 0, "times": f"{at}/s"},
        "quantity_micro": {"at": f"{at}/s", "as": "micro", "decimals": 0},
        "limit_price_micro": {"at": f"{at}/p", "as": "micro", "decimals": 0},
        "trigger_price_micro": {"at": f"{at}/t/trigger/triggerPx", "as": "micro", "decimals": 0,
                                "default": "0", "or_zero": True},
        "reduce_only": {"at": f"{at}/r", "as": "lookup", "table": "yes_no", "default": "false"},
        "currency": {"at": f"{at}/a", "as": "lookup", "table": "quotes"},
        "price_key": {"at": f"{at}/a", "as": "lookup", "table": "price_keys"},
        "price_source": {"at": f"{at}/a", "as": "lookup", "table": "price_sources"},
        "market": {"at": f"{at}/a", "as": "lookup", "table": "markets"},
        "trigger_market": {"at": f"{at}/t/trigger/isMarket", "as": "lookup", "table": "yes_no", "default": "false"},
    }


def common(**extra) -> dict:
    return {"account": {"at": "/input/vaultAddress", "default": "main", "as": "lower"},
            "venue": {"at": "/request/host"}, "rail": {"const": "hyperliquid"}, **extra}


BUILDER = {"builder": {"at": "/input/action/builder/b", "as": "lower", "default": "none"},
           "builder_fee": {"at": "/input/action/builder/f", "default": "0"},
           "grouping": {"at": "/input/action/grouping", "default": "na"}}


def exchange(type_: str, *fields: dict) -> dict:
    return {"method": "POST", "path": "/exchange",
            "fields": [{"at": "/input/action/type", "is": [type_]}, *fields]}


def l1_actions(chain: str) -> list:
    """What a POST to /exchange becomes. User-signed actions come this way too, signed."""
    one = {"at": "/input/action/orders/1", "is": [None]}
    transfer = lambda **p: {"chain": {"const": chain}, **common(**p)}  # noqa: E731
    move = lambda kind, **p: {"kind": {"const": kind}, **common(**p)}  # noqa: E731
    return [
        {"when": {"method": "POST", "path": "/info"}, "pass": True},
        # Orders: one, or several decided as one action.
        {"when": exchange("order", one), "operation": "order.place", "resource": "symbol",
         "parameters": {**order_fields("/input/action/orders/0"), **BUILDER, **common()}},
        {"when": exchange("order"), "operation": "order.place", "resource": "symbol",
         "parameters": {"symbol": {"at": "/input/action/orders/0/a", "as": "lookup", "table": "assets"},
                        "orders": {"each": "/input/action/orders", "fields": order_fields("/item")},
                        "amount_micro": {"sum": ["orders", "amount_micro"]}, **BUILDER, **common()}},
        {"when": exchange("modify"), "operation": "order.place", "resource": "symbol",
         "parameters": {**order_fields("/input/action/order"), "replaces": {"at": "/input/action/oid"},
                        **common()}},
        {"when": exchange("batchModify"), "operation": "order.place", "resource": "symbol",
         "parameters": {"symbol": {"at": "/input/action/modifies/0/order/a", "as": "lookup", "table": "assets"},
                        "orders": {"each": "/input/action/modifies",
                                   "fields": {**order_fields("/item/order"), "replaces": {"at": "/item/oid"}}},
                        "amount_micro": {"sum": ["orders", "amount_micro"]}, **common()}},
        {"when": exchange("twapOrder"),
         "refuse": "a TWAP states no price, so its value can't be read: send timed orders with a price instead"},
        # Cancels.
        {"when": exchange("cancel"), "operation": "order.cancel", "resource": "order",
         "parameters": {"order": {"at": "/input/action/cancels/0/o"}, **common()}},
        {"when": exchange("cancelByCloid"), "operation": "order.cancel", "resource": "order",
         "parameters": {"order": {"at": "/input/action/cancels/0/cloid", "as": "lower"}, **common()}},
        {"when": exchange("scheduleCancel"), "operation": "order.cancel", "resource": "order",
         "parameters": {"order": {"const": "all"}, **common()}},
        {"when": exchange("twapCancel"), "operation": "order.cancel", "resource": "order",
         "parameters": {"order": {"at": "/input/action/t"}, **common()}},
        {"when": exchange("noop"), "operation": "order.cancel", "resource": "order",
         "parameters": {"order": {"const": "nonce"}, **common()}},
        # Positions.
        {"when": exchange("updateLeverage"), "operation": "position.leverage", "resource": "symbol",
         "parameters": {"symbol": {"at": "/input/action/asset", "as": "lookup", "table": "assets"},
                        "leverage": {"at": "/input/action/leverage", "as": "count"},
                        "margin": {"at": "/input/action/isCross", "as": "lookup", "table": "margin_modes"},
                        **common()}},
        {"when": exchange("topUpIsolatedOnlyMargin"), "operation": "position.leverage", "resource": "symbol",
         "parameters": {"symbol": {"at": "/input/action/asset", "as": "lookup", "table": "assets"},
                        "leverage": {"at": "/input/action/leverage"},
                        "margin": {"const": "isolated"}, **common()}},
        {"when": exchange("updateIsolatedMargin"), "operation": "position.margin", "resource": "symbol",
         "parameters": {"symbol": {"at": "/input/action/asset", "as": "lookup", "table": "assets"},
                        "side": {"at": "/input/action/isBuy", "as": "lookup", "table": "sides"},
                        "change_micro": {"at": "/input/action/ntli"}, **common()}},
        # Money to another address.
        {"when": exchange("usdSend"), "operation": "token.transfer", "resource": "recipient",
         "parameters": transfer(token={"const": "USDC"},
                                recipient={"at": "/input/action/destination", "as": "lower"},
                                amount_micro={"at": "/input/action/amount", "as": "micro", "decimals": 0})},
        {"when": exchange("spotSend"), "operation": "token.transfer", "resource": "recipient",
         "parameters": transfer(token={"at": "/input/action/token", "as": "lookup", "table": "tokens"},
                                recipient={"at": "/input/action/destination", "as": "lower"},
                                amount_micro={"at": "/input/action/amount", "as": "micro", "decimals": 0})},
        {"when": exchange("withdraw3"), "operation": "token.transfer", "resource": "recipient",
         "parameters": transfer(token={"const": "USDC"}, route={"const": "withdraw"},
                                recipient={"at": "/input/action/destination", "as": "lower"},
                                amount_micro={"at": "/input/action/amount", "as": "micro", "decimals": 0})},
        {"when": exchange("sendAsset"), "operation": "token.transfer", "resource": "recipient",
         "parameters": transfer(token={"at": "/input/action/token", "as": "lookup", "table": "tokens"},
                                recipient={"at": "/input/action/destination", "as": "lower"},
                                amount_micro={"at": "/input/action/amount", "as": "micro", "decimals": 0},
                                source_dex={"at": "/input/action/sourceDex", "default": "perps"},
                                destination_dex={"at": "/input/action/destinationDex", "default": "perps"},
                                from_sub_account={"at": "/input/action/fromSubAccount", "default": "none",
                                                  "as": "lower"})},
        {"when": exchange("vaultTransfer", {"at": "/input/action/isDeposit", "is": [True]}),
         "operation": "token.transfer", "resource": "recipient",
         "parameters": transfer(token={"const": "USDC"}, route={"const": "vault"},
                                recipient={"at": "/input/action/vaultAddress", "as": "lower"},
                                amount_micro={"at": "/input/action/usd", "as": "micro", "decimals": 6})},
        # Money moved within the account.
        {"when": exchange("vaultTransfer"), "operation": "funds.move", "resource": "kind",
         "parameters": move("vault_withdraw", counterparty={"at": "/input/action/vaultAddress", "as": "lower"},
                            amount={"at": "/input/action/usd"})},
        {"when": exchange("usdClassTransfer"), "operation": "funds.move", "resource": "kind",
         "parameters": {"kind": {"at": "/input/action/toPerp", "as": "lookup", "table": "class_moves"},
                        "amount": {"at": "/input/action/amount"}, **common()}},
        {"when": exchange("subAccountTransfer", {"at": "/input/action/isDeposit", "is": [True]}),
         "operation": "funds.move", "resource": "kind",
         "parameters": move("sub_account_deposit", counterparty={"at": "/input/action/subAccountUser", "as": "lower"},
                            amount={"at": "/input/action/usd"})},
        {"when": exchange("subAccountTransfer"), "operation": "funds.move", "resource": "kind",
         "parameters": move("sub_account_withdraw", counterparty={"at": "/input/action/subAccountUser", "as": "lower"},
                            amount={"at": "/input/action/usd"})},
        {"when": exchange("subAccountSpotTransfer", {"at": "/input/action/isDeposit", "is": [True]}),
         "operation": "funds.move", "resource": "kind",
         "parameters": move("sub_account_deposit", counterparty={"at": "/input/action/subAccountUser", "as": "lower"},
                            token={"at": "/input/action/token", "as": "lookup", "table": "tokens"},
                            amount={"at": "/input/action/amount"})},
        {"when": exchange("subAccountSpotTransfer"), "operation": "funds.move", "resource": "kind",
         "parameters": move("sub_account_withdraw", counterparty={"at": "/input/action/subAccountUser", "as": "lower"},
                            token={"at": "/input/action/token", "as": "lookup", "table": "tokens"},
                            amount={"at": "/input/action/amount"})},
        {"when": exchange("tokenDelegate", {"at": "/input/action/isUndelegate", "is": [True]}),
         "operation": "funds.move", "resource": "kind",
         "parameters": move("stake_undelegate", counterparty={"at": "/input/action/validator", "as": "lower"},
                            amount={"at": "/input/action/wei"})},
        {"when": exchange("tokenDelegate"), "operation": "funds.move", "resource": "kind",
         "parameters": move("stake_delegate", counterparty={"at": "/input/action/validator", "as": "lower"},
                            amount={"at": "/input/action/wei"})},
        {"when": exchange("cDeposit"), "operation": "funds.move", "resource": "kind",
         "parameters": move("stake_deposit", amount={"at": "/input/action/wei"})},
        {"when": exchange("cWithdraw"), "operation": "funds.move", "resource": "kind",
         "parameters": move("stake_withdraw", amount={"at": "/input/action/wei"})},
        # Account control and settings.
        {"when": exchange("approveAgent"), "operation": "account.change", "resource": "kind",
         "parameters": {"kind": {"const": "approveAgent"},
                        "agent": {"at": "/input/action/agentAddress", "as": "lower"},
                        "agent_name": {"at": "/input/action/agentName", "default": "none"}, **common()}},
        {"when": exchange("approveBuilderFee"), "operation": "account.change", "resource": "kind",
         "parameters": {"kind": {"const": "approveBuilderFee"},
                        "builder": {"at": "/input/action/builder", "as": "lower"},
                        "max_fee_rate": {"at": "/input/action/maxFeeRate"}, **common()}},
        {"when": {"method": "POST", "path": "/exchange",
                  "fields": [{"at": "/input/action/type", "matches": "[A-Za-z0-9]{1,64}"}]},
         "operation": "account.change", "resource": "kind",
         "parameters": {"kind": {"at": "/input/action/type"}, **common()}},
    ]


USER_SIGNED = [
    # (primary type, action) for the user-signed actions, as the SDK signs them.
    ("UsdSend", "usdSend"), ("SpotSend", "spotSend"), ("Withdraw", "withdraw3"),
    ("UsdClassTransfer", "usdClassTransfer"), ("SendAsset", "sendAsset"),
    ("ApproveAgent", "approveAgent"), ("ApproveBuilderFee", "approveBuilderFee"),
    ("TokenDelegate", "tokenDelegate"), ("CDeposit", "cDeposit"), ("CWithdraw", "cWithdraw"),
    ("ConvertToMultiSigUser", "convertToMultiSigUser"), ("SendMultiSig", "multiSig"),
    ("UserDexAbstraction", "userDexAbstraction"), ("UserSetAbstraction", "userSetAbstraction"),
]


def user_signing(both: dict) -> dict:
    """Typed data to sign a user-signed action: typed from its message, as the /exchange
    request it signs would be, on the network its hyperliquidChain names."""
    hosts = {n["chain_name"]: n["host"] for n in NETWORKS.values()}
    chains = {n["chain_name"]: n["chain"] for n in NETWORKS.values()}
    actions = []
    for primary, action_type in USER_SIGNED:
        for a in l1_actions("unused"):
            when = a.get("when", {})
            fields = when.get("fields", [])
            if not fields or fields[0].get("is") != [action_type] or "operation" not in a:
                continue
            # The action's own fields are the message's; the network is hyperliquidChain.
            text = json.dumps(a).replace("/input/action/", "/input/message/")
            typed = json.loads(text)
            extra = [{"at": f["at"].replace("/input/action/", "/input/message/"), "is": f["is"]}
                     for f in fields[1:]]
            typed["when"] = {"fields": [{"at": "/input/primary_type", "is": [f"HyperliquidTransaction:{primary}"]},
                                        *extra]}
            params = typed["parameters"]
            params["venue"] = {"at": "/input/message/hyperliquidChain", "as": "lookup", "table": "hosts"}
            params["account"] = {"const": "main"}
            if "chain" in params:
                params["chain"] = {"at": "/input/message/hyperliquidChain", "as": "lookup", "table": "chains"}
            actions.append(typed)
        if primary == "SendMultiSig":
            actions.append({"when": {"fields": [{"at": "/input/primary_type", "is": ["HyperliquidTransaction:SendMultiSig"]}]},
                            "operation": "account.change", "resource": "kind",
                            "parameters": {"kind": {"const": "multiSig"},
                                           "action_hash": {"at": "/input/message/multiSigActionHash", "as": "lower"},
                                           "venue": {"at": "/input/message/hyperliquidChain", "as": "lookup",
                                                     "table": "hosts"},
                                           "account": {"const": "main"}, "rail": {"const": "hyperliquid"}}})
    actions.append({"refuse": "a user-signed action of a type this adapter does not know"})
    tokens = {**both["mainnet"]["tokens"], **both["testnet"]["tokens"]}
    return {
        "id": "hyperliquid-user-signing", "category": "exchange",
        "summary": ("A request, to any signer, to sign a Hyperliquid user-signed action (transfers, withdrawals, "
                    "spot and perps moves, staking, agents, builder fees, multi-sig, settings), typed from its "
                    "message as the /exchange request it signs (hyperliquid.json), on the network its "
                    "hyperliquidChain names. Generated by scripts/hyperliquid_adapters.py."),
        "input": "typed_data_signature", "domain": {"name": "HyperliquidSignTransaction"},
        "tables": {"hosts": hosts, "chains": chains, "tokens": tokens, **FLAGS},
        "actions": actions,
    }


def adapter(network: str, t: dict) -> dict:
    n = NETWORKS[network]
    where = "mainnet" if network == "mainnet" else "testnet, with testnet's own asset numbers"
    return {
        "id": n["id"], "category": "exchange",
        "summary": (f"Hyperliquid's API on {where}. Every action an account sends is typed. Orders (one, a batch "
                    "decided as one action, a modify) are order.place, valued at price times size in the "
                    "quote currency of the asset its number names (table assets: perpetuals, spot pairs and "
                    "builder dexes' perpetuals, from the exchange's meta, whose numbers only ever grow); "
                    "cancels are order.cancel; leverage and isolated margin are position.leverage and "
                    f"position.margin; money sent to another address is token.transfer on chain {n['chain']}; "
                    "money moved within the account is funds.move; anything else is account.change, its kind "
                    "the action's type. A TWAP is refused: it states no price. Reads (/info) pass. A sell is "
                    "worth its size at the higher of its own price and the market's mid (reference_prices: "
                    "allMids, which the caller reads and gives to `price`). Generated "
                    "by scripts/hyperliquid_adapters.py."),
        "input": "json", "hosts": [n["host"]], "unmatched": "refuse",
        "tables": {k: v for k, v in t.items() if k != "tokens"} | {"tokens": t["tokens"]},
        "reference_prices": reference_prices(t),
        "actions": l1_actions(n["chain"]),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--meta", type=pathlib.Path, help="read the networks' metadata from here")
    args = parser.parse_args()
    both = {network: tables(metadata(network, args.meta)) for network in NETWORKS}
    for network, t in both.items():
        name = "hyperliquid.json" if network == "mainnet" else "hyperliquid-testnet.json"
        (OUT / name).write_text(json.dumps(adapter(network, t), indent=1) + "\n")
    (OUT / "hyperliquid-user-signing.json").write_text(json.dumps(user_signing(both), indent=1) + "\n")
    for name in ("hyperliquid.json", "hyperliquid-testnet.json", "hyperliquid-user-signing.json"):
        print(name, (OUT / name).stat().st_size, "bytes")


if __name__ == "__main__":
    main()
