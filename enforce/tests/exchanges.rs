//! The exchange adapters, Hyperliquid and Binance, and the WebSocket rule.
use serde_json::{json, Value};
use trusted_rail_enforce::{price, type_request, Adapters, Observed, PriceRead, Typed};

fn request<'a>(
    method: &'a str,
    host: &'a str,
    path: &'a str,
    query: &'a str,
    headers: &'a [(&'a str, &'a str)],
    body: &'a [u8],
) -> Typed {
    type_request(
        &Observed {
            method,
            scheme: "https",
            host,
            port: 443,
            path,
            query,
            binary: "/usr/bin/python3",
            headers,
            body,
        },
        &Adapters::builtin(),
    )
}

fn money(t: Typed) -> (String, String, Value) {
    match t {
        Typed::Money(a) => (a.operation, a.resource, a.parameters),
        other => panic!("expected money, got {other:?}"),
    }
}

fn refused(t: Typed) -> String {
    match t {
        Typed::Refused(r) => r,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// ---- Hyperliquid

const HL: &str = "api.hyperliquid.xyz";
const HL_TESTNET: &str = "api.hyperliquid-testnet.xyz";

fn exchange(action: Value) -> Typed {
    let body = json!({"action": action, "nonce": 1_732_000_000_000u64,
                      "signature": {"r": "0x1", "s": "0x2", "v": 27}, "vaultAddress": null});
    request(
        "POST",
        HL,
        "/exchange",
        "",
        &[],
        body.to_string().as_bytes(),
    )
}

fn hl_order(order: Value) -> Value {
    json!({"type": "order", "orders": [order], "grouping": "na"})
}

#[test]
fn a_hyperliquid_order_is_its_price_times_its_size_on_the_named_perpetual() {
    let (op, resource, p) = money(exchange(hl_order(json!({
        "a": 0, "b": true, "p": "97000.5", "s": "0.0125", "r": false,
        "t": {"limit": {"tif": "Gtc"}}
    }))));
    assert_eq!((op.as_str(), resource.as_str()), ("order.place", "btc"));
    // 97000.5 x 0.0125 = 1212.50625 USDC.
    assert_eq!(p["amount_micro"], 1_212_506_250u64);
    assert_eq!(p["side"], "buy");
    assert_eq!(p["currency"], "usdc");
    assert_eq!(p["account"], "main");
    // A sell, an IOC limit (how market orders are sent), and a limit trigger.
    let (_, resource, p) = money(exchange(hl_order(json!({
        "a": 1, "b": false, "p": "3500", "s": "2", "r": true, "t": {"limit": {"tif": "Ioc"}}
    }))));
    assert_eq!(
        (resource.as_str(), p["side"].as_str()),
        ("eth", Some("sell"))
    );
    assert_eq!(p["amount_micro"], 7_000_000_000u64);
    money(exchange(hl_order(json!({
        "a": 0, "b": false, "p": "90000", "s": "0.01", "r": true,
        "t": {"trigger": {"isMarket": false, "triggerPx": "90100", "tpsl": "sl"}}
    }))));
}

fn action(t: Typed) -> trusted_rail::action::Action {
    match t {
        Typed::Money(a) => a,
        other => panic!("expected money, got {other:?}"),
    }
}

/// A sell priced far below the market is filled at the market, so it is worth its
/// size at the exchange's own price; a buy is worth at most what it states.
#[test]
fn a_hyperliquid_sell_is_worth_its_size_at_the_higher_of_its_price_and_the_markets() {
    let adapters = Adapters::builtin();
    let order = |a: u64, buy: bool, p: &str, s: &str, reduce: bool| json!({"a": a, "b": buy, "p": p, "s": s, "r": reduce, "t": {"limit": {"tif": "Ioc"}}});
    let mids = |read: &PriceRead| {
        (
            read.clone(),
            json!({"BTC": "100000.5", "kPEPE": "0.01", "@1": "6.5"}),
        )
    };

    // A buy needs no read and is left as it is.
    let buy = action(exchange(hl_order(order(0, true, "1", "1", false))));
    assert!(adapters.price_reads(&buy).is_empty());
    assert_eq!(price(buy.clone(), &adapters, &[]), Typed::Money(buy));

    // Sell 1 BTC "at $1": one read, of the exchange's own host, and the order is
    // worth $100,000.50, not $1.
    let sell = action(exchange(hl_order(order(0, false, "1", "1", false))));
    assert_eq!(sell.parameters["amount_micro"], 1_000_000u64);
    let reads = adapters.price_reads(&sell);
    assert_eq!(
        reads,
        vec![PriceRead {
            host: HL.into(),
            method: "POST".into(),
            path: "/info".into(),
            body: json!({"type": "allMids"}),
        }]
    );
    let (_, _, p) = money(price(sell.clone(), &adapters, &[mids(&reads[0])]));
    assert_eq!(p["amount_micro"], 100_000_500_000u64);
    assert_eq!(p["reference_price_micro"], 100_000_500_000u64);
    assert_eq!(p["limit_price_micro"], 1_000_000u64);

    // Priced above the market, it keeps its own value; the price read is recorded.
    let high = action(exchange(hl_order(order(0, false, "120000", "0.5", false))));
    let (_, _, p) = money(price(high, &adapters, &[mids(&reads[0])]));
    assert_eq!(p["amount_micro"], 60_000_000_000u64);
    assert_eq!(p["reference_price_micro"], 100_000_500_000u64);

    // The price not read: a sell that opens is refused, one that only reduces is not.
    for answers in [
        vec![],
        vec![(reads[0].clone(), json!({"ETH": "3000"}))],
        vec![(reads[0].clone(), json!({"BTC": "0"}))],
    ] {
        assert!(refused(price(sell.clone(), &adapters, &answers)).contains("could not be read"));
    }
    let close = action(exchange(hl_order(order(0, false, "1", "1", true))));
    let (_, _, p) = money(price(close.clone(), &adapters, &[]));
    assert_eq!(p["amount_micro"], 1_000_000u64);
    assert!(p.get("reference_price_micro").is_none());
    let (_, _, p) = money(price(close, &adapters, &[mids(&reads[0])]));
    assert_eq!(p["amount_micro"], 100_000_500_000u64);
    // An answer to another read, or from another host, is not this one's.
    let mut other = mids(&reads[0]);
    other.0.host = HL_TESTNET.into();
    assert!(refused(price(sell.clone(), &adapters, &[other])).contains("could not be read"));

    // A batch: each sell is valued, a buy is not, and the total is theirs. A spot pair's
    // price is named by its index, a builder dex's is read from that dex.
    let batch = action(exchange(
        json!({"type": "order", "grouping": "na", "orders": [
            order(0, true, "100", "2", false),
            order(0, false, "1", "0.001", false),
            order(10001, false, "1", "10", false),
            order(110000, false, "5", "1", false),
        ]}),
    ));
    let reads = adapters.price_reads(&batch);
    assert_eq!(reads.len(), 2);
    assert_eq!(reads[1].body, json!({"type": "allMids", "dex": "xyz"}));
    let answers = [
        mids(&reads[0]),
        (reads[1].clone(), json!({"xyz:XYZ100": "25000"})),
    ];
    let (_, _, p) = money(price(batch, &adapters, &answers));
    let worth: Vec<u64> = p["orders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["amount_micro"].as_u64().unwrap())
        .collect();
    assert_eq!(
        worth,
        [200_000_000, 100_000_500, 65_000_000, 25_000_000_000]
    );
    assert_eq!(p["amount_micro"], worth.iter().sum::<u64>());

    // A price under a millionth keeps every digit: 1e9 of a token "at 0.00000001", whose
    // mid is 0.00000063, is worth $630, not $10; and 1e6 at 0.000007 with a mid of
    // 0.00000717 is worth $7.17, not $8.
    let main = &adapters.price_reads(&sell)[0];
    let tiny = (
        main.clone(),
        json!({"@33": "0.00000063", "@7": "0.00000717"}),
    );
    let dust = action(exchange(hl_order(order(
        10033,
        false,
        "0.00000001",
        "1000000000",
        false,
    ))));
    assert_eq!(dust.parameters["amount_micro"], 10_000_000u64);
    let (_, _, p) = money(price(dust, &adapters, std::slice::from_ref(&tiny)));
    assert_eq!(p["amount_micro"], 630_000_000u64);
    assert_eq!(p["reference_price_micro"], 1u64);
    let near = action(exchange(hl_order(order(
        10007, false, "0.000007", "1000000", false,
    ))));
    let (_, _, p) = money(price(near, &adapters, &[tiny]));
    assert_eq!(p["amount_micro"], 7_170_000u64);

    // A spot sale reduces no position: marked reduce-only, it is still refused when
    // its price was not read.
    let spot = action(exchange(hl_order(order(10001, false, "1", "10", true))));
    assert_eq!(spot.parameters["market"], "spot");
    assert!(refused(price(spot, &adapters, &[])).contains("could not be read"));

    // A trigger that fills at the market is not bounded by the order's own price, on
    // either side: it is worth its size at the higher of its trigger and the market,
    // and a buy 10% more.
    let stop = |buy: bool, trigger: &str, market: bool, reduce: bool| {
        action(exchange(hl_order(
            json!({"a": 0, "b": buy, "p": "1", "s": "1", "r": reduce,
            "t": {"trigger": {"isMarket": market, "triggerPx": trigger, "tpsl": "sl"}}}),
        )))
    };
    let buy = stop(true, "110000", true, false);
    assert_eq!(adapters.price_reads(&buy).len(), 1);
    let (_, _, p) = money(price(buy.clone(), &adapters, &[mids(main)]));
    assert_eq!(p["amount_micro"], 121_000_000_000u64);
    let (_, _, p) = money(price(
        stop(true, "90000", true, false),
        &adapters,
        &[mids(main)],
    ));
    assert_eq!(p["amount_micro"], 110_000_550_000u64);
    let (_, _, p) = money(price(
        stop(false, "110000", true, false),
        &adapters,
        &[mids(main)],
    ));
    assert_eq!(p["amount_micro"], 110_000_000_000u64);
    assert!(refused(price(buy, &adapters, &[])).contains("could not be read"));
    // One that only reduces a perpetual still goes through unread.
    money(price(stop(true, "110000", true, true), &adapters, &[]));
    // A trigger with a limit is a buy at its own price or lower: left as it is.
    let limit = stop(true, "110000", false, false);
    assert!(adapters.price_reads(&limit).is_empty());
    assert_eq!(price(limit.clone(), &adapters, &[]), Typed::Money(limit));

    // The testnet's orders are checked against the testnet's prices.
    let body =
        json!({"action": hl_order(order(0, false, "1", "1", false)), "nonce": 1, "signature": {}});
    let test = action(request(
        "POST",
        HL_TESTNET,
        "/exchange",
        "",
        &[],
        body.to_string().as_bytes(),
    ));
    assert_eq!(adapters.price_reads(&test)[0].host, HL_TESTNET);
    // Anything that is not an order is returned as it is.
    let leverage = action(exchange(
        json!({"type": "updateLeverage", "asset": 0, "isCross": true, "leverage": 3}),
    ));
    assert!(adapters.price_reads(&leverage).is_empty());
    assert_eq!(
        price(leverage.clone(), &adapters, &[]),
        Typed::Money(leverage)
    );
}

#[test]
fn every_hyperliquid_action_is_typed() {
    let order = json!({"a": 0, "b": true, "p": "100", "s": "2", "r": false, "t": {"limit": {"tif": "Gtc"}}});
    // Several orders are one action: each is listed, and their total is its value.
    let mut sell = order.clone();
    sell["b"] = json!(false);
    sell["r"] = json!(true);
    sell["t"] = json!({"trigger": {"isMarket": true, "triggerPx": "90", "tpsl": "sl"}});
    let two = json!({"type": "order", "orders": [order, sell], "grouping": "normalTpsl",
                     "builder": {"b": "0xABC", "f": 10}});
    let (op, resource, p) = money(exchange(two));
    assert_eq!((op.as_str(), resource.as_str()), ("order.place", "btc"));
    assert_eq!(p["amount_micro"], json!(400_000_000));
    assert_eq!(p["orders"][0]["side"], json!("buy"));
    assert_eq!(p["orders"][1]["side"], json!("sell"));
    assert_eq!(p["orders"][1]["reduce_only"], json!("yes"));
    assert_eq!(p["orders"][1]["order_type"], json!("stop_loss"));
    assert_eq!(p["orders"][1]["trigger_price_micro"], json!(90_000_000));
    assert_eq!(
        (p["grouping"].clone(), p["builder"].clone()),
        (json!("normalTpsl"), json!("0xabc"))
    );
    // A spot pair and a builder dex's perpetual, each in its quote currency.
    for (asset, symbol) in [(10_107, "hype/usdc"), (110_000, "xyz:xyz100")] {
        let mut o = order.clone();
        o["a"] = json!(asset);
        let (_, resource, p) = money(exchange(hl_order(o)));
        assert_eq!(
            (resource.as_str(), p["currency"].clone()),
            (symbol, json!("usdc"))
        );
    }
    let mut unknown = order.clone();
    unknown["a"] = json!(9_999);
    let reason = refused(exchange(hl_order(unknown)));
    assert!(reason.contains("9999 is not in its"), "{reason}");
    // A modify is an order that replaces one.
    let (op, _, p) = money(exchange(
        json!({"type": "modify", "oid": 7, "order": order}),
    ));
    assert_eq!(
        (op.as_str(), p["replaces"].clone()),
        ("order.place", json!("7"))
    );
    let (op, resource, p) = money(exchange(
        json!({"type": "updateLeverage", "asset": 0, "isCross": false, "leverage": 5}),
    ));
    assert_eq!(
        (op.as_str(), resource.as_str()),
        ("position.leverage", "btc")
    );
    assert_eq!(
        (p["leverage"].clone(), p["margin"].clone()),
        (json!(5), json!("isolated"))
    );
    // Money to another address is a transfer on Hyperliquid's chain.
    let to = "0x70F88B05FD0a80cC8F6742981668664017Fe41a5";
    for (action, token, amount) in [
        (
            json!({"type": "usdSend", "destination": to, "amount": "20", "time": 1}),
            "USDC",
            20_000_000,
        ),
        (
            json!({"type": "withdraw3", "destination": to, "amount": "5.5", "time": 1}),
            "USDC",
            5_500_000,
        ),
        (
            json!({"type": "spotSend", "destination": to, "amount": "1.25", "time": 1,
                "token": "USDC:0x6d1e7cde53ba9467b783cb7c530ce054"}),
            "USDC",
            1_250_000,
        ),
        (
            json!({"type": "vaultTransfer", "vaultAddress": to, "isDeposit": true, "usd": 3_000_000}),
            "USDC",
            3_000_000,
        ),
    ] {
        let (op, resource, p) = money(exchange(action));
        assert_eq!(
            (op.as_str(), resource.as_str()),
            ("token.transfer", to.to_lowercase().as_str())
        );
        assert_eq!(
            (
                p["chain"].clone(),
                p["token"].clone(),
                p["amount_micro"].clone()
            ),
            (json!("hyperliquid"), json!(token), json!(amount))
        );
    }
    // Within the account, and account changes, by kind.
    for (action, op, kind) in [
        (
            json!({"type": "usdClassTransfer", "amount": "20", "toPerp": true}),
            "funds.move",
            "spot_to_perps",
        ),
        (
            json!({"type": "vaultTransfer", "vaultAddress": to, "isDeposit": false, "usd": 1}),
            "funds.move",
            "vault_withdraw",
        ),
        (
            json!({"type": "approveAgent", "agentAddress": to, "agentName": "bot"}),
            "account.change",
            "approveAgent",
        ),
        (
            json!({"type": "createSubAccount", "name": "s"}),
            "account.change",
            "createSubAccount",
        ),
        (
            json!({"type": "somethingNew"}),
            "account.change",
            "somethingNew",
        ),
    ] {
        let (o, resource, _) = money(exchange(action));
        assert_eq!((o.as_str(), resource.as_str()), (op, kind));
    }
    // The one refusal: a TWAP states no price.
    let reason = refused(exchange(
        json!({"type": "twapOrder", "twap": {"a": 0, "b": true, "s": "1"}}),
    ));
    assert!(
        reason.starts_with("hyperliquid: ") && reason.contains("no price"),
        "{reason}"
    );
    // Cancels are typed; reads by POST pass.
    let (op, resource, _) = money(exchange(
        json!({"type": "cancel", "cancels": [{"a": 0, "o": 91490942}]}),
    ));
    assert_eq!(
        (op.as_str(), resource.as_str()),
        ("order.cancel", "91490942")
    );
    let (op, resource, _) = money(exchange(json!({"type": "scheduleCancel", "time": 1})));
    assert_eq!((op.as_str(), resource.as_str()), ("order.cancel", "all"));
    let read = json!({"type": "clearinghouseState", "user": "0xabc"}).to_string();
    assert!(matches!(
        request("POST", HL, "/info", "", &[], read.as_bytes()),
        Typed::Http(_)
    ));
    // Testnet numbers its assets differently: the same order is another coin
    // there, and its venue is the testnet host.
    let body = json!({"action": hl_order(order)}).to_string();
    let (op, resource, p) = money(request(
        "POST",
        HL_TESTNET,
        "/exchange",
        "",
        &[],
        body.as_bytes(),
    ));
    assert_eq!((op.as_str(), resource.as_str()), ("order.place", "sol"));
    assert_eq!(p["venue"], HL_TESTNET);
    // A read passes there too.
    assert!(matches!(
        request("POST", HL_TESTNET, "/info", "", &[], read.as_bytes()),
        Typed::Http(_)
    ));
}

// ---- Binance

const BN: &str = "api.binance.com";

fn binance(query: &str, body: &str) -> Typed {
    request("POST", BN, "/api/v3/order", query, &[], body.as_bytes())
}

#[test]
fn a_binance_order_is_typed_from_the_query_and_the_body_in_its_quote_asset() {
    // All in the query, as signed requests usually are.
    let (op, resource, p) = money(binance(
        "symbol=BTCUSDT&side=BUY&type=MARKET&quoteOrderQty=250.5&timestamp=1&signature=ab",
        "",
    ));
    assert_eq!((op.as_str(), resource.as_str()), ("order.place", "btcusdt"));
    assert_eq!(p["amount_micro"], 250_500_000u64);
    assert_eq!(p["currency"], "usdt");
    // Split between the body and the query; a limit order is quantity x price.
    let (_, resource, p) = money(binance(
        "timestamp=1&signature=ab",
        "symbol=ETHUSDC&side=SELL&type=LIMIT&timeInForce=GTC&quantity=0.5&price=3500.10",
    ));
    assert_eq!(resource, "ethusdc");
    assert_eq!(p["amount_micro"], 1_750_050_000u64);
    assert_eq!(
        (p["currency"].as_str(), p["side"].as_str()),
        (Some("usdc"), Some("sell"))
    );
    // USD pairs only on Binance.US.
    let (_, _, p) = money(request(
        "POST",
        "api.binance.us",
        "/api/v3/order",
        "symbol=BTCUSD&side=BUY&type=LIMIT_MAKER&quantity=0.001&price=90000",
        &[],
        b"",
    ));
    assert_eq!(
        (p["currency"].as_str(), p["amount_micro"].as_u64()),
        (Some("usd"), Some(90_000_000))
    );
}

#[test]
fn binance_orders_it_cannot_value_and_other_writes_are_refused() {
    for (query, why) in [
        (
            "symbol=BTCUSDT&side=BUY&type=MARKET&quantity=1",
            "not stated",
        ),
        (
            "symbol=BTCUSDT&side=SELL&type=STOP_LOSS&quantity=1&stopPrice=90000",
            "not stated",
        ),
        (
            "symbol=BTCUSDT&side=BUY&type=LIMIT&quantity=1&price=1&quoteOrderQty=1",
            "not both",
        ),
        (
            "symbol=BTCUSDT&side=BUY&type=LIMIT&quantity=1&price=1&pegPriceType=PRIMARY_PEG",
            "pegged",
        ),
        (
            "symbol=BTCUSDT&side=SELL&type=STOP_LOSS_LIMIT&quantity=1&price=1&trailingDelta=100",
            "trailing",
        ),
        (
            "symbol=ETHBTC&side=BUY&type=MARKET&quoteOrderQty=1",
            "not in dollars",
        ),
        (
            "symbol=BTCFDUSD&side=BUY&type=MARKET&quoteOrderQty=1",
            "not in dollars",
        ),
        (
            "symbol=BTCUSD&side=BUY&type=MARKET&quoteOrderQty=1",
            "not in dollars",
        ),
        (
            "symbol=BTCUSDT&side=BUY&type=MARKET&quoteOrderQty=1&quoteOrderQty=2",
            "given twice",
        ),
    ] {
        let reason = refused(binance(query, ""));
        assert!(reason.contains(why), "{query}: {reason}");
    }
    // The same field in the query and the body: Binance would read the query's.
    assert!(refused(binance(
        "symbol=BTCUSDT&side=BUY&type=MARKET&quoteOrderQty=1",
        "quoteOrderQty=100000"
    ))
    .contains("given twice"));
    let call = |method: &'static str, path: &'static str, query: &'static str| {
        request(method, BN, path, query, &[], b"")
    };
    for (method, path, why) in [
        ("POST", "/api/v3/order/oco", "several orders"),
        ("POST", "/api/v3/orderList/otoco", "several orders"),
        ("POST", "/api/v3/order/cancelReplace", "cancel it"),
        ("POST", "/sapi/v1/capital/withdraw/apply", "withdrawals"),
        ("POST", "/sapi/v1/margin/loan", "not one of its actions"),
    ] {
        let reason = refused(call(method, path, ""));
        assert!(reason.contains(why), "{path}: {reason}");
    }
    let (op, resource, _) = money(call("DELETE", "/api/v3/order", "symbol=BTCUSDT&orderId=28"));
    assert_eq!((op.as_str(), resource.as_str()), ("order.cancel", "28"));
    let (op, resource, _) = money(call("DELETE", "/api/v3/openOrders", "symbol=BTCUSDT"));
    assert_eq!((op.as_str(), resource.as_str()), ("order.cancel", "all"));
    assert!(matches!(
        call("POST", "/api/v3/order/test", "symbol=BTCUSDT"),
        Typed::Http(_)
    ));
    assert!(matches!(
        call("POST", "/api/v3/userDataStream", ""),
        Typed::Http(_)
    ));
    assert!(matches!(
        call("GET", "/api/v3/account", "timestamp=1"),
        Typed::Http(_)
    ));
    // Futures have no adapter yet: refused.
    assert!(refused(request(
        "POST",
        "fapi.binance.com",
        "/fapi/v1/order",
        "symbol=BTCUSDT",
        &[],
        b""
    ))
    .contains("(exchange)"));
}

#[test]
fn a_websocket_to_a_host_that_moves_money_is_refused() {
    let upgrade = [("Upgrade", "websocket"), ("Connection", "Upgrade")];
    for host in ["ws-api.binance.com", HL, "api.alpaca.markets"] {
        let reason = refused(request("GET", host, "/ws", "", &upgrade, b""));
        assert!(reason.contains("WebSocket"), "{host}: {reason}");
    }
    // Market data streams are on other hosts, and pass.
    assert!(matches!(
        request(
            "GET",
            "stream.binance.com",
            "/ws/btcusdt@trade",
            "",
            &upgrade,
            b""
        ),
        Typed::Http(_)
    ));
}

#[test]
fn a_definition_with_a_bad_table_pass_or_field_is_refused() {
    let common = include_str!("../adapters/common.json");
    for (definition, why) in [
        (
            r#"{"id": "a", "category": "exchange", "input": "json", "hosts": ["h"], "actions": [{"operation": "o", "resource": "x", "parameters": {"x": {"at": "/input/x", "as": "lookup", "table": "none"}}}]}"#,
            "tables",
        ),
        (
            r#"{"id": "a", "category": "exchange", "input": "json", "hosts": ["h"], "actions": [{"pass": true, "refuse": "r"}]}"#,
            "pass",
        ),
        (
            r#"{"id": "a", "category": "exchange", "input": "json", "hosts": ["h"], "actions": [{"pass": true, "parameters": {"x": {"const": 1}}}]}"#,
            "pass",
        ),
        (
            r#"{"id": "a", "category": "exchange", "input": "json", "hosts": ["h"], "actions": [{"when": {"fields": [{"at": "/input/x", "is": [1], "matches": "a"}]}, "refuse": "r"}]}"#,
            "is or matches",
        ),
    ] {
        let err = Adapters::load_files(common, &[("exchange/a.json", definition)])
            .err()
            .unwrap_or_else(|| panic!("{definition} loaded"));
        assert!(err.contains(why), "{err}");
    }
}

/// The testnet adapter is the mainnet one with testnet's host, chain name and
/// asset numbers: both are written by scripts/hyperliquid_adapters.py.
#[test]
fn the_hyperliquid_testnet_adapter_differs_only_in_host_chain_and_numbers() {
    let mut main: Value =
        serde_json::from_str(include_str!("../adapters/exchange/hyperliquid.json")).unwrap();
    let mut test: Value = serde_json::from_str(include_str!(
        "../adapters/exchange/hyperliquid-testnet.json"
    ))
    .unwrap();
    assert_eq!(test["hosts"], json!([HL_TESTNET]));
    assert_ne!(main["tables"]["assets"], test["tables"]["assets"]);
    for adapter in [&mut main, &mut test] {
        let fields = adapter.as_object_mut().unwrap();
        for key in ["id", "summary", "hosts", "tables"] {
            fields.remove(key);
        }
        // Each network has its own builder dexes.
        fields["reference_prices"]
            .as_object_mut()
            .unwrap()
            .remove("sources");
    }
    let test: Value = serde_json::from_str(&test.to_string().replace(
        r#""const":"hyperliquid-testnet""#,
        r#""const":"hyperliquid""#,
    ))
    .unwrap();
    assert_eq!(main, test);
}
