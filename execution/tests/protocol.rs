use serde_json::json;
use trusted_rail_execution::{audit, Authority, HttpAuthority, LaunchBinding, Request};

fn request() -> Request {
    serde_json::from_value(json!({"binding":{"issuer":"clawup","owner":"owner","agent":"agent","names":["a","b"],
      "execution":{"namespace":"tenant","workload":"agent","allocation_id":"allocation","lease_id":"lease","generation":1,"node_id":"node"},
      "capabilities":["http-mandates-v2"]},"action_id":"action","kind":"http_request","payload_sha256":"aa".repeat(32),
      "action":{"operation":"http.request","resource":"https://example.com","parameters":{}}})).unwrap()
}
#[test]
fn launch_defaults_preserve_existing_hashes_but_never_allow_v1_downgrade() {
    let value = json!({"issuer":"clawup","owner":"owner","agent":"agent","names":["b","a"]});
    let binding: LaunchBinding = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&binding).unwrap(), value);
    assert_eq!(
        binding.bind(request().binding.execution).unwrap().names,
        ["a", "b"]
    );
    let mut weak = binding.clone();
    weak.protocol = Some(1);
    assert!(weak.validate().is_err());
    let mut weak = binding;
    weak.required_capabilities = Some(vec!["wallet-sign-v2".into()]);
    assert!(weak.validate().is_err());
}
#[test]
fn platform_hosts_are_checked_and_never_reach_the_authority() {
    let value = json!({"issuer":"clawup","owner":"owner","agent":"agent","names":["a"],
        "platform_hosts":["api.clawup.org","routerbase.com"]});
    let binding: LaunchBinding = serde_json::from_value(value.clone()).unwrap();
    binding.validate().unwrap();
    assert_eq!(serde_json::to_value(&binding).unwrap(), value);
    assert_eq!(
        binding.platform_hosts(),
        ["api.clawup.org", "routerbase.com"]
    );
    let bound = binding.bind(request().binding.execution).unwrap();
    assert!(serde_json::to_value(&bound)
        .unwrap()
        .get("platform_hosts")
        .is_none());
    let mut empty = binding.clone();
    empty.platform_hosts = Some(vec![]);
    empty.validate().unwrap();
    assert!(empty.platform_hosts().is_empty());
    for bad in [
        "API.clawup.org",
        "*.clawup.org",
        "clawup.org.",
        "clawup.org:443",
        "https://clawup.org",
        "10.0.0.1",
        "[::1]",
        "",
        "a..b",
        "-a.org",
        "a_b.org",
        &format!("{}.org", "a".repeat(64)),
    ] {
        let mut weak = binding.clone();
        weak.platform_hosts = Some(vec![bad.to_string()]);
        assert!(weak.validate().is_err(), "{bad}");
    }
    let mut weak = binding.clone();
    weak.platform_hosts = Some(vec!["a.org".into(), "a.org".into()]);
    assert!(weak.validate().is_err());
    let mut weak = binding;
    weak.platform_hosts = Some((0..33).map(|i| format!("h{i}.org")).collect());
    assert!(weak.validate().is_err());
}
#[test]
fn stable_action_id_cannot_hide_changed_payload_or_scope() {
    let original = request();
    original.validate().unwrap();
    let mut changed = original.clone();
    changed.payload_sha256 = "bb".repeat(32);
    assert_eq!(original.id().unwrap(), changed.id().unwrap());
    assert_ne!(original.digest().unwrap(), changed.digest().unwrap());
    changed.binding.execution.generation += 1;
    assert_ne!(original.digest().unwrap(), changed.digest().unwrap());
    changed.binding.names.reverse();
    assert!(changed.validate().is_err());
}
#[tokio::test]
async fn oversized_authority_response_is_bounded_before_json_decoding() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut input = [0; 4096];
        let _ = stream.read(&mut input);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 600000\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let authority = HttpAuthority::new(url, "synthetic-private-token".into()).unwrap();
    assert!(matches!(
        authority.prepare(&request()).await,
        Err(trusted_rail_execution::Error::Untrusted)
    ));
    server.join().unwrap();
}
#[test]
fn a_public_link_rejects_reordered_or_changed_private_commitments() {
    let link = audit::Link::new(1, audit::ZERO.into(), "aa".repeat(32)).unwrap();
    link.verify().unwrap();
    let mut changed = link.clone();
    changed.event_sha256 = "bb".repeat(32);
    assert!(changed.verify().is_err());
    let segment = audit::Segment {
        protocol: audit::PROTOCOL,
        authority_key_ids: Default::default(),
        after: 0,
        previous: audit::ZERO.into(),
        links: vec![link.clone(), link],
        issued_at: 0,
    };
    assert!(segment.head().is_err());
}
