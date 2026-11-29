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
    use trusted_rail_execution::certificate::{Certificate, Identity, Role, DOMAIN};
    let root = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let user = ed25519_dalek::SigningKey::from_bytes(&[2; 32]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = Certificate {
        domain: DOMAIN.into(),
        id: "aa".repeat(32),
        issuer: hex::encode(root.verifying_key().as_bytes()),
        user: "owner".into(),
        public_key: hex::encode(user.verifying_key().as_bytes()),
        role: Role::Owner,
        parent: None,
        binding: None,
        not_before: now,
        expires_at: now + 3600,
    };
    let authority = HttpAuthority::new(
        url,
        Identity {
            certificate: cert.sign(&root).unwrap(),
            private_key: hex::encode(user.to_bytes()),
        },
    )
    .unwrap();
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
        protocol: 2,
        authority_key: "aa".repeat(32),
        after: 0,
        previous: audit::ZERO.into(),
        links: vec![link.clone(), link],
        issued_at: 0,
    };
    assert!(segment.head().is_err());
}
