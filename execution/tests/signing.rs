use ed25519_dalek::SigningKey;
use ml_dsa::MlDsa65;
use serde_json::json;
use sha2::{Digest, Sha256};
use trusted_rail_execution::audit::{self, Checkpoint, Link, Segment, PROTOCOL, SCOPE, ZERO};
use trusted_rail_execution::{
    sign, Algorithm, Entry, Error, Key, PublicKey, PublicKeys, Request, Signed, Signer, Snapshot,
    State, SEGMENT_CONTEXT, SNAPSHOT_CONTEXT,
};

const ED25519: &str = "ed25519";
const ML_DSA_65: &str = "ml-dsa-65";

fn ed25519(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn ml_dsa_65(n: u8) -> ml_dsa::SigningKey<MlDsa65> {
    ml_dsa::SigningKey::from_seed(&[n.wrapping_add(100); 32].into())
}
fn signer(n: u8) -> Signer {
    Signer::new(vec![Box::new(ed25519(n)), Box::new(ml_dsa_65(n))]).unwrap()
}
fn untrusted<T>(result: Result<T, Error>) -> bool {
    matches!(result, Err(Error::Untrusted))
}
fn request() -> Request {
    serde_json::from_value(json!({"binding":{"issuer":"clawup","owner":"owner","agent":"agent","names":["a"],
      "execution":{"namespace":"tenant","workload":"agent","allocation_id":"allocation","lease_id":"lease","generation":1,"node_id":"node"},
      "capabilities":["http-mandates-v2"]},"action_id":"action","kind":"http_request","payload_sha256":"aa".repeat(32),
      "action":{"operation":"http.request","resource":"https://example.com","parameters":{}}})).unwrap()
}
fn snapshot() -> Snapshot {
    let request = request();
    Snapshot {
        protocol: 2,
        id: request.id().unwrap(),
        request_sha256: request.digest().unwrap(),
        state: State::Denied,
        created_at: 0,
        expires_at: 0,
        claim: None,
        evaluations: Vec::new(),
        result: None,
    }
}
/// What every algorithm signs for a record of the given context.
fn message(context: &str, signed: &Signed) -> Vec<u8> {
    [
        &[context.len() as u8][..],
        context.as_bytes(),
        signed.signed.as_bytes(),
    ]
    .concat()
}

#[test]
fn a_record_carries_one_signature_per_key_over_its_context() {
    let authority = signer(1);
    let signed = sign(&snapshot(), &authority).unwrap();
    let wire = serde_json::to_value(&signed).unwrap();
    let mut fields: Vec<_> = wire.as_object().unwrap().keys().collect();
    fields.sort();
    assert_eq!(fields, ["signatures", "signed"]);
    let algorithms: Vec<_> = signed
        .signatures
        .iter()
        .map(|e| e.algorithm.as_str())
        .collect();
    assert_eq!(algorithms, [ED25519, ML_DSA_65]);
    authority.public_keys().verify::<Snapshot>(&signed).unwrap();

    // Each algorithm signs the context's length, the context and the bytes.
    let keys = authority.public_keys().to_hex();
    let ed = ed25519_dalek::VerifyingKey::from_bytes(
        &hex::decode(&keys[ED25519]).unwrap().try_into().unwrap(),
    )
    .unwrap();
    let signature = hex::decode(&signed.signatures[0].signature).unwrap();
    ed.verify_strict(
        &message(SNAPSHOT_CONTEXT, &signed),
        &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
    )
    .unwrap();
}

#[test]
fn every_key_needs_exactly_one_valid_signature_and_nothing_else() {
    let authority = signer(1);
    let keys = authority.public_keys();
    let signed = sign(&snapshot(), &authority).unwrap();

    let mut missing = signed.clone();
    missing.signatures.pop();
    assert!(untrusted(keys.verify::<Snapshot>(&missing)));
    let mut none = signed.clone();
    none.signatures.clear();
    assert!(untrusted(keys.verify::<Snapshot>(&none)));

    let mut forged = signed.clone();
    forged.signatures[1] = sign(&snapshot(), &signer(2)).unwrap().signatures[1].clone();
    assert!(untrusted(keys.verify::<Snapshot>(&forged)));

    let mut twice = signed.clone();
    twice.signatures.push(signed.signatures[1].clone());
    assert!(untrusted(keys.verify::<Snapshot>(&twice)));

    let mut unknown = signed.clone();
    unknown.signatures.push(Entry {
        algorithm: "slh-dsa".into(),
        signature: "00".into(),
    });
    assert!(untrusted(keys.verify::<Snapshot>(&unknown)));

    // A verifier that holds only the ed25519 key refuses the extra signature.
    let ed_only = Signer::new(vec![Box::new(ed25519(1))]).unwrap();
    assert!(untrusted(ed_only.public_keys().verify::<Snapshot>(&signed)));
    let ed_signed = sign(&snapshot(), &ed_only).unwrap();
    ed_only
        .public_keys()
        .verify::<Snapshot>(&ed_signed)
        .unwrap();
    assert!(untrusted(keys.verify::<Snapshot>(&ed_signed)));
}

#[test]
fn a_signature_is_bound_to_its_records_type() {
    let authority = signer(1);
    let keys = authority.public_keys();
    let mut signed = sign(&snapshot(), &authority).unwrap();
    for context in [SEGMENT_CONTEXT, SNAPSHOT_CONTEXT] {
        let message = message(context, &signed);
        signed.signatures[1].signature = hex::encode(Key::sign(&ml_dsa_65(1), &message).unwrap());
        assert_eq!(
            keys.verify::<Snapshot>(&signed).is_ok(),
            context == SNAPSHOT_CONTEXT
        );
    }
}

#[test]
fn key_sets_and_signers_are_configuration_and_fail_closed() {
    let authority = signer(1);
    let keys = authority.public_keys();
    let set = keys.to_hex();
    assert_eq!(set[ML_DSA_65].len(), 2 * 1952);
    PublicKeys::from_hex(&set).unwrap();
    let mut unknown = set.clone();
    unknown.insert("slh-dsa".into(), "00".into());
    assert!(PublicKeys::from_hex(&unknown).is_err());
    assert!(PublicKeys::from_hex(&Default::default()).is_err());
    let mut short = set.clone();
    short.insert(ML_DSA_65.into(), "00".repeat(1951));
    assert!(PublicKeys::from_hex(&short).is_err());
    let mut only_ml_dsa = set.clone();
    only_ml_dsa.remove(ED25519);
    PublicKeys::from_hex(&only_ml_dsa).unwrap();

    assert_eq!(Algorithm::from_name(ML_DSA_65), Some(Algorithm::MlDsa65));
    assert_eq!(Algorithm::from_name("slh-dsa"), None);
    assert!(Signer::new(Vec::new()).is_err());
    assert!(Signer::new(vec![Box::new(ed25519(1)), Box::new(ed25519(2))]).is_err());
    let reordered = Signer::new(vec![Box::new(ml_dsa_65(1)), Box::new(ed25519(1))]).unwrap();
    assert_eq!(reordered.public_keys().to_hex(), set);

    for name in [ED25519, ML_DSA_65] {
        let raw = hex::decode(&set[name]).unwrap();
        assert_eq!(keys.ids()[name], hex::encode(Sha256::digest(&raw)));
    }
}

/// A key held elsewhere, such as in an HSM, plugs in through `Key`. `sign`
/// stops on a key's error and refuses a signature that doesn't verify under
/// the key's public key.
#[test]
fn signers_take_any_key_and_check_what_it_returns() {
    struct Hsm(u8);
    impl Key for Hsm {
        fn public_key(&self) -> PublicKey {
            ml_dsa_65(1).public_key()
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
            match self.0 {
                0 => ml_dsa_65(1).sign(message),
                1 => ml_dsa_65(2).sign(message),
                _ => Err(Error::Untrusted),
            }
        }
    }
    let signed = |reply| {
        let authority = Signer::new(vec![Box::new(ed25519(1)), Box::new(Hsm(reply))]).unwrap();
        sign(&snapshot(), &authority)
    };
    signer(1)
        .public_keys()
        .verify::<Snapshot>(&signed(0).unwrap())
        .unwrap();
    assert!(matches!(signed(1), Err(Error::Invalid)));
    assert!(matches!(signed(2), Err(Error::Untrusted)));
}

struct Log {
    links: Vec<Link>,
}
impl Log {
    fn new(n: u64) -> Self {
        let mut links: Vec<Link> = Vec::new();
        for seq in 1..=n {
            let previous = links.last().map_or(ZERO.into(), |l| l.digest.clone());
            links.push(Link::new(seq, previous, format!("{seq:064x}")).unwrap());
        }
        Self { links }
    }
    fn root(&self, seq: u64) -> String {
        if seq == 0 {
            ZERO.into()
        } else {
            self.links[seq as usize - 1].digest.clone()
        }
    }
    fn segment(&self, authority: &Signer, after: u64, to: u64) -> Segment {
        Segment {
            protocol: PROTOCOL,
            authority_key_ids: authority.public_keys().ids(),
            after,
            previous: self.root(after),
            links: self.links[after as usize..to as usize].to_vec(),
            issued_at: 0,
        }
    }
    fn checkpoint(&self, authority: &Signer, witness: &Signer, seq: u64) -> Checkpoint {
        Checkpoint {
            protocol: PROTOCOL,
            authority_key_ids: authority.public_keys().ids(),
            witness_key_ids: witness.public_keys().ids(),
            seq,
            root: self.root(seq),
            witnessed_at: 0,
            scope: SCOPE.into(),
        }
    }
}

#[test]
fn a_trail_verifies_under_both_parties_full_key_sets() {
    let (authority, witness, log) = (signer(1), signer(2), Log::new(4));
    let (a, w) = (authority.public_keys(), witness.public_keys());
    let segments = [
        sign(&log.segment(&authority, 0, 2), &authority).unwrap(),
        sign(&log.segment(&authority, 2, 4), &authority).unwrap(),
    ];
    let cp = sign(&log.checkpoint(&authority, &witness, 4), &witness).unwrap();
    assert_eq!(audit::verify_trail(&segments, &cp, &a, &w).unwrap().seq, 4);

    // A shorter or reordered trail doesn't reach the checkpoint.
    assert!(untrusted(audit::verify_trail(&segments[..1], &cp, &a, &w)));
    let swapped = [segments[1].clone(), segments[0].clone()];
    assert!(untrusted(audit::verify_trail(&swapped, &cp, &a, &w)));

    // The parties must be the ones the checkpoint names, and distinct.
    let stranger = signer(3).public_keys();
    assert!(untrusted(audit::verify_trail(
        &segments, &cp, &stranger, &w
    )));
    assert!(untrusted(audit::verify_trail(&segments, &cp, &w, &w)));

    // A checkpoint's signatures don't verify for a segment.
    assert!(untrusted(w.verify::<Segment>(&cp)));
}

#[test]
fn records_name_exactly_their_signers_keys_and_protocol() {
    let (authority, witness, log) = (signer(1), signer(2), Log::new(1));
    let (a, w) = (authority.public_keys(), witness.public_keys());
    let mut segment = log.segment(&authority, 0, 1);
    assert!(segment.is_by(&a) && segment.head().is_ok());
    segment
        .authority_key_ids
        .insert("slh-dsa".into(), "bb".repeat(32));
    assert!(!segment.is_by(&a));
    segment.authority_key_ids = a.ids();
    segment.authority_key_ids.remove(ML_DSA_65);
    assert!(!segment.is_by(&a));
    segment.authority_key_ids = a.ids();
    segment.protocol = 2;
    assert!(segment.head().is_err());

    let mut cp = log.checkpoint(&authority, &witness, 1);
    assert!(cp.is_by(&a, &w));
    assert!(!cp.is_by(&w, &a));
    cp.protocol = 2;
    assert!(!cp.is_by(&a, &w));
    cp.protocol = PROTOCOL;
    cp.scope = "other".into();
    assert!(!cp.is_by(&a, &w));
}
