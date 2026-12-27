use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use trusted_rail::{rego, DecisionRecord};
use trusted_rail_execution::{
    sign, Authority, Begin, Claim, Client, Completion, Error, Evaluation, HttpAuthority, Outcome,
    ProofRequest, ProofVerifier, Proofs, Receipt, Request, Run, Signed, Signer, Snapshot, State,
};

const PROGRAM: &str = "0xapproved";

fn request() -> Request {
    serde_json::from_value(json!({"binding":{"issuer":"clawup","owner":"owner","agent":"agent","names":["a","b"],
      "execution":{"namespace":"tenant","workload":"agent","allocation_id":"allocation","lease_id":"lease","generation":1,"node_id":"node"},
      "capabilities":["http-mandates-v2"]},"action_id":"action","kind":"http_request","payload_sha256":"aa".repeat(32),
      "action":{"operation":"http.request","resource":"https://example.com","parameters":{}}})).unwrap()
}
/// Decision `n` of `mandate`'s chain.
fn record(mandate: &str, n: u8) -> DecisionRecord {
    let root = |n: u8| hex::encode([n; 32]);
    serde_json::from_value(json!({
        "execution":{"namespace":"owner","workload":mandate,"allocation_id":"chain","lease_id":"chain","generation":1,"node_id":"authority"},
        "policy":{"issuer":"authority","policy_id":mandate,"version":1,"sha256":"bb".repeat(32)},
        "engine":rego::engine_profile(),"action_id":format!("action-{n}"),"request_sha256":root(n),"context_sha256":root(n),
        "previous_state_root":root(n),"next_state_root":root(n+1),"decision":"allow","reason_codes":[],
        "validity":{"not_before":0,"expires_at":u32::MAX}
    }))
    .unwrap()
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
/// The decision acted on is the second of three.
fn run(mandate: &str) -> Run {
    Run {
        mandate: mandate.into(),
        generation: 1,
        position: 1,
        program_vkey_hash: PROGRAM.into(),
        records: (1..=3).map(|n| record(mandate, n)).collect(),
        receipt: None,
    }
}
/// The stand-in proof of a run: its public values.
fn proof(run: &Run) -> String {
    let summary = rego::batch_record(&run.records).unwrap();
    STANDARD.encode(rego::encode_batch_public_values(&summary).unwrap())
}

struct Service {
    signer: Signer,
    runs: Arc<Mutex<Vec<Option<Run>>>>,
    asked: Arc<Mutex<Vec<bool>>>,
}
impl Service {
    fn answer(&self, request: &Request, state: State, claim: Option<String>) -> Signed {
        let evaluations = request
            .binding
            .names
            .iter()
            .map(|name| Evaluation {
                mandate: name.clone(),
                generation: 1,
                revision: 1,
                recorded: true,
                record: record(name, 2),
            })
            .collect();
        let snapshot = Snapshot {
            protocol: 2,
            id: request.id().unwrap(),
            request_sha256: request.digest().unwrap(),
            result: (state == State::Succeeded).then(|| json!({})),
            state,
            created_at: now(),
            expires_at: now() + 60,
            claim,
            evaluations,
        };
        sign(&snapshot, &self.signer).unwrap()
    }
}
#[async_trait]
impl Authority for Service {
    async fn prepare(&self, request: &Request) -> Result<Signed, Error> {
        Ok(self.answer(request, State::Prepared, None))
    }
    async fn claim(&self, claim: &Claim) -> Result<Signed, Error> {
        Ok(self.answer(&claim.request, State::Dispatched, Some(claim.nonce.clone())))
    }
    async fn complete(&self, completion: &Completion) -> Result<Signed, Error> {
        Ok(self.answer(&completion.request, State::Succeeded, None))
    }
    async fn proofs(&self, ask: &ProofRequest) -> Result<Proofs, Error> {
        self.asked.lock().unwrap().push(ask.receipts);
        let mut runs = self.runs.lock().unwrap().clone();
        if !ask.receipts {
            runs.iter_mut().flatten().for_each(|run| run.receipt = None);
        }
        Ok(Proofs {
            id: ask.request.id()?,
            runs,
        })
    }
}

/// Accepts the stand-in proof, and remembers what it accepted.
#[derive(Default)]
struct Verifier(Mutex<Vec<Vec<u8>>>);
impl ProofVerifier for Verifier {
    fn verify(&self, program: &str, public_values: &[u8], receipt: Option<&[u8]>) -> Outcome {
        let mut seen = self.0.lock().unwrap();
        match receipt {
            _ if program != PROGRAM => Outcome::UnknownProgram,
            _ if seen.iter().any(|s| s == public_values) => Outcome::Valid,
            None => Outcome::ReceiptNeeded,
            Some(receipt) if receipt == public_values => {
                seen.push(public_values.into());
                Outcome::Valid
            }
            Some(_) => Outcome::Invalid,
        }
    }
}

struct Setup {
    client: Client<Service>,
    receipt: Receipt,
    runs: Arc<Mutex<Vec<Option<Run>>>>,
    asked: Arc<Mutex<Vec<bool>>>,
}
/// A dispatched execution whose two mandates' decisions are proven.
async fn dispatched() -> Setup {
    let signer = Signer::new(vec![Box::new(ed25519_dalek::SigningKey::from_bytes(
        &[1; 32],
    ))])
    .unwrap();
    let keys = signer.public_keys();
    let proven = ["a", "b"].map(|name| {
        let mut run = run(name);
        run.receipt = Some(proof(&run));
        Some(run)
    });
    let runs = Arc::new(Mutex::new(proven.to_vec()));
    let asked = Arc::default();
    let client = Client::new(
        Service {
            signer,
            runs: Arc::clone(&runs),
            asked: Arc::clone(&asked),
        },
        keys,
    );
    let Begin::Dispatch(permit) = client.begin(request()).await.unwrap() else {
        panic!("not dispatched")
    };
    // As an enforcer stores it.
    let stored = serde_json::to_string(&permit.receipt()).unwrap();
    Setup {
        client,
        receipt: serde_json::from_str(&stored).unwrap(),
        runs,
        asked,
    }
}

#[tokio::test]
async fn a_proof_is_fetched_once_per_run() {
    let s = dispatched().await;
    let verifier = Verifier::default();
    let valid = [Outcome::Valid, Outcome::Valid];
    assert_eq!(s.client.check(&s.receipt, &verifier).await.unwrap(), valid);
    assert_eq!(s.client.check(&s.receipt, &verifier).await.unwrap(), valid);
    assert_eq!(*s.asked.lock().unwrap(), [false, true, false]);
}

#[tokio::test]
async fn each_mandate_has_its_own_outcome() {
    type Change = fn(&mut Option<Run>);
    let changes: [(Outcome, Change); 8] = [
        (Outcome::Unproven, |r| *r = None),
        (Outcome::UnknownProgram, |r| {
            r.as_mut().unwrap().program_vkey_hash = "0xnewer".into()
        }),
        // The run is proven as it is, and another decision is in this one's place.
        (Outcome::Contradicts, |r| r.as_mut().unwrap().position = 0),
        (Outcome::Contradicts, |r| r.as_mut().unwrap().position = 9),
        (Outcome::Contradicts, |r| {
            let run = r.as_mut().unwrap();
            run.records[1].reason_codes = vec!["changed".into()];
            run.receipt = Some(proof(run));
        }),
        // The record was changed without a proof of the change.
        (Outcome::Invalid, |r| {
            r.as_mut().unwrap().records[1].reason_codes = vec!["changed".into()]
        }),
        (Outcome::Invalid, |r| {
            r.as_mut().unwrap().records.remove(1);
        }),
        (Outcome::Invalid, |r| {
            r.as_mut().unwrap().receipt = Some("not base64".into())
        }),
    ];
    for (expected, change) in changes {
        let s = dispatched().await;
        change(&mut s.runs.lock().unwrap()[1]);
        let outcomes = s.client.check(&s.receipt, &Verifier::default()).await;
        assert_eq!(outcomes.unwrap(), [Outcome::Valid, expected]);
    }
}

#[tokio::test]
async fn an_answer_for_other_mandates_is_no_outcome() {
    let changes: [fn(&mut Vec<Option<Run>>); 3] = [
        |runs| runs.reverse(),
        |runs| runs.truncate(1),
        |runs| runs[0].as_mut().unwrap().generation = 2,
    ];
    for change in changes {
        let s = dispatched().await;
        change(&mut s.runs.lock().unwrap());
        assert!(matches!(
            s.client.check(&s.receipt, &Verifier::default()).await,
            Err(Error::Untrusted)
        ));
    }
}

#[tokio::test]
async fn an_earlier_receipt_still_reports_its_outcome() {
    let s = dispatched().await;
    let mut stored: Value = serde_json::to_value(&s.receipt).unwrap();
    let signed = stored.as_object_mut().unwrap().remove("signed").unwrap();
    let earlier: Receipt = serde_json::from_value(stored.clone()).unwrap();
    assert!(matches!(
        s.client.check(&earlier, &Verifier::default()).await,
        Err(Error::Invalid)
    ));
    s.client.observed(earlier, Ok(json!({}))).await.unwrap();
    // A stored answer is verified again before it is compared.
    stored["signed"] = signed;
    stored["signed"]["signatures"][0]["signature"] = "00".repeat(64).into();
    let forged: Receipt = serde_json::from_value(stored).unwrap();
    assert!(matches!(
        s.client.check(&forged, &Verifier::default()).await,
        Err(Error::Untrusted)
    ));
}

#[tokio::test]
async fn a_proof_may_be_larger_than_a_signed_answer() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut proven = run("a");
    proven.receipt = Some("A".repeat(2 * 1024 * 1024));
    let proofs = Proofs {
        id: request().id().unwrap(),
        runs: vec![Some(proven), None],
    };
    let body = serde_json::to_vec(&proofs).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut input = [0; 8192];
        let n = stream.read(&mut input).unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&body).unwrap();
        String::from_utf8_lossy(&input[..n]).into_owned()
    });
    let authority = HttpAuthority::new(url, "synthetic-private-token".into()).unwrap();
    let ask = ProofRequest {
        request: request(),
        receipts: true,
    };
    let answer = authority.proofs(&ask).await.unwrap();
    assert!(answer.runs[1].is_none() && answer.runs[0].as_ref().unwrap().receipt.is_some());
    assert!(server
        .join()
        .unwrap()
        .starts_with("POST /v2/executions/proof "));
}
