//! One protocol for wallet signers and observed runtime requests. Authorization
//! consumes budget once; claiming dispatch is a separate, revocation-fenced
//! transition. An ambiguous external outcome is never automatically resent.
use async_trait::async_trait;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::{
    future::Future,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use trusted_contracts::ExecutionIdentity;
use trusted_rail::{rego, Decision, DecisionRecord};
mod algorithms;
pub mod audit;
mod keys;
mod launch;
mod proof;
pub use algorithms::{Algorithm, Key, PublicKey};
pub use keys::{
    sign, Entry, KeyIds, PublicKeys, Record, Signer, CHECKPOINT_CONTEXT, SEGMENT_CONTEXT,
    SNAPSHOT_CONTEXT,
};
pub use launch::{valid_host, LaunchBinding};
pub use proof::{Outcome, ProofRequest, ProofVerifier, Proofs, Run};

pub const PROTOCOL: u32 = 2;
pub const WALLET_CAPABILITY: &str = "wallet-sign-v2";
pub const HTTP_CAPABILITY: &str = "http-mandates-v2";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub issuer: String,
    pub owner: String,
    pub agent: String,
    pub names: Vec<String>,
    pub execution: ExecutionIdentity,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub operation: String,
    pub resource: String,
    pub parameters: Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    WalletSign,
    HttpRequest,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub binding: Binding,
    pub action_id: String,
    pub kind: Kind,
    pub action: Action,
    /// Commitment to the exact bytes the executor will sign or send.
    pub payload_sha256: String,
}

pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
impl Request {
    pub fn validate(&self) -> Result<(), Error> {
        let binding = &self.binding;
        let unique: std::collections::BTreeSet<_> = binding.names.iter().collect();
        let capability = match self.kind {
            Kind::WalletSign => WALLET_CAPABILITY,
            Kind::HttpRequest => HTTP_CAPABILITY,
        };
        if ![
            &binding.issuer,
            &binding.owner,
            &binding.agent,
            &self.action_id,
        ]
        .iter()
        .all(|s| valid_name(s))
            || binding.names.is_empty()
            || binding.names.len() > 8
            || unique.len() != binding.names.len()
            || !binding.names.iter().all(|s| valid_name(s))
            || !binding.names.windows(2).all(|pair| pair[0] < pair[1])
            || binding.capabilities.len() > 16
            || !binding.capabilities.iter().all(|s| valid_name(s))
            || !binding.capabilities.iter().any(|s| s == capability)
            || binding.execution.generation == 0
            || ![
                &binding.execution.namespace,
                &binding.execution.workload,
                &binding.execution.allocation_id,
                &binding.execution.lease_id,
                &binding.execution.node_id,
            ]
            .iter()
            .all(|s| valid_name(s))
            || self.payload_sha256.len() != 64
            || !self
                .payload_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.action.operation.is_empty()
            || self.action.resource.is_empty()
        {
            return Err(Error::Invalid);
        }
        if rego::canonical_bytes(self)
            .map_err(|_| Error::Invalid)?
            .len()
            > 128 * 1024
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn digest(&self) -> Result<String, Error> {
        self.validate()?;
        rego::commitment("trusted-rail.execution.request.v2", self).map_err(|_| Error::Invalid)
    }
    pub fn id(&self) -> Result<String, Error> {
        rego::commitment(
            "trusted-rail.execution.id.v2",
            &(
                &self.binding.issuer,
                &self.binding.owner,
                &self.binding.agent,
                &self.action_id,
            ),
        )
        .map_err(|_| Error::Invalid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Prepared,
    Denied,
    Dispatched,
    Succeeded,
    Failed,
    Unknown,
    Cancelled,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evaluation {
    pub mandate: String,
    pub generation: u64,
    pub revision: u64,
    /// Allowed evaluations in a denied group are speculative and not committed.
    pub recorded: bool,
    pub record: DecisionRecord,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub protocol: u32,
    pub id: String,
    pub request_sha256: String,
    pub state: State,
    pub created_at: u64,
    pub expires_at: u64,
    pub claim: Option<String>,
    pub evaluations: Vec<Evaluation>,
    pub result: Option<Value>,
}
impl Record for Snapshot {
    const CONTEXT: &'static str = SNAPSHOT_CONTEXT;
}

/// Signed canonical bytes, with one signature per algorithm of the signer.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub signed: String,
    pub signatures: Vec<Entry>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub request: Request,
    pub nonce: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Completion {
    pub request: Request,
    pub nonce: String,
    pub state: State,
    pub result: Option<Value>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid execution request or configuration")]
    Invalid,
    #[error("Authority unavailable")]
    Unavailable,
    #[error("Authority response failed verification")]
    Untrusted,
    #[error("execution refused by the current mandate or binding")]
    Denied,
    #[error("this action id is already bound to another request")]
    Conflict,
    #[error("external outcome is unknown; reconcile this execution before retrying")]
    Unknown,
}

#[async_trait]
pub trait Authority: Send + Sync {
    async fn prepare(&self, request: &Request) -> Result<Signed, Error>;
    async fn claim(&self, claim: &Claim) -> Result<Signed, Error>;
    async fn complete(&self, completion: &Completion) -> Result<Signed, Error>;
    /// Evidence is checked by its proofs, so this answer carries no signature.
    async fn proofs(&self, _: &ProofRequest) -> Result<Proofs, Error> {
        Err(Error::Unavailable)
    }
}

/// Operator-configured endpoint and credentials. Never construct from agent input.
pub struct HttpAuthority {
    base: String,
    token: String,
    client: reqwest::Client,
}
impl HttpAuthority {
    pub fn new(base: String, token: String) -> Result<Self, Error> {
        let url = reqwest::Url::parse(&base).map_err(|_| Error::Invalid)?;
        if !matches!(url.scheme(), "https" | "http")
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || token.len() < 16
        {
            return Err(Error::Invalid);
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| Error::Invalid)?;
        Ok(Self {
            base: base.trim_end_matches('/').into(),
            token,
            client,
        })
    }
    async fn post(&self, path: &str, body: &impl Serialize) -> Result<Signed, Error> {
        self.fetch(path, body, 512 * 1024, Duration::from_secs(10))
            .await
    }
    async fn fetch<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
        max: usize,
        timeout: Duration,
    ) -> Result<T, Error> {
        let mut response = self
            .client
            .post(format!("{}{path}", self.base))
            .timeout(timeout)
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        match response.status().as_u16() {
            200 => {
                if response.content_length().is_some_and(|n| n > max as u64) {
                    return Err(Error::Untrusted);
                }
                let mut bytes = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
                    if bytes.len().saturating_add(chunk.len()) > max {
                        return Err(Error::Untrusted);
                    }
                    bytes.extend_from_slice(&chunk);
                }
                serde_json::from_slice(&bytes).map_err(|_| Error::Untrusted)
            }
            400 | 422 => Err(Error::Invalid),
            401 | 403 | 404 => Err(Error::Denied),
            409 => Err(Error::Conflict),
            _ => Err(Error::Unavailable),
        }
    }
}
#[async_trait]
impl Authority for HttpAuthority {
    async fn prepare(&self, request: &Request) -> Result<Signed, Error> {
        self.post("/v2/executions/prepare", request).await
    }
    async fn claim(&self, claim: &Claim) -> Result<Signed, Error> {
        self.post("/v2/executions/claim", claim).await
    }
    async fn complete(&self, completion: &Completion) -> Result<Signed, Error> {
        self.post("/v2/executions/complete", completion).await
    }
    async fn proofs(&self, request: &ProofRequest) -> Result<Proofs, Error> {
        // A compressed proof is about 2 MB in base64, and a binding has up to 8 mandates.
        const MAX: usize = 32 * 1024 * 1024;
        self.fetch(
            "/v2/executions/proof",
            request,
            MAX,
            Duration::from_secs(60),
        )
        .await
    }
}

pub struct Client<T> {
    authority: T,
    keys: PublicKeys,
}
/// A dispatch claim is consumed by completion. Its nonce is created by the SDK,
/// independently for each invocation, never by the agent.
pub struct Permit {
    request: Box<Request>,
    nonce: String,
    signed: Signed,
}
/// Durable correlation for an observed response. Restoring it can report an
/// outcome, but cannot obtain permission to dispatch the action again.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    request: Request,
    nonce: String,
    /// The Authority's signed answer that permitted the dispatch, to check against its
    /// proofs. Receipts stored without one can still report an outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed: Option<Signed>,
}
impl Permit {
    pub fn receipt(&self) -> Receipt {
        Receipt {
            request: (*self.request).clone(),
            nonce: self.nonce.clone(),
            signed: Some(self.signed.clone()),
        }
    }
}
pub enum Begin {
    Dispatch(Permit),
    Completed(Value),
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_secs())
}
impl<T: Authority> Client<T> {
    pub async fn observed(
        &self,
        receipt: Receipt,
        result: Result<Value, ()>,
    ) -> Result<Value, Error> {
        self.complete(receipt.request, receipt.nonce, result).await
    }
    /// Checks the proofs of a dispatched execution's decisions, one outcome per mandate.
    /// Proofs come minutes after a dispatch: ask again while one is `Unproven`. An error
    /// says nothing about the decisions.
    pub async fn check(
        &self,
        receipt: &Receipt,
        verifier: &dyn ProofVerifier,
    ) -> Result<Vec<Outcome>, Error> {
        let signed = receipt.signed.clone().ok_or(Error::Invalid)?;
        let snapshot = self.verify(&receipt.request, signed)?;
        let mut outcomes = Vec::new();
        for receipts in [false, true] {
            let request = ProofRequest {
                request: receipt.request.clone(),
                receipts,
            };
            let proofs = self.authority.proofs(&request).await?;
            outcomes = proofs.check(&snapshot, verifier)?;
            if !outcomes.contains(&Outcome::ReceiptNeeded) {
                break;
            }
        }
        Ok(outcomes)
    }
    /// `keys` are the Authority's full public keys; each one's signature is
    /// required.
    pub fn new(authority: T, keys: PublicKeys) -> Self {
        Self { authority, keys }
    }
    pub fn verify(&self, request: &Request, response: Signed) -> Result<Snapshot, Error> {
        let snapshot: Snapshot = self.keys.verify(&response)?;
        if snapshot.protocol != PROTOCOL
            || snapshot.id != request.id()?
            || snapshot.request_sha256 != request.digest()?
            || snapshot.evaluations.len() != request.binding.names.len()
            || snapshot
                .evaluations
                .iter()
                .zip(&request.binding.names)
                .any(|(e, name)| e.mandate != *name)
        {
            return Err(Error::Untrusted);
        }
        if matches!(
            snapshot.state,
            State::Prepared | State::Dispatched | State::Succeeded
        ) && snapshot
            .evaluations
            .iter()
            .any(|e| !e.recorded || e.record.decision != Decision::Allow)
        {
            return Err(Error::Untrusted);
        }
        Ok(snapshot)
    }
    pub async fn begin(&self, request: Request) -> Result<Begin, Error> {
        request.validate()?;
        let snapshot = self.verify(&request, self.authority.prepare(&request).await?)?;
        match snapshot.state {
            State::Succeeded => {
                return Ok(Begin::Completed(snapshot.result.ok_or(Error::Untrusted)?))
            }
            State::Dispatched | State::Unknown => return Err(Error::Unknown),
            State::Prepared => {}
            _ => return Err(Error::Denied),
        }
        if now() < snapshot.created_at || now() >= snapshot.expires_at {
            return Err(Error::Denied);
        }
        let mut random = [0u8; 32];
        getrandom::getrandom(&mut random).map_err(|_| Error::Unavailable)?;
        let nonce = hex::encode(random);
        let claimed = self
            .authority
            .claim(&Claim {
                request: request.clone(),
                nonce: nonce.clone(),
            })
            .await
            .map_err(|e| {
                if matches!(e, Error::Unavailable) {
                    Error::Unknown
                } else {
                    e
                }
            })?;
        let snapshot = self.verify(&request, claimed.clone())?;
        if snapshot.state == State::Cancelled {
            return Err(Error::Denied);
        }
        if snapshot.state != State::Dispatched
            || snapshot.claim.as_deref() != Some(&nonce)
            || now() >= snapshot.expires_at
        {
            return Err(Error::Unknown);
        }
        Ok(Begin::Dispatch(Permit {
            request: Box::new(request),
            nonce,
            signed: claimed,
        }))
    }
    pub async fn finish(&self, permit: Permit, result: Result<Value, ()>) -> Result<Value, Error> {
        self.complete(*permit.request, permit.nonce, result).await
    }
    async fn complete(
        &self,
        request: Request,
        nonce: String,
        result: Result<Value, ()>,
    ) -> Result<Value, Error> {
        let state = if result.is_ok() {
            State::Succeeded
        } else {
            State::Unknown
        };
        let completion = Completion {
            request,
            nonce,
            state,
            result: result.ok(),
        };
        let signed = self
            .authority
            .complete(&completion)
            .await
            .map_err(|_| Error::Unknown)?;
        let snapshot = self.verify(&completion.request, signed)?;
        if snapshot.state == State::Succeeded {
            snapshot.result.ok_or(Error::Untrusted)
        } else {
            Err(Error::Unknown)
        }
    }
    pub async fn execute<F, Fut>(&self, request: Request, dispatch: F) -> Result<Value, Error>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<Value, ()>>,
    {
        match self.begin(request).await? {
            Begin::Completed(result) => Ok(result),
            Begin::Dispatch(permit) => {
                let result = dispatch(permit.request.id()?).await;
                self.finish(permit, result).await
            }
        }
    }
}
