//! One protocol for wallet signers and observed runtime requests. Authorization
//! consumes budget once; claiming dispatch is a separate, revocation-fenced
//! transition. An ambiguous external outcome is never automatically resent.
use async_trait::async_trait;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    future::Future,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use trusted_contracts::ExecutionIdentity;
use trusted_rail::{rego, Decision, DecisionRecord};
pub mod audit;
pub mod certificate;
mod launch;
pub use launch::LaunchBinding;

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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub signed: String,
    pub signature: String,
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
}

/// Operator-configured endpoint and credentials. Never construct from agent input.
pub struct HttpAuthority {
    base: String,
    credentials: Credentials,
    client: reqwest::Client,
}
enum Credentials {
    User(certificate::Identity),
    File {
        path: std::path::PathBuf,
        issuer: String,
    },
}
impl HttpAuthority {
    pub fn new(base: String, identity: certificate::Identity) -> Result<Self, Error> {
        identity.claims()?;
        Self::configured(base, Credentials::User(identity))
    }
    fn configured(base: String, credentials: Credentials) -> Result<Self, Error> {
        let url = reqwest::Url::parse(&base).map_err(|_| Error::Invalid)?;
        if !matches!(url.scheme(), "https" | "http")
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::Invalid);
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| Error::Invalid)?;
        Ok(Self {
            base: base.trim_end_matches('/').into(),
            credentials,
            client,
        })
    }
    /// Executor credentials only, selected by the exact immutable execution binding.
    /// The file is read on each call to allow provisioning and rotation independently.
    pub fn from_identity_file(
        base: String,
        path: std::path::PathBuf,
        issuer: String,
    ) -> Result<Self, Error> {
        certificate::identities(&path, &issuer)?;
        Self::configured(base, Credentials::File { path, issuer })
    }
    fn identity(&self, body: &[u8]) -> Result<certificate::Identity, Error> {
        match &self.credentials {
            Credentials::User(identity) => Ok(identity.clone()),
            Credentials::File { path, issuer } => {
                let value: Value = serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
                let binding: Binding = serde_json::from_value(
                    value
                        .get("binding")
                        .unwrap_or(&value["request"]["binding"])
                        .clone(),
                )
                .map_err(|_| Error::Invalid)?;
                let mut matching = certificate::identities(path, issuer)?
                    .into_iter()
                    .filter(|i| {
                        i.claims().is_ok_and(|c| {
                            c.issuer == *issuer
                                && c.role == certificate::Role::Executor
                                && c.binding.as_ref() == Some(&binding)
                        })
                    });
                let identity = matching.next().ok_or(Error::Denied)?;
                if matching.next().is_some() {
                    return Err(Error::Invalid);
                }
                Ok(identity)
            }
        }
    }
    async fn post(&self, path: &str, body: &impl Serialize) -> Result<Signed, Error> {
        let url =
            reqwest::Url::parse(&format!("{}{path}", self.base)).map_err(|_| Error::Invalid)?;
        let body = serde_json::to_vec(body).map_err(|_| Error::Invalid)?;
        let mut request = self
            .client
            .post(url.clone())
            .header("content-type", "application/json");
        for (name, value) in self.identity(&body)?.headers("POST", url.path(), &body)? {
            request = request.header(name, value);
        }
        let mut response = request
            .body(body)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        match response.status().as_u16() {
            200 => {
                const MAX: usize = 512 * 1024;
                if response.content_length().is_some_and(|n| n > MAX as u64) {
                    return Err(Error::Untrusted);
                }
                let mut bytes = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
                    if bytes.len().saturating_add(chunk.len()) > MAX {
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
}

pub struct Client<T> {
    authority: T,
    key: VerifyingKey,
}
/// A dispatch claim is consumed by completion. Its nonce is created by the SDK,
/// independently for each invocation, never by the agent.
pub struct Permit {
    request: Box<Request>,
    nonce: String,
}
/// Durable correlation for an observed response. Restoring it can report an
/// outcome, but cannot obtain permission to dispatch the action again.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    request: Request,
    nonce: String,
}
impl Permit {
    pub fn receipt(&self) -> Receipt {
        Receipt {
            request: (*self.request).clone(),
            nonce: self.nonce.clone(),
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
        self.finish(
            Permit {
                request: Box::new(receipt.request),
                nonce: receipt.nonce,
            },
            result,
        )
        .await
    }
    pub fn new(authority: T, public_key: &str) -> Result<Self, Error> {
        let bytes: [u8; 32] = hex::decode(public_key)
            .map_err(|_| Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Invalid)?;
        Ok(Self { authority, key })
    }
    pub fn verify(&self, request: &Request, response: Signed) -> Result<Snapshot, Error> {
        if response.signed.len() > 512 * 1024 {
            return Err(Error::Untrusted);
        }
        let signature = hex::decode(response.signature).map_err(|_| Error::Untrusted)?;
        self.key
            .verify_strict(
                response.signed.as_bytes(),
                &Signature::from_slice(&signature).map_err(|_| Error::Untrusted)?,
            )
            .map_err(|_| Error::Untrusted)?;
        let snapshot: Snapshot =
            serde_json::from_str(&response.signed).map_err(|_| Error::Untrusted)?;
        if snapshot.protocol != PROTOCOL
            || snapshot.id != request.id()?
            || snapshot.request_sha256 != request.digest()?
            || rego::canonical_bytes(&snapshot).map_err(|_| Error::Untrusted)?
                != response.signed.as_bytes()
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
        let snapshot = self.verify(&request, claimed)?;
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
        }))
    }
    pub async fn finish(&self, permit: Permit, result: Result<Value, ()>) -> Result<Value, Error> {
        let state = if result.is_ok() {
            State::Succeeded
        } else {
            State::Unknown
        };
        let completion = Completion {
            request: (*permit.request).clone(),
            nonce: permit.nonce,
            state,
            result: result.ok(),
        };
        let signed = self
            .authority
            .complete(&completion)
            .await
            .map_err(|_| Error::Unknown)?;
        let snapshot = self.verify(&permit.request, signed)?;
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

#[cfg(test)]
mod credential_selection_tests {
    use super::*;
    use certificate::{Certificate, Identity, Role, DOMAIN};
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn node_file_reloads_selects_exact_executor_and_refuses_owner_fallback() {
        let root = ed25519_dalek::SigningKey::from_bytes(&[51; 32]);
        let holder = ed25519_dalek::SigningKey::from_bytes(&[52; 32]);
        let issuer = hex::encode(root.verifying_key().as_bytes());
        let binding:Binding=serde_json::from_value(serde_json::json!({"issuer":"standalone","owner":"alice","agent":"agent","names":["a"],"capabilities":["http-mandates-v2"],
            "execution":{"namespace":"alice","workload":"agent","allocation_id":"a","lease_id":"l","generation":1,"node_id":"n"}})).unwrap();
        let mint = |role: Role| Identity {
            certificate: Certificate {
                domain: DOMAIN.into(),
                id: certificate::random_id().unwrap(),
                issuer: issuer.clone(),
                user: "hosting-service".into(),
                public_key: hex::encode(holder.verifying_key().as_bytes()),
                role,
                parent: if role == Role::Owner {
                    None
                } else {
                    Some("aa".repeat(32))
                },
                binding: if role == Role::Executor {
                    Some(binding.clone())
                } else {
                    None
                },
                not_before: now(),
                expires_at: now() + 100,
            }
            .sign(&root)
            .unwrap(),
            private_key: hex::encode(holder.to_bytes()),
        };
        let dir = std::env::temp_dir().join(format!(
            "mandate-node-test-{}",
            certificate::random_id().unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("identities");
        std::fs::write(&path, b"[]").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let client = HttpAuthority::from_identity_file(
            "http://127.0.0.1:1".into(),
            path.clone(),
            issuer.clone(),
        )
        .unwrap();
        let request = serde_json::to_vec(&serde_json::json!({"binding":binding})).unwrap();
        assert!(client.identity(&request).is_err());
        std::fs::write(&path, serde_json::to_vec(&vec![mint(Role::Owner)]).unwrap()).unwrap();
        assert!(client.identity(&request).is_err());
        let identity = mint(Role::Executor);
        std::fs::write(&path, serde_json::to_vec(&vec![identity.clone()]).unwrap()).unwrap();
        assert_eq!(
            client.identity(&request).unwrap().claims().unwrap().role,
            Role::Executor
        );
        let mut other = binding;
        other.execution.generation += 1;
        assert!(client
            .identity(&serde_json::to_vec(&serde_json::json!({"binding":other})).unwrap())
            .is_err());
        std::fs::write(
            &path,
            serde_json::to_vec(&vec![identity.clone(), identity]).unwrap(),
        )
        .unwrap();
        assert!(client.identity(&request).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
