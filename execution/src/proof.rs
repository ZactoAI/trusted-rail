//! Checking a decision's proof after acting on it. The Authority signs a decision at
//! once and proves it later, in a run with others of the same mandate. An enforcer
//! that kept the signed decision checks that a valid proof covers exactly it.
use crate::{Error, Evaluation, Request, Snapshot};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use trusted_rail::{rego, DecisionRecord};

/// Asks for the runs that cover an execution's decisions. A run is fetched first
/// without its proof: one proof covers many decisions and is megabytes long.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofRequest {
    pub request: Request,
    pub receipts: bool,
}

/// A mandate's proven run of decisions.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub mandate: String,
    pub generation: u64,
    /// This decision's place in `records`, from 0.
    pub position: usize,
    /// The guest's key hash (`vk.bytes32()`). It only names one of the enforcer's
    /// approved programs, and is never trusted as a key.
    pub program_vkey_hash: String,
    /// The whole run, in order. They give the proof's public values again.
    pub records: Vec<DecisionRecord>,
    /// The proof, in base64, when it was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
}

/// One entry per mandate of the binding, in its order; `None` while unproven.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proofs {
    pub id: String,
    pub runs: Vec<Option<Run>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// No proof covers the decision yet.
    Unproven,
    /// The program is not one the enforcer approved. This is no evidence against the
    /// decision: the Authority may prove with a newer guest than the enforcer knows.
    UnknownProgram,
    /// The run is not verified yet and came without its proof.
    ReceiptNeeded,
    /// The records are no run, or the proof does not verify under its approved program.
    Invalid,
    /// A valid proof covers another decision in this one's place.
    Contradicts,
    Valid,
}

/// The enforcer's approved programs and their verifier.
pub trait ProofVerifier: Send + Sync {
    /// Whether `receipt` proves `public_values` under the approved program with this key
    /// hash. Without a receipt: `Valid` if it verified these values before, else
    /// `ReceiptNeeded`.
    fn verify(
        &self,
        program_vkey_hash: &str,
        public_values: &[u8],
        receipt: Option<&[u8]>,
    ) -> Outcome;
}

impl Run {
    fn check(&self, signed: &Evaluation, verifier: &dyn ProofVerifier) -> Outcome {
        let Ok(public_values) = rego::batch_record(&self.records)
            .and_then(|summary| rego::encode_batch_public_values(&summary))
        else {
            return Outcome::Invalid;
        };
        let Ok(receipt) = self
            .receipt
            .as_ref()
            .map(|r| STANDARD.decode(r))
            .transpose()
        else {
            return Outcome::Invalid;
        };
        match verifier.verify(&self.program_vkey_hash, &public_values, receipt.as_deref()) {
            Outcome::Valid if self.records.get(self.position) != Some(&signed.record) => {
                Outcome::Contradicts
            }
            outcome => outcome,
        }
    }
}

impl Proofs {
    /// The outcome for each mandate of `snapshot`, the signed answer that was acted on.
    /// An answer for other mandates or another execution is `Untrusted`.
    pub fn check(
        &self,
        snapshot: &Snapshot,
        verifier: &dyn ProofVerifier,
    ) -> Result<Vec<Outcome>, Error> {
        if self.id != snapshot.id
            || self.runs.len() != snapshot.evaluations.len()
            || self.runs.iter().zip(&snapshot.evaluations).any(|(r, e)| {
                r.as_ref()
                    .is_some_and(|r| r.mandate != e.mandate || r.generation != e.generation)
            })
        {
            return Err(Error::Untrusted);
        }
        Ok(self
            .runs
            .iter()
            .zip(&snapshot.evaluations)
            .map(|(run, signed)| {
                run.as_ref()
                    .map_or(Outcome::Unproven, |run| run.check(signed, verifier))
            })
            .collect())
    }
}
