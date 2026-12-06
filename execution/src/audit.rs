//! Public, blinded audit commitments and independently signed witness heads.
//! These attest to log continuity, not external execution or policy correctness.
use crate::{Error, KeyIds, PublicKeys, Record, Signed, CHECKPOINT_CONTEXT, SEGMENT_CONTEXT};
use serde::{Deserialize, Serialize};
use trusted_rail::rego;

pub const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Segments and checkpoints name their signers by key IDs.
pub const PROTOCOL: u32 = 3;
pub const SCOPE: &str = "blinded_authority_log_continuity";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub seq: u64,
    pub previous: String,
    pub event_sha256: String,
    pub digest: String,
}
impl Link {
    pub fn new(seq: u64, previous: String, event_sha256: String) -> Result<Self, Error> {
        let digest = rego::commitment(
            "trusted-rail.authority.link.v2",
            &(seq, &previous, &event_sha256),
        )
        .map_err(|_| Error::Invalid)?;
        Ok(Self {
            seq,
            previous,
            event_sha256,
            digest,
        })
    }
    pub fn verify(&self) -> Result<(), Error> {
        let hex = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if self.seq == 0
            || !hex(&self.previous)
            || !hex(&self.event_sha256)
            || Self::new(self.seq, self.previous.clone(), self.event_sha256.clone())?.digest
                != self.digest
        {
            return Err(Error::Untrusted);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    pub protocol: u32,
    pub authority_key_ids: KeyIds,
    pub after: u64,
    pub previous: String,
    pub links: Vec<Link>,
    pub issued_at: u64,
}
impl Record for Segment {
    const CONTEXT: &'static str = SEGMENT_CONTEXT;
}
impl Segment {
    /// Whether the segment names exactly these keys of the authority.
    pub fn is_by(&self, authority: &PublicKeys) -> bool {
        self.authority_key_ids == authority.ids()
    }
    pub fn head(&self) -> Result<(u64, String), Error> {
        if self.protocol != PROTOCOL
            || self.links.len() > 1024
            || self.after == 0 && self.previous != ZERO
        {
            return Err(Error::Untrusted);
        }
        let (mut seq, mut root) = (self.after, self.previous.clone());
        for link in &self.links {
            link.verify()?;
            seq = seq.checked_add(1).ok_or(Error::Untrusted)?;
            if link.seq != seq || link.previous != root {
                return Err(Error::Untrusted);
            }
            root = link.digest.clone();
        }
        Ok((seq, root))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub protocol: u32,
    pub authority_key_ids: KeyIds,
    pub witness_key_ids: KeyIds,
    pub seq: u64,
    pub root: String,
    pub witnessed_at: u64,
    pub scope: String,
}
impl Record for Checkpoint {
    const CONTEXT: &'static str = CHECKPOINT_CONTEXT;
}
impl Checkpoint {
    /// Whether the checkpoint is of this protocol and scope, and names exactly
    /// these keys of the authority and the witness.
    pub fn is_by(&self, authority: &PublicKeys, witness: &PublicKeys) -> bool {
        self.protocol == PROTOCOL
            && self.scope == SCOPE
            && self.authority_key_ids == authority.ids()
            && self.witness_key_ids == witness.ids()
    }
}
/// Verify a disclosed private event against its public, witnessed commitment.
/// The event includes a random nonce, so the public hash is not a dictionary
/// oracle for predictable policy or account data.
pub fn verify_event(link: &Link, event: &serde_json::Value) -> Result<(), Error> {
    link.verify()?;
    if rego::commitment("trusted-rail.authority.event.v2", event).map_err(|_| Error::Untrusted)?
        != link.event_sha256
    {
        return Err(Error::Untrusted);
    }
    Ok(())
}

/// Verify a complete export against a separately pinned witness. Supplying a
/// tail without its prefix cannot establish completeness. The caller decides
/// how fresh the witnessed_at time must be for its use case.
pub fn verify_trail(
    segments: &[Signed],
    checkpoint: &Signed,
    authority: &PublicKeys,
    witness: &PublicKeys,
) -> Result<Checkpoint, Error> {
    let cp: Checkpoint = witness.verify(checkpoint)?;
    if !cp.is_by(authority, witness) || !authority.distinct(witness) {
        return Err(Error::Untrusted);
    }
    let (mut seq, mut root) = (0, ZERO.to_owned());
    for signed in segments {
        let segment: Segment = authority.verify(signed)?;
        if !segment.is_by(authority) || segment.after != seq || segment.previous != root {
            return Err(Error::Untrusted);
        }
        (seq, root) = segment.head()?;
    }
    if seq != cp.seq || root != cp.root {
        return Err(Error::Untrusted);
    }
    Ok(cp)
}
