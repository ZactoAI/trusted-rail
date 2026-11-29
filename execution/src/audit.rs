//! Public, blinded audit commitments and independently signed witness heads.
//! These attest to log continuity, not external execution or policy correctness.
use crate::{Error, Signed};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use trusted_rail::rego;

pub const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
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
    pub authority_key: String,
    pub after: u64,
    pub previous: String,
    pub links: Vec<Link>,
    pub issued_at: u64,
}
impl Segment {
    pub fn head(&self) -> Result<(u64, String), Error> {
        if self.protocol != 2 || self.links.len() > 1024 || self.after == 0 && self.previous != ZERO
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
    pub authority_key: String,
    pub witness_key: String,
    pub seq: u64,
    pub root: String,
    pub witnessed_at: u64,
    pub scope: String,
}
pub fn sign(value: &impl Serialize, key: &SigningKey) -> Result<Signed, Error> {
    let bytes = rego::canonical_bytes(value).map_err(|_| Error::Invalid)?;
    Ok(Signed {
        signature: hex::encode(key.sign(&bytes).to_bytes()),
        signed: String::from_utf8(bytes).map_err(|_| Error::Invalid)?,
    })
}
pub fn verify<T: DeserializeOwned + Serialize>(signed: &Signed, pinned: &str) -> Result<T, Error> {
    if signed.signed.len() > 512 * 1024 {
        return Err(Error::Untrusted);
    }
    let raw: [u8; 32] = hex::decode(pinned)
        .map_err(|_| Error::Untrusted)?
        .try_into()
        .map_err(|_| Error::Untrusted)?;
    let key = VerifyingKey::from_bytes(&raw).map_err(|_| Error::Untrusted)?;
    let sig = Signature::from_slice(&hex::decode(&signed.signature).map_err(|_| Error::Untrusted)?)
        .map_err(|_| Error::Untrusted)?;
    key.verify_strict(signed.signed.as_bytes(), &sig)
        .map_err(|_| Error::Untrusted)?;
    let value: T = serde_json::from_str(&signed.signed).map_err(|_| Error::Untrusted)?;
    if rego::canonical_bytes(&value).map_err(|_| Error::Untrusted)? != signed.signed.as_bytes() {
        return Err(Error::Untrusted);
    }
    Ok(value)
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
    witness: &Signed,
    authority_key: &str,
    witness_key: &str,
) -> Result<Checkpoint, Error> {
    let cp: Checkpoint = verify(witness, witness_key)?;
    if cp.protocol != 2
        || cp.authority_key != authority_key
        || cp.witness_key != witness_key
        || authority_key == witness_key
        || cp.scope != "blinded_authority_log_continuity"
    {
        return Err(Error::Untrusted);
    }
    let (mut seq, mut root) = (0, ZERO.to_owned());
    for signed in segments {
        let segment: Segment = verify(signed, authority_key)?;
        if segment.authority_key != authority_key
            || segment.after != seq
            || segment.previous != root
        {
            return Err(Error::Untrusted);
        }
        (seq, root) = segment.head()?;
    }
    if seq != cp.seq || root != cp.root {
        return Err(Error::Untrusted);
    }
    Ok(cp)
}
