//! Signatures over a record's canonical bytes, one per algorithm of the
//! signer. A verifier holds the signer's full key set and requires a valid
//! signature for each of its keys, and nothing else.
use crate::algorithms::{Algorithm, Key, PublicKey};
use crate::{Error, Signed};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use trusted_rail::rego;

pub const SNAPSHOT_CONTEXT: &str = "trusted-rail.execution.snapshot.v2";
pub const SEGMENT_CONTEXT: &str = "trusted-rail.audit.segment.v3";
pub const CHECKPOINT_CONTEXT: &str = "trusted-rail.audit.checkpoint.v3";
const MAX_SIGNED: usize = 512 * 1024;
const MAX_SIGNATURES: usize = 8;

/// A signed type.
pub trait Record: Serialize + DeserializeOwned {
    /// Names the type in every signature over it, so a signature made for one
    /// type never verifies as another. Its version is the protocol version of
    /// the type's format.
    const CONTEXT: &'static str;
}

/// What every algorithm signs: the context's length as one byte, the context,
/// then the record's canonical bytes.
fn message<T: Record>(bytes: &[u8]) -> Vec<u8> {
    let context = T::CONTEXT.as_bytes();
    let length = u8::try_from(context.len()).expect("a context is under 256 bytes");
    [&[length], context, bytes].concat()
}

/// One signature in `Signed::signatures`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub algorithm: String,
    pub signature: String,
}

/// Key IDs by algorithm name: lowercase hex of `sha256` over the raw public key.
pub type KeyIds = BTreeMap<String, String>;

/// One party's signing keys, one per algorithm.
pub struct Signer {
    keys: Vec<(PublicKey, Box<dyn Key>)>,
}
impl Signer {
    pub fn new(keys: Vec<Box<dyn Key>>) -> Result<Self, Error> {
        let keys: Vec<_> = keys
            .into_iter()
            .map(|key| (key.public_key(), key))
            .collect();
        let algorithms: BTreeSet<_> = keys.iter().map(|(public, _)| public.algorithm()).collect();
        if keys.is_empty() || algorithms.len() != keys.len() {
            return Err(Error::Invalid);
        }
        Ok(Self { keys })
    }
    pub fn public_keys(&self) -> PublicKeys {
        PublicKeys(
            self.keys
                .iter()
                .map(|(public, _)| (public.algorithm(), public.clone()))
                .collect(),
        )
    }
}

/// Signs the canonical bytes of `value` with every key of the signer. Each
/// signature is checked against its key's public key before it is returned.
pub fn sign<T: Record>(value: &T, signer: &Signer) -> Result<Signed, Error> {
    let bytes = rego::canonical_bytes(value).map_err(|_| Error::Invalid)?;
    let message = message::<T>(&bytes);
    let mut signatures = Vec::new();
    for (public, key) in &signer.keys {
        let signature = key.sign(&message)?;
        if !public.verify(&message, &signature) {
            return Err(Error::Invalid);
        }
        signatures.push(Entry {
            algorithm: public.algorithm().name().into(),
            signature: hex::encode(signature),
        });
    }
    Ok(Signed {
        signed: String::from_utf8(bytes).map_err(|_| Error::Invalid)?,
        signatures,
    })
}

/// One party's full public keys, at least one. Signatures are checked only
/// with these, never with a key read from a record.
#[derive(Clone)]
pub struct PublicKeys(BTreeMap<Algorithm, PublicKey>);
impl PublicKeys {
    /// Parses a key set such as `{"ed25519": "<hex>", "ml-dsa-65": "<hex>"}`.
    /// An empty set or an unknown algorithm name is a configuration error.
    pub fn from_hex(set: &BTreeMap<String, String>) -> Result<Self, Error> {
        let keys = set
            .iter()
            .map(|(name, key)| {
                let algorithm = Algorithm::from_name(name).ok_or(Error::Invalid)?;
                let raw = hex::decode(key).map_err(|_| Error::Invalid)?;
                Ok((algorithm, PublicKey::from_raw(algorithm, &raw)?))
            })
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        if keys.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(Self(keys))
    }
    /// The full key set in hex, as `from_hex` reads it.
    pub fn to_hex(&self) -> BTreeMap<String, String> {
        self.0
            .iter()
            .map(|(algorithm, key)| (algorithm.name().into(), hex::encode(key.raw())))
            .collect()
    }
    /// The key IDs that audit records carry.
    pub fn ids(&self) -> KeyIds {
        self.0
            .iter()
            .map(|(algorithm, key)| {
                (
                    algorithm.name().into(),
                    hex::encode(Sha256::digest(key.raw())),
                )
            })
            .collect()
    }
    /// Whether the two parties share no key.
    pub(crate) fn distinct(&self, other: &Self) -> bool {
        self.0.iter().all(|(algorithm, key)| {
            other
                .0
                .get(algorithm)
                .is_none_or(|other| other.raw() != key.raw())
        })
    }
    /// Checks that `signed` carries exactly one valid signature for each key
    /// here and no other, and returns the signed value.
    pub fn verify<T: Record>(&self, signed: &Signed) -> Result<T, Error> {
        if signed.signed.len() > MAX_SIGNED || signed.signatures.len() > MAX_SIGNATURES {
            return Err(Error::Untrusted);
        }
        let message = message::<T>(signed.signed.as_bytes());
        let mut seen = BTreeSet::new();
        for entry in &signed.signatures {
            let algorithm = Algorithm::from_name(&entry.algorithm).ok_or(Error::Untrusted)?;
            let key = self.0.get(&algorithm).ok_or(Error::Untrusted)?;
            let signature = hex::decode(&entry.signature).map_err(|_| Error::Untrusted)?;
            if !seen.insert(algorithm) || !key.verify(&message, &signature) {
                return Err(Error::Untrusted);
            }
        }
        if seen.len() != self.0.len() {
            return Err(Error::Untrusted);
        }
        let value: T = serde_json::from_str(&signed.signed).map_err(|_| Error::Untrusted)?;
        if rego::canonical_bytes(&value).map_err(|_| Error::Untrusted)? != signed.signed.as_bytes()
        {
            return Err(Error::Untrusted);
        }
        Ok(value)
    }
}
