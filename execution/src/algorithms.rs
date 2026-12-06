//! Every supported signature algorithm. A new one is a line in `algorithms!`,
//! a variant of `PublicKey` and an implementation of `Key`; nothing else names
//! one. Algorithms sign and verify whole messages: the caller binds the record
//! type into the message, the same way for every algorithm.
use crate::Error;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};

/// Declares each algorithm once, with its name in records and key sets.
macro_rules! algorithms {
    ($($(#[$doc:meta])* $variant:ident => $name:literal,)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Algorithm {
            $($(#[$doc])* $variant,)+
        }
        impl Algorithm {
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}
algorithms! {
    Ed25519 => "ed25519",
    /// FIPS 204, deterministic, with the empty FIPS 204 context.
    MlDsa65 => "ml-dsa-65",
}

/// One public key and the algorithm it belongs to.
#[derive(Clone)]
pub enum PublicKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    MlDsa65(Box<ml_dsa::VerifyingKey<MlDsa65>>),
}
impl PublicKey {
    pub fn from_raw(algorithm: Algorithm, raw: &[u8]) -> Result<Self, Error> {
        Ok(match algorithm {
            Algorithm::Ed25519 => Self::Ed25519(
                ed25519_dalek::VerifyingKey::from_bytes(
                    raw.try_into().map_err(|_| Error::Invalid)?,
                )
                .map_err(|_| Error::Invalid)?,
            ),
            Algorithm::MlDsa65 => Self::MlDsa65(Box::new(ml_dsa::VerifyingKey::decode(
                &EncodedVerifyingKey::<MlDsa65>::try_from(raw).map_err(|_| Error::Invalid)?,
            ))),
        })
    }
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ed25519(_) => Algorithm::Ed25519,
            Self::MlDsa65(_) => Algorithm::MlDsa65,
        }
    }
    pub fn raw(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.to_bytes().to_vec(),
            Self::MlDsa65(key) => key.encode().to_vec(),
        }
    }
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Ed25519(key) => ed25519_dalek::Signature::from_slice(signature)
                .is_ok_and(|signature| key.verify_strict(message, &signature).is_ok()),
            Self::MlDsa65(key) => EncodedSignature::<MlDsa65>::try_from(signature)
                .ok()
                .and_then(|encoded| ml_dsa::Signature::decode(&encoded))
                .is_some_and(|signature| key.verify_with_context(message, &[], &signature)),
        }
    }
}

/// A signing key of one algorithm, such as one held in memory, an HSM or a
/// KMS. Records are signed without a bound, so a key is stateless: XMSS and
/// LMS keys don't fit.
pub trait Key: Send + Sync {
    fn public_key(&self) -> PublicKey;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error>;
}
impl Key for ed25519_dalek::SigningKey {
    fn public_key(&self) -> PublicKey {
        PublicKey::Ed25519(self.verifying_key())
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(ed25519_dalek::Signer::sign(self, message)
            .to_bytes()
            .to_vec())
    }
}
/// Made with `ml_dsa::SigningKey::from_seed` from a 32-byte FIPS 204 seed (ξ).
impl Key for ml_dsa::SigningKey<MlDsa65> {
    fn public_key(&self) -> PublicKey {
        PublicKey::MlDsa65(Box::new(self.expanded_key().verifying_key()))
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let signature = self
            .expanded_key()
            .sign_deterministic(message, &[])
            .map_err(|_| Error::Invalid)?;
        Ok(signature.encode().to_vec())
    }
}
