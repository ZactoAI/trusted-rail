//! Mandate-issued user certificates and proof-of-possession request signatures.
//! This is a versioned application protocol, not an X.509 or RFC 9421 encoding.
use crate::{Binding, Error, Signed};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use trusted_rail::rego;

pub const DOMAIN: &str = "mandate.user-certificate.v1";
pub const REQUEST_DOMAIN: &str = "mandate.authenticated-request.v1";
pub const WINDOW: u64 = 60;
pub const MAX_LIFETIME: u64 = 366 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Executor,
    Auditor,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub domain: String,
    pub id: String,
    pub issuer: String,
    pub user: String,
    pub public_key: String,
    pub role: Role,
    pub parent: Option<String>,
    pub binding: Option<Binding>,
    pub not_before: u64,
    pub expires_at: u64,
}

pub fn public_key(value: &str) -> Result<VerifyingKey, Error> {
    if !hex_id(value) {
        return Err(Error::Invalid);
    }
    let bytes: [u8; 32] = hex::decode(value)
        .map_err(|_| Error::Invalid)?
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Invalid)?;
    if key.is_weak() {
        return Err(Error::Invalid);
    }
    Ok(key)
}
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
pub fn random_id() -> Result<String, Error> {
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Unavailable)?;
    Ok(hex::encode(bytes))
}
fn hex_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Certificate {
    pub fn validate(&self) -> Result<(), Error> {
        if self.domain != DOMAIN
            || !hex_id(&self.id)
            || !crate::valid_name(&self.user)
            || self.expires_at <= self.not_before
            || self.expires_at - self.not_before > MAX_LIFETIME
            || self.parent.as_ref().is_some_and(|p| !hex_id(p))
        {
            return Err(Error::Invalid);
        }
        public_key(&self.public_key)?;
        public_key(&self.issuer)?;
        match self.role {
            Role::Owner if self.parent.is_none() && self.binding.is_none() => (),
            Role::Auditor if self.parent.is_some() && self.binding.is_none() => (),
            Role::Executor if self.parent.is_some() => {
                let binding = self.binding.as_ref().ok_or(Error::Invalid)?;
                // `user` is the Mandate account; `binding.owner` is a resource
                // namespace owned by it. Authority checks that relationship when
                // issuing and using the certificate. They need not be identical.
                // Reuse the execution protocol's identity and capability validation.
                let kind = if binding.capabilities == [crate::WALLET_CAPABILITY] {
                    crate::Kind::WalletSign
                } else if binding.capabilities == [crate::HTTP_CAPABILITY] {
                    crate::Kind::HttpRequest
                } else {
                    return Err(Error::Invalid);
                };
                crate::Request {
                    binding: binding.clone(),
                    action_id: "certificate-check".into(),
                    kind,
                    action: crate::Action {
                        operation: "check".into(),
                        resource: "check".into(),
                        parameters: serde_json::json!({}),
                    },
                    payload_sha256: "00".repeat(32),
                }
                .validate()?;
            }
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }
    pub fn sign(&self, issuer: &SigningKey) -> Result<Signed, Error> {
        self.validate()?;
        if self.issuer != hex::encode(issuer.verifying_key().as_bytes()) {
            return Err(Error::Invalid);
        }
        let bytes = rego::canonical_bytes(self).map_err(|_| Error::Invalid)?;
        Ok(Signed {
            signature: hex::encode(issuer.sign(&bytes).to_bytes()),
            signed: String::from_utf8(bytes).map_err(|_| Error::Invalid)?,
        })
    }
    pub fn verify(signed: &Signed, issuer: &str, now: u64) -> Result<Self, Error> {
        if signed.signed.len() > 8192 {
            return Err(Error::Untrusted);
        }
        let key = public_key(issuer)?;
        verify_signature(&key, signed.signed.as_bytes(), &signed.signature)?;
        let cert: Self = serde_json::from_str(&signed.signed).map_err(|_| Error::Untrusted)?;
        cert.validate()?;
        if cert.issuer != issuer
            || now < cert.not_before
            || now >= cert.expires_at
            || rego::canonical_bytes(&cert).map_err(|_| Error::Untrusted)?
                != signed.signed.as_bytes()
        {
            return Err(Error::Untrusted);
        }
        Ok(cert)
    }
}
fn verify_signature(key: &VerifyingKey, bytes: &[u8], signature: &str) -> Result<(), Error> {
    let bytes_sig = hex::decode(signature).map_err(|_| Error::Untrusted)?;
    let sig = Signature::from_slice(&bytes_sig).map_err(|_| Error::Untrusted)?;
    key.verify_strict(bytes, &sig).map_err(|_| Error::Untrusted)
}

// Intentionally no Debug: this contains the client's private key, never sent.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub certificate: Signed,
    pub private_key: String,
}
impl Identity {
    pub fn claims(&self) -> Result<Certificate, Error> {
        let c: Certificate =
            serde_json::from_str(&self.certificate.signed).map_err(|_| Error::Invalid)?;
        Certificate::verify(&self.certificate, &c.issuer, crate::now())
    }
    pub fn headers(
        &self,
        method: &str,
        target: &str,
        body: &[u8],
    ) -> Result<Vec<(&'static str, String)>, Error> {
        let c = self.claims()?;
        let seed: [u8; 32] = hex::decode(&self.private_key)
            .map_err(|_| Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let key = SigningKey::from_bytes(&seed);
        if c.public_key != hex::encode(key.verifying_key().as_bytes()) {
            return Err(Error::Invalid);
        }
        let time = crate::now();
        let nonce = random_id()?;
        let encoded = serde_json::to_vec(&self.certificate).map_err(|_| Error::Invalid)?;
        let base = signature_base(&c.user, &encoded, method, target, body, time, &nonce)?;
        Ok(vec![
            ("authorization", format!("Mandate {}", hex::encode(encoded))),
            ("x-mandate-user", c.user),
            ("x-mandate-time", time.to_string()),
            ("x-mandate-nonce", nonce),
            (
                "x-mandate-signature",
                hex::encode(key.sign(&base).to_bytes()),
            ),
        ])
    }
}
fn signature_base(
    user: &str,
    certificate: &[u8],
    method: &str,
    target: &str,
    body: &[u8],
    time: u64,
    nonce: &str,
) -> Result<Vec<u8>, Error> {
    rego::canonical_bytes(&serde_json::json!({"domain":REQUEST_DOMAIN,"user":user,"certificate_sha256":digest(certificate),
        "method":method,"target":target,"body_sha256":digest(body),"time":time,"nonce":nonce})).map_err(|_| Error::Invalid)
}

pub struct RequestProof<'a> {
    pub authorization: &'a str,
    pub user: &'a str,
    pub time: &'a str,
    pub nonce: &'a str,
    pub signature: &'a str,
}
impl RequestProof<'_> {
    pub fn verify(
        &self,
        issuer: &str,
        method: &str,
        target: &str,
        body: &[u8],
        now: u64,
    ) -> Result<(Certificate, Signed, u64), Error> {
        if self.authorization.len() > 20000
            || !hex_id(self.nonce)
            || self.signature.len() != 128
            || self.time.len() > 20
        {
            return Err(Error::Untrusted);
        }
        let time: u64 = self.time.parse().map_err(|_| Error::Untrusted)?;
        if now.abs_diff(time) > WINDOW {
            return Err(Error::Untrusted);
        }
        let encoded = hex::decode(
            self.authorization
                .strip_prefix("Mandate ")
                .ok_or(Error::Denied)?,
        )
        .map_err(|_| Error::Untrusted)?;
        let signed: Signed = serde_json::from_slice(&encoded).map_err(|_| Error::Untrusted)?;
        let cert = Certificate::verify(&signed, issuer, now)?;
        if cert.user != self.user {
            return Err(Error::Denied);
        }
        let base = signature_base(self.user, &encoded, method, target, body, time, self.nonce)?;
        verify_signature(&public_key(&cert.public_key)?, &base, self.signature)?;
        Ok((cert, signed, time.saturating_add(WINDOW)))
    }
}

/// Private credential files only; refuses symlinks and group/world access.
#[cfg(unix)]
pub fn read_private(path: &std::path::Path) -> Result<Vec<u8>, Error> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Unavailable)?;
    let meta = file.metadata().map_err(|_| Error::Unavailable)?;
    if !meta.is_file()
        || meta.permissions().mode() & 0o077 != 0
        || ![0, unsafe { libc::geteuid() }].contains(&meta.uid())
    {
        return Err(Error::Invalid);
    }
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    if bytes.len() > 1024 * 1024 {
        return Err(Error::Invalid);
    }
    Ok(bytes)
}

/// Reloaded on every call so rotation does not require restarting a gateway.
#[cfg(unix)]
pub fn identities(path: &std::path::Path, issuer: &str) -> Result<Vec<Identity>, Error> {
    public_key(issuer)?;
    let list: Vec<Identity> =
        serde_json::from_slice(&read_private(path)?).map_err(|_| Error::Invalid)?;
    // Invalid or expired entries cannot disable other users; selection checks
    // validity and pinned issuer before any credential is sent.
    Ok(list)
}
#[cfg(unix)]
pub fn for_user(path: &std::path::Path, issuer: &str, user: &str) -> Result<Identity, Error> {
    let mut candidates = identities(path, issuer)?.into_iter().filter(|identity| {
        identity
            .claims()
            .is_ok_and(|c| c.issuer == issuer && c.user == user && c.role == Role::Owner)
    });
    let identity = candidates.next().ok_or(Error::Denied)?;
    if candidates.next().is_some() {
        return Err(Error::Invalid);
    }
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn identity() -> (SigningKey, Identity) {
        let root = SigningKey::from_bytes(&[3; 32]);
        let key = SigningKey::from_bytes(&[4; 32]);
        let cert = Certificate {
            domain: DOMAIN.into(),
            id: "ab".repeat(32),
            issuer: hex::encode(root.verifying_key().as_bytes()),
            user: "alice".into(),
            public_key: hex::encode(key.verifying_key().as_bytes()),
            role: Role::Owner,
            parent: None,
            binding: None,
            not_before: crate::now(),
            expires_at: crate::now() + 3600,
        };
        let identity = Identity {
            certificate: cert.sign(&root).unwrap(),
            private_key: hex::encode(key.to_bytes()),
        };
        (root, identity)
    }
    #[test]
    fn expiration_issuer_signature_and_canonical_encoding_are_enforced() {
        let (root, id) = identity();
        let cert = id.claims().unwrap();
        for time in [cert.not_before - 1, cert.expires_at] {
            assert!(Certificate::verify(&id.certificate, &cert.issuer, time).is_err());
        }
        assert!(Certificate::verify(
            &id.certificate,
            &hex::encode(SigningKey::from_bytes(&[5; 32]).verifying_key().as_bytes()),
            crate::now()
        )
        .is_err());
        let mut bad = id.certificate.clone();
        bad.signed.push(' ');
        bad.signature = hex::encode(root.sign(bad.signed.as_bytes()).to_bytes());
        assert!(Certificate::verify(&bad, &cert.issuer, crate::now()).is_err());
        let mut forged = id.certificate.clone();
        forged.signed = forged.signed.replace("alice", "bob");
        assert!(Certificate::verify(&forged, &cert.issuer, crate::now()).is_err());
    }
    #[test]
    fn request_window_and_holder_key_are_enforced() {
        let (_, mut id) = identity();
        let issuer = id.claims().unwrap().issuer;
        let h: std::collections::HashMap<_, _> = id
            .headers("POST", "/v2/executions/prepare?x=1", b"{}")
            .unwrap()
            .into_iter()
            .collect();
        let proof = RequestProof {
            authorization: &h["authorization"],
            user: &h["x-mandate-user"],
            time: &h["x-mandate-time"],
            nonce: &h["x-mandate-nonce"],
            signature: &h["x-mandate-signature"],
        };
        let time = proof.time.parse::<u64>().unwrap();
        assert!(proof
            .verify(&issuer, "POST", "/v2/executions/prepare?x=1", b"{}", time)
            .is_ok());
        assert!(proof
            .verify(
                &issuer,
                "POST",
                "/v2/executions/prepare?x=1",
                b"{}",
                time + WINDOW + 1
            )
            .is_err());
        id.private_key = "33".repeat(32);
        assert!(id.headers("GET", "/", b"").is_err());
    }
    #[test]
    fn private_files_refuse_symlinks_public_permissions_and_wrong_user_or_issuer() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (_, id) = identity();
        let cert = id.claims().unwrap();
        let dir =
            std::env::temp_dir().join(format!("mandate-certificate-test-{}", random_id().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("identity");
        std::fs::write(&file, serde_json::to_vec(&vec![id]).unwrap()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private(&file).is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(for_user(&file, &cert.issuer, "alice").is_ok());
        assert!(for_user(&file, &cert.issuer, "bob").is_err());
        let link = dir.join("link");
        symlink(&file, &link).unwrap();
        assert!(read_private(&link).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
