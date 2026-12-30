//! The TLS key and the one thing it signs: the server's half of a TLS 1.3 handshake (RFC 8446, 4.4.3). The link's key
//! and the one thing it signs: the client's half of the handshake with the vault (SCR-084). Two types, and neither is
//! made from the other.
//!
//! Not reviewed by a cryptographer. No memory is locked yet (T13, OP-15).

use std::fmt;

use inkfold_obs::Redacted;
use inkfold_signed::ed25519::SIGNATURE_LEN;
use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::sign::Signer;

/// What TLS 1.3 puts in front of the transcript hash, after 64 spaces.
const CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";
/// The same for the link, where the edge is the client.
const LINK_CONTEXT: &[u8] = b"TLS 1.3, client CertificateVerify\0";

/// A private key with the one scheme that it signs in. It cannot be copied, and nothing gives the key out.
pub struct TlsKey {
    signer: Box<dyn Signer>,
    /// The `SubjectPublicKeyInfo`, to see that the link's key serves nothing else.
    public: Vec<u8>,
}

/// Not a P-256 or Ed25519 key in PKCS #8. It does not say more, because the bytes are secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRefused;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignRefused {
    /// For TLS: the scheme is not the key's, or the hash has neither 32 nor 48 bytes. For DKIM: the daemon has no
    /// key for the domain, or the header fields break a rule.
    WrongValue,
    /// The library did not sign, or the clock gives no date for a DKIM signature.
    Failed,
}

impl TlsKey {
    /// Takes the only copy of the key's bytes. The library wipes them, also when it refuses the key.
    pub fn load(pkcs8: Vec<u8>) -> Result<Self, KeyRefused> {
        let key = default_provider()
            .key_provider
            .load_private_key(PrivatePkcs8KeyDer::from(pkcs8).into())
            .map_err(|_| KeyRefused)?;
        // A key has at most one of the two. RSA would need a list of its own (O-42).
        let schemes = [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
        ];
        let signer = key.choose_scheme(&schemes).ok_or(KeyRefused)?;
        let public = key.public_key().ok_or(KeyRefused)?.to_vec();
        Ok(Self { signer, public })
    }

    /// Signs `transcript_hash` as a TLS 1.3 server. The signed bytes are made here, so no caller can have
    /// another kind of message signed.
    pub fn sign_tls13(
        &self,
        scheme: u16,
        transcript_hash: &[u8],
    ) -> Result<Redacted<Vec<u8>>, SignRefused> {
        if scheme != u16::from(self.signer.scheme()) || !matches!(transcript_hash.len(), 32 | 48) {
            return Err(SignRefused::WrongValue);
        }
        let message = [&[b' '; 64], CONTEXT, transcript_hash].concat();
        self.signer
            .sign(&message)
            .map(Redacted::new)
            .map_err(|_| SignRefused::Failed)
    }

    pub fn public_half(&self) -> &[u8] {
        &self.public
    }

    /// A key that signs through `signer`, to see if it was used and to let it fail.
    #[cfg(test)]
    pub fn with(signer: Box<dyn Signer>) -> Self {
        let public = Vec::new();
        Self { signer, public }
    }
}

/// The private key of the link to the vault: Ed25519, and nothing else (SCR-084, decisions 2 and 4). It cannot be
/// copied, nothing gives the key out, and it has no `Debug`.
pub struct LinkKey {
    signer: Box<dyn Signer>,
    public: Vec<u8>,
}

impl LinkKey {
    /// Takes the only copy of the key's bytes. The library wipes them, also when it refuses the key.
    pub fn load(pkcs8: Vec<u8>) -> Result<Self, KeyRefused> {
        let key = default_provider()
            .key_provider
            .load_private_key(PrivatePkcs8KeyDer::from(pkcs8).into())
            .map_err(|_| KeyRefused)?;
        let signer = key.choose_scheme(&[SignatureScheme::ED25519]);
        let signer = signer.ok_or(KeyRefused)?;
        let public = key.public_key().ok_or(KeyRefused)?.to_vec();
        Ok(Self { signer, public })
    }

    /// Signs `transcript_hash` as a TLS 1.3 client, and nothing else: the signed bytes are made here.
    pub fn sign(
        &self,
        transcript_hash: &[u8],
    ) -> Result<Redacted<[u8; SIGNATURE_LEN]>, SignRefused> {
        if !matches!(transcript_hash.len(), 32 | 48) {
            return Err(SignRefused::WrongValue);
        }
        let message = [&[b' '; 64], LINK_CONTEXT, transcript_hash].concat();
        let signature = self
            .signer
            .sign(&message)
            .map_err(|_| SignRefused::Failed)?;
        let signature = signature.try_into().map_err(|_| SignRefused::Failed)?;
        Ok(Redacted::new(signature))
    }

    pub fn public_half(&self) -> &[u8] {
        &self.public
    }

    /// As [`TlsKey::with`]. Its public half is that of no key, and not the empty one of the other fake.
    #[cfg(test)]
    pub fn with(signer: Box<dyn Signer>) -> Self {
        let public = vec![0];
        Self { signer, public }
    }
}

impl fmt::Debug for TlsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsKey")
            .field("scheme", &self.signer.scheme())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub mod tests;
