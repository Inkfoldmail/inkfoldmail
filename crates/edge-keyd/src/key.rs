//! The TLS key and the one thing it signs: the server's half of a TLS 1.3 handshake (RFC 8446, 4.4.3).
//!
//! Not reviewed by a cryptographer. No memory is locked yet (T13, OP-15).

use std::fmt;

use inkfold_obs::Redacted;
use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::sign::Signer;

/// What TLS 1.3 puts in front of the transcript hash, after 64 spaces.
const CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";

/// A private key with the one scheme that it signs in. It cannot be copied, and nothing gives the key out.
pub struct TlsKey {
    signer: Box<dyn Signer>,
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
        Ok(Self { signer })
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

    /// A key that signs through `signer`, to see if it was used and to let it fail.
    #[cfg(test)]
    pub fn with(signer: Box<dyn Signer>) -> Self {
        Self { signer }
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
