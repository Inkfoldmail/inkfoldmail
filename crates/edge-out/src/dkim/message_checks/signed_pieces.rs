//! The checked signature prefix and a lending source for the signed message.

use inkfold_evp::{DkimSignatures, KeydToOut};

use super::InspectedMessage;
use crate::client::{CheckedMessage, PieceSource, SourceFault};
use crate::dkim::{NotSigned, signature_fields};

/// SCR-057, decision 2.
const MAX_SIGNATURE_FIELDS: usize = 1_880;
const ED25519_SIGNATURE_BASE64_LEN: usize = 88;
const RSA_SIGNATURE_BASE64_LEN: usize = 344;

pub(crate) struct SignedMessage<'a> {
    prefix: &'a [u8],
    summary: CheckedMessage,
}

impl InspectedMessage {
    /// Checks the corresponding signer's reply. The caller owns its connection and request ordering.
    pub(crate) fn signed<'a>(self, answer: &KeydToOut<'a>) -> Result<SignedMessage<'a>, NotSigned> {
        let prefix = match *answer {
            KeydToOut::Refused(refusal) => return Err(NotSigned::Refused(refusal)),
            KeydToOut::DkimSignatures(DkimSignatures { fields }) => fields,
        };
        if prefix.len() > MAX_SIGNATURE_FIELDS {
            return Err(NotSigned::BadAnswer);
        }
        let fields = signature_fields(prefix).ok_or(NotSigned::BadAnswer)?;
        let expected = encode_body_hash(&self.signing.body_hash);
        if !fields
            .into_iter()
            .zip([ED25519_SIGNATURE_BASE64_LEN, RSA_SIGNATURE_BASE64_LEN])
            .all(|(field, signature_len)| matches_signature_field(field, &expected, signature_len))
        {
            return Err(NotSigned::BadAnswer);
        }
        let summary = self
            .smtp
            .with_prefix(prefix)
            .map_err(|_| NotSigned::BadAnswer)?;
        Ok(SignedMessage { prefix, summary })
    }
}

impl<'a> SignedMessage<'a> {
    /// Includes the exact signer prefix once and forwards data and completion from the fresh source.
    pub(crate) fn pieces<S: PieceSource>(
        self,
        original: S,
    ) -> (CheckedMessage, SignedPieces<'a, S>) {
        let pieces = SignedPieces {
            prefix: Some(self.prefix),
            original,
        };
        (self.summary, pieces)
    }
}

pub(crate) struct SignedPieces<'a, S> {
    prefix: Option<&'a [u8]>,
    original: S,
}

impl<S: PieceSource> PieceSource for SignedPieces<'_, S> {
    async fn next(&mut self) -> Result<Option<&[u8]>, SourceFault> {
        if let Some(prefix) = self.prefix.take() {
            Ok(Some(prefix))
        } else {
            self.original.next().await
        }
    }
}

/// Checks the folded form emitted by SCR-057 without verifying the signature.
fn matches_signature_field(field: &[u8], expected: &[u8; 44], signature_len: usize) -> bool {
    let mut tags = field.split(|byte| *byte == b';').skip(2);
    if tags.next() != Some(b"\r\n c=relaxed/relaxed") {
        return false;
    }
    for prefix in [
        &b"\r\n d="[..],
        b"\r\n s=",
        b"\r\n t=",
        b"\r\n x=",
        b"\r\n h=",
    ] {
        let Some(value) = tags.next().and_then(|tag| tag.strip_prefix(prefix)) else {
            return false;
        };
        if value.is_empty() || !value.iter().all(u8::is_ascii_graphic) {
            return false;
        }
    }
    if tags.next().and_then(|tag| tag.strip_prefix(b"\r\n bh=")) != Some(expected) {
        return false;
    }
    let signature = tags
        .next()
        .and_then(|tag| tag.strip_prefix(b"\r\n b="))
        .and_then(|tag| tag.strip_suffix(b"\r\n"));
    signature.is_some_and(|value| has_canonical_signature(value, signature_len))
        && tags.next().is_none()
}

fn has_canonical_signature(value: &[u8], encoded_len: usize) -> bool {
    let Some((last, rest)) = value.strip_suffix(b"==").and_then(<[u8]>::split_last) else {
        return false;
    };
    // Both the 64-byte Ed25519 and 256-byte RSA signatures end in a one-byte group.
    // Its final base64 character has four zero padding bits.
    value.len() == encoded_len
        && matches!(last, b'A' | b'Q' | b'g' | b'w')
        && rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/".contains(byte))
}

/// The padded base64 spelling of the 32-byte body hash used in SCR-057, decision 4.
fn encode_body_hash(hash: &[u8; 32]) -> [u8; 44] {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = [b'='; 44];
    let (groups, _) = encoded.as_chunks_mut::<4>();
    for (input, output) in hash.chunks(3).zip(groups) {
        let byte = |at| input.get(at).copied().unwrap_or(0);
        let bits = u32::from_be_bytes([0, byte(0), byte(1), byte(2)]);
        for (out, shift) in output[..=input.len()].iter_mut().zip([18, 12, 6, 0]) {
            *out = ALPHABET[((bits >> shift) & 63) as usize];
        }
    }
    encoded
}

#[cfg(test)]
mod tests;
