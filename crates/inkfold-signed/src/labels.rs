//! The only registry of labels (spec B6.2). A label is its ASCII bytes, with no terminator and no
//! length prefix. The card that first needs another label adds it here and to the test.
//!
//! Each label has one role: the start of associated data, of signed bytes or of the input of an HMAC, an HKDF `info`,
//! an HPKE `info`, or a hash context. As an `info` or a context it is the whole input (SCR-007, Change 6). The comment
//! of each says which. The first role has the type [`Label`], and the others are plain text, so that [`crate::fields`]
//! does not take them.

/// A label that stands before fields (spec B6.12, [`crate::fields`]). A card that defines such an object adds its label
/// here with this type.
///
/// Only this module can make one, so what takes a `Label` never gets bytes that a caller made up.
#[derive(Clone, Copy)]
pub struct Label(&'static str);

impl Label {
    #[must_use]
    pub fn as_bytes(self) -> &'static [u8] {
        self.0.as_bytes()
    }
}

/// HPKE `info` of the envelope (spec B5.2 step 3).
pub const ENVELOPE: &str = "inkfoldmail/v1/envelope";

/// HPKE `info` of a submission (spec B5.4).
pub const SUBMISSION: &str = "inkfoldmail/v1/submission";

/// The hash context of the edge seal: BLAKE3 in key-derivation mode (spec B5.2 step 7; SCR-089, decision 1).
pub const EDGE_SEAL: &str = "inkfoldmail/v1/edge-seal";

/// The thread HMAC (spec B6.2). Its role is open, like how it is fed: O-27 in `spec/crypto.md`.
pub const THREAD_HMAC: &str = "inkfoldmail/v1/thread-hmac";

/// The start of the associated data of a wrap of the ARK (SCR-007, Change 3).
pub const ARK_WRAP: Label = Label("inkfoldmail/v1/ark-wrap");

/// HKDF `info` of the key of the recovery wrap (SCR-007, Changes 3, 7 and 8).
pub const RECOVERY_WRAP: &str = "inkfoldmail/v1/recovery/wrap";

/// HKDF `info` of the seed that signs recovery calls (SCR-007, Change 8).
pub const RECOVERY_SIG: &str = "inkfoldmail/v1/recovery/sig";

/// HKDF `info` of the seed of the member recovery key (SCR-007, Change 8).
pub const RECOVERY_RESET: &str = "inkfoldmail/v1/recovery/reset";

/// The start of the associated data of a key under the ARK (SCR-007, Change 10).
pub const ARK_KEY: Label = Label("inkfoldmail/v1/ark-key");

/// HKDF `info` of the key that wraps the `OpenPGP` key (SCR-007, Change 10).
pub const ARK_KEY_OPENPGP: &str = "inkfoldmail/v1/ark-key/openpgp";

/// HKDF `info` of the key that wraps the MEK (SCR-007, Change 10).
pub const ARK_KEY_MEK: &str = "inkfoldmail/v1/ark-key/mek";

/// HKDF `info` of the key that wraps the thread-HMAC key (SCR-007, Change 10).
pub const ARK_KEY_THREAD_HMAC: &str = "inkfoldmail/v1/ark-key/thread-hmac";

/// HKDF `info` of the key that wraps the AIK (SCR-007, Change 10).
pub const ARK_KEY_AIK: &str = "inkfoldmail/v1/ark-key/aik";

/// The start of the signed bytes of a `KeyBundle` (spec B6.10, SCR-049).
pub const KEYBUNDLE: Label = Label("inkfoldmail/v1/sig/keybundle");

/// The start of the signed bytes of a device list (spec B6.10, SCR-069).
pub const DEVICE_LIST: Label = Label("inkfoldmail/v1/sig/device-list");

/// The start of the signed bytes of an edge seal (SCR-089, decision 2). Only [`crate::seal`] signs or checks with it, so
/// no other crate can sign a text of its own as a seal.
pub(crate) const EDGE_SEAL_SIG: Label = Label("inkfoldmail/v1/sig/edge-seal");

/// The start of the signed bytes of a Directory (SCR-088, decision 1). It is public for the fuzz target. A program signs
/// a Directory with [`crate::directory::write`], and with nothing else.
pub const DIRECTORY: Label = Label("inkfoldmail/v1/sig/directory");

/// The start of the input of the HMAC over an address (SCR-088, decision 2). Only [`crate::directory`] uses it.
pub(crate) const DIR_HMAC: Label = Label("inkfoldmail/v1/dir-hmac");

#[cfg(test)]
mod tests;
