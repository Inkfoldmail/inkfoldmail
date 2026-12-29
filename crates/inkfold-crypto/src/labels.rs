//! The only registry of labels (spec B6.2). A label is its ASCII bytes, with no terminator and no
//! length prefix. The card that first needs another label adds it here and to the test.

/// A label of this registry. No other module can make one, so a function that takes a `Label` never gets
/// bytes that its caller made up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(&'static str);

impl Label {
    #[must_use]
    pub fn as_bytes(self) -> &'static [u8] {
        self.0.as_bytes()
    }
}

/// HPKE `info` of the envelope (spec B5.2 step 3).
pub const ENVELOPE: Label = Label("inkfoldmail/v1/envelope");

/// HPKE `info` of a submission (spec B5.4).
pub const SUBMISSION: Label = Label("inkfoldmail/v1/submission");

/// `derive_key` of the edge seal (spec B5.2 step 7). How it is fed is open: O-13 in `spec/crypto.md`.
pub const EDGE_SEAL: Label = Label("inkfoldmail/v1/edge-seal");

/// The thread HMAC (spec B6.2). How it is fed is open: O-27 in `spec/crypto.md`.
pub const THREAD_HMAC: Label = Label("inkfoldmail/v1/thread-hmac");

#[cfg(test)]
mod tests;
