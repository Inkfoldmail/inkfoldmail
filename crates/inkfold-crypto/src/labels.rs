//! The only registry of labels (spec B6.2). A label is its ASCII bytes, with no terminator and no
//! length prefix. The card that first needs another label adds it here and to the test.

/// HPKE `info` of the envelope (spec B5.2 step 3).
pub const ENVELOPE: &str = "inkfoldmail/v1/envelope";

/// HPKE `info` of a submission (spec B5.4).
pub const SUBMISSION: &str = "inkfoldmail/v1/submission";

/// `derive_key` of the edge seal (spec B5.2 step 7). How it is fed is open: O-13 in `spec/crypto.md`.
pub const EDGE_SEAL: &str = "inkfoldmail/v1/edge-seal";

/// The thread HMAC (spec B6.2). How it is fed is open: O-27 in `spec/crypto.md`.
pub const THREAD_HMAC: &str = "inkfoldmail/v1/thread-hmac";

#[cfg(test)]
mod tests;
