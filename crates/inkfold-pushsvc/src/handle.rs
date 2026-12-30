//! The handle of a device at the push relay (SCR-076, decision 3).

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

pub const HANDLE_LEN: usize = 32;

/// Whoever has it can wake the device: wiped when dropped, and without `Debug`, `Display` and `Clone`.
///
/// In a box, because a move would leave the old bytes behind, not wiped.
pub struct Handle(Box<Zeroizing<[u8; HANDLE_LEN]>>);

impl Handle {
    /// The caller wipes its own `bytes`.
    #[must_use]
    pub fn new(bytes: &[u8; HANDLE_LEN]) -> Self {
        let mut own = Box::new(Zeroizing::new([0; HANDLE_LEN]));
        own.copy_from_slice(bytes);
        Self(own)
    }

    /// For the request to the relay, and for nothing else.
    #[must_use]
    pub fn bytes(&self) -> &[u8; HANDLE_LEN] {
        &self.0
    }

    /// A second value, wiped like the first. Not `Clone`, so that a search for this name finds every copy.
    #[must_use]
    pub fn copy(&self) -> Self {
        Self::new(self.bytes())
    }
}

impl PartialEq for Handle {
    fn eq(&self, other: &Self) -> bool {
        self.bytes().ct_eq(other.bytes()).into()
    }
}

impl Eq for Handle {}
