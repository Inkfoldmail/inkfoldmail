/// A number of bytes that may still be taken (INV-5). It only ever shrinks, and a charge it cannot cover
/// is refused and takes nothing.
///
/// Not `Copy`, so that a second budget never appears unnoticed.
#[derive(Clone, Debug)]
pub struct Budget(usize);

impl Budget {
    #[must_use]
    pub const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.0
    }

    /// Whether the budget covered `bytes`.
    #[must_use]
    pub(crate) fn charge(&mut self, bytes: usize) -> bool {
        let left = self.0.checked_sub(bytes);
        self.0 = left.unwrap_or(self.0);
        left.is_some()
    }
}
