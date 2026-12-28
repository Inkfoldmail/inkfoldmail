use crate::Error;

/// A number of bytes that may still be taken (INV-5). It only ever shrinks, and it never goes below
/// zero: a charge it cannot cover is refused and takes nothing.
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

    /// # Errors
    ///
    /// [`Error::OverBudget`] when fewer than `bytes` are left.
    pub fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        self.0 = self.0.checked_sub(bytes).ok_or(Error::OverBudget)?;
        Ok(())
    }
}
