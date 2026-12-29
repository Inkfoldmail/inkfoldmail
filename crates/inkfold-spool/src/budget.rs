use crate::Error;

/// The bytes a check may still read. The caller sets it: this crate has no default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

    /// Takes all of `bytes`, or nothing.
    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        self.0 = self.0.checked_sub(bytes).ok_or(Error::OverBudget)?;
        Ok(())
    }
}
