use super::Unread;

/// The bytes that the reader of one file may still take. The store makes one for each file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget(usize);

impl Budget {
    #[must_use]
    pub const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    /// The length of the file, and never more than the largest that such a file may have.
    pub(super) fn of_file(len: u64, most: usize) -> Self {
        Self(usize::try_from(len).map_or(most, |len| len.min(most)))
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.0
    }

    /// Takes all of `bytes`, or nothing.
    pub(super) fn charge(&mut self, bytes: usize) -> Result<(), Unread> {
        self.0 = self.0.checked_sub(bytes).ok_or(Unread::OverBudget)?;
        Ok(())
    }
}
