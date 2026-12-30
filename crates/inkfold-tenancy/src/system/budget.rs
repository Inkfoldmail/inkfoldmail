/// The bytes of one stored value that may still be read (INV-5). A type of this crate's own (SCR-037, group B).
/// It only ever shrinks, and a charge it cannot cover is refused and takes nothing.
///
/// Not `Copy`, so that a second budget never appears unnoticed.
pub(super) struct Budget(usize);

impl Budget {
    pub(super) const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    /// Called before the bytes are read.
    pub(super) fn charge(&mut self, bytes: usize) -> Option<()> {
        self.0 = self.0.checked_sub(bytes)?;
        Some(())
    }
}
