//! What one or more parsing calls may still use (INV-5).

use crate::Error;

/// The limits for input that is parsed. A call takes what it uses out of `bytes` and `packets`, so one
/// budget can cover several calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Bytes of input that may still be read.
    pub bytes: u64,
    /// Packets that may still be started, those inside an encrypted body included.
    pub packets: u32,
    /// Levels of packets inside packets. A key and [`crate::split_pkesk`] need 1,
    /// [`crate::open_message`] needs 2. This number is not used up.
    pub depth: u32,
}

impl Budget {
    pub(crate) fn require_depth(&self, levels: u32) -> Result<(), Error> {
        if self.depth < levels {
            return Err(Error::DepthSpent);
        }
        Ok(())
    }
}
