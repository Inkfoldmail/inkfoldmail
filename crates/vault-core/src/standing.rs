//! Whether a device still stands, read from `system.db` (card T20d3; INV-4). It blocks, and runs where the calls of the
//! store run. It reads `device_index` and writes nothing.

use std::sync::Arc;

use inkfold_tenancy::system::{self as tenancy, SystemDb};
use inkfold_wire::{AccountId, DeviceId};

use crate::methods::{NotKnown, Standing};

pub struct SystemStanding(pub Arc<SystemDb>);

impl Standing for SystemStanding {
    /// Nothing is kept: every call reads the row as it is now.
    fn stands(&self, device: DeviceId, account: AccountId) -> Result<bool, NotKnown> {
        let found = self.0.device(tenancy::DeviceId(device.0));
        let found = found.map_err(|_| NotKnown)?;
        Ok(found.is_some_and(|row| row.account.0 == account.0 && !row.revoked))
    }
}
