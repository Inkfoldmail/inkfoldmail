//! A device out of two stores (card T22d4b): [`gate::Devices`] over `system.db` and `vault-auth`, and the revocation
//! after a reused refresh token. **Both stores are asked for every id, and nothing is kept:** a stranger at a login
//! must not learn from the time or the kind of a failure that a device exists (`plan/status/T22b4.md`).

use std::sync::Arc;

use inkfold_authsvc::gate::{self, Failure};
use inkfold_obs::{Counter, MetricRefused, Registry, metric};
use inkfold_tenancy::system::{self as tenancy, ReusedDevice, Revoked, SystemDb};
use inkfold_wire::DeviceId;
use tokio::task::spawn_blocking;

use crate::logins::Logins;

#[cfg(test)]
mod tests;

/// A clone is a handle on the same stores and counter.
#[derive(Clone)]
pub struct Devices {
    db: Arc<SystemDb>,
    logins: Logins,
    /// One counter for both cases; a label with an id would break INV-7.
    one_store: Arc<Counter<0>>,
}

impl Devices {
    pub fn new(
        db: Arc<SystemDb>,
        logins: Logins,
        registry: &Registry,
    ) -> Result<Self, MetricRefused> {
        let one_store = registry.counter(metric!(
            "inkfoldmail_vault_core_device_one_store_total",
            "Devices that only one of vault-auth and system.db knows."
        ))?;
        Ok(Self {
            db,
            logins,
            one_store: Arc::new(one_store),
        })
    }

    /// Revokes a device whose refresh token was reused, and is `Ok` only when that is on disk. It waits for the write
    /// lock of `system.db` and can take 5 s and longer.
    ///
    /// **May be called only after `Refusal::Reused` of `Gate::refresh`, with the id that this refresh named, and never
    /// else** (SCR-063, change 2).
    ///
    /// # Errors
    ///
    /// [`Failure::OurFault`] if there is no such device or it could not be stored.
    pub async fn revoke_reused(&self, device: DeviceId, now: u64) -> Result<(), Failure> {
        let db = Arc::clone(&self.db);
        let device = tenancy::DeviceId(device.0);
        // `now` is only for the audit entry: a time out of range must not keep a stolen device alive.
        let now = i64::try_from(now).unwrap_or(i64::MAX);
        match spawn_blocking(move || db.revoke(ReusedDevice::new(device), now)).await {
            Ok(Ok(Revoked::Now | Revoked::Already)) => Ok(()),
            Ok(Ok(Revoked::NoSuchDevice) | Err(_)) | Err(_) => Err(Failure::OurFault),
        }
    }
}

impl gate::Devices for Devices {
    async fn device(&self, id: DeviceId) -> Result<Option<gate::Device>, Failure> {
        let db = Arc::clone(&self.db);
        let asked = tenancy::DeviceId(id.0);
        // Both are asked before either answer is looked at: no `?` and no return may stand between these lines.
        let stored = spawn_blocking(move || db.device(asked));
        let keyed = self.logins.find_device(id).await;
        let Ok(Ok(stored)) = stored.await else {
            return Err(Failure::OurFault);
        };
        match (keyed?, stored) {
            (Some((account, key)), Some(stored)) if account.0 == stored.account.0 => {
                Ok(Some(gate::Device {
                    account,
                    key,
                    revoked: stored.revoked,
                    state: state(stored.state),
                    role: role(stored.role),
                }))
            }
            (Some(_), Some(_)) => Err(Failure::OurFault),
            // An enrolment that stopped half-way leaves such a device, and a fault would tell that it exists.
            (Some(_), None) | (None, Some(_)) => {
                self.one_store.add([], 1);
                Ok(None)
            }
            (None, None) => Ok(None),
        }
    }
}

fn role(role: tenancy::Role) -> gate::Role {
    match role {
        tenancy::Role::Owner => gate::Role::Owner,
        tenancy::Role::Admin => gate::Role::Admin,
        tenancy::Role::Member => gate::Role::Member,
    }
}

fn state(state: tenancy::AccountState) -> gate::AccountState {
    match state {
        tenancy::AccountState::Invited => gate::AccountState::Invited,
        tenancy::AccountState::Active => gate::AccountState::Active,
        tenancy::AccountState::Suspended => gate::AccountState::Suspended,
        tenancy::AccountState::Offboarding => gate::AccountState::Offboarding,
        tenancy::AccountState::Deleted => gate::AccountState::Deleted,
    }
}
