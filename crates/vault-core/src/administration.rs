//! Install-scoped Invite/set on the private listener (SCR-185).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use inkfold_admin_api::{Refusal, judge};
use inkfold_jmap::{AdminCall, Role};
use inkfold_tenancy::system::{self as tenancy, SystemDb};
use inkfold_wire::{AccountId, Answer, Arguments, DeviceId, MethodErrorType};

use crate::invites::invite_set;

#[derive(Clone)]
pub struct Administration {
    pub system: Arc<SystemDb>,
    pub data: PathBuf,
    pub wall: fn() -> SystemTime,
}

impl Administration {
    pub fn run(
        &self,
        call: &AdminCall<'_>,
        actor: AccountId,
        device: DeviceId,
        standing: impl FnOnce() -> Result<(), MethodErrorType>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        let role = match call.role() {
            Role::Owner => tenancy::Role::Owner,
            Role::Admin => tenancy::Role::Admin,
            Role::Member => tenancy::Role::Member,
        };
        let allowed = judge(role, call.name(), call.objects()).map_err(|error| match error {
            Refusal::UnknownMethod => MethodErrorType::UnknownMethod,
            Refusal::NoRow => MethodErrorType::ServerFail,
            Refusal::RoleTooLow => MethodErrorType::Forbidden,
            Refusal::TooManyObjects => MethodErrorType::RequestTooLarge,
        })?;
        standing()?;
        let seconds = (self.wall)()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| MethodErrorType::ServerFail)?
            .as_secs();
        let now = i64::try_from(seconds).map_err(|_| MethodErrorType::ServerFail)?;
        invite_set(
            allowed,
            &self.system,
            actor,
            device,
            &self.data,
            now,
            arguments,
        )
    }
}

#[cfg(test)]
mod tests;
