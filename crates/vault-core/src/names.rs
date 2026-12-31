//! The login name of the Session, from `system.db` (card T20d3a). It blocks; `Api` calls it in a blocking thread.

use std::sync::Arc;

use inkfold_tenancy::system::{self, SystemDb};
use inkfold_wire::AccountId;

use crate::http::api::{Logins, NoLogin};

impl Logins for Arc<SystemDb> {
    /// No such account and every error are [`NoLogin`].
    fn login(&self, AccountId(id): AccountId) -> Result<String, NoLogin> {
        let login = SystemDb::login(self, system::AccountId(id));
        let login = login.ok().flatten().ok_or(NoLogin)?;
        Ok(login.into_text())
    }
}

#[cfg(test)]
mod tests;
