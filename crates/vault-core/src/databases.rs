//! The store's way to the account databases: the pool of `inkfold-tenancy` (T32, OP-5). No other module names the pool.

use std::sync::Arc;
use std::time::Duration;

use inkfold_store::{AccountUuid, Databases, Lease, LeaseError};
use inkfold_tenancy::{AccountDbPool, Error};

/// How long a lease is waited for (T20, OP-30).
const WAIT: Duration = Duration::from_secs(5);

/// The pool, as the store asks for it.
pub struct PoolDatabases {
    pool: Arc<AccountDbPool<AccountUuid>>,
}

impl PoolDatabases {
    pub fn new(pool: Arc<AccountDbPool<AccountUuid>>) -> Self {
        Self { pool }
    }
}

impl Databases for PoolDatabases {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.pool.writer(&a, WAIT).map_err(refused)?;
        Ok(Lease::new(lease))
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.pool.reader(&a, WAIT).map_err(refused)?;
        Ok(Lease::new(lease))
    }
}

fn refused(error: Error) -> LeaseError {
    match error {
        Error::Busy => LeaseError::Busy,
        Error::NoDatabase => LeaseError::NoDatabase,
        Error::NoSpace => LeaseError::NoSpace,
        _ => LeaseError::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_pool_says_stays_what_it_is() {
        for (pool, store) in [
            (Error::Busy, LeaseError::Busy),
            (Error::NoDatabase, LeaseError::NoDatabase),
            (Error::NoSpace, LeaseError::NoSpace),
            (Error::Sqlite { code: 11 }, LeaseError::Failed),
            (Error::DatabaseNewer, LeaseError::Failed),
        ] {
            assert_eq!(refused(pool), store, "{pool:?}");
        }
    }
}
