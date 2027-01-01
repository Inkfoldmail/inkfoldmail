//! Validate a supplied `KeyBundle` and device list under one existing pin (T24e4a, SCR-210).

use core::time::Duration;

use crate::device_list::{self, SignedList};
use crate::{Budget, Keys, MOST_AHEAD, Pinned, ReadError, Reader, ValidBundle};

/// A checked pair for one pinned account at the time of verification.
/// This proves the supplied pair and says nothing about newer stored state or send permission.
pub struct VerifiedPair<'a> {
    bundle: ValidBundle<Keys<'a>>,
    list: SignedList<'a>,
}

impl<'a> VerifiedPair<'a> {
    /// Borrows the checked `KeyBundle`.
    #[must_use]
    pub fn bundle(&self) -> &ValidBundle<Keys<'a>> {
        &self.bundle
    }

    /// Borrows the device list bound to the checked `KeyBundle`.
    #[must_use]
    pub fn list(&self) -> &SignedList<'a> {
        &self.list
    }
}

/// Why the supplied pair failed validation. None of the variants carries account data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Bundle(crate::Refusal),
    BundleTooFarAhead,
    List(ReadError),
    WrongListInstall,
    WrongListHash,
}

/// Verify the supplied pair against a pin already selected from trusted account context.
/// `now` is the caller's usable time since the Unix epoch.
///
/// # Errors
///
/// Bundle refusals, including an expiry more than 90 days ahead, leave the list budget untouched.
/// A list must pass its reader and match both the pin's install and the signed bundle's list hash.
pub fn check<'a>(
    pinned: &Pinned,
    bundle: &'a [u8],
    list: &'a [u8],
    now: Duration,
    bundle_budget: &mut Budget,
    list_budget: &mut Budget,
) -> Result<VerifiedPair<'a>, Refusal> {
    let bundle = crate::check(&Reader, Some(pinned), Some(bundle), now, bundle_budget)
        .map_err(Refusal::Bundle)?;
    if bundle.expires().saturating_sub(now) > MOST_AHEAD {
        return Err(Refusal::BundleTooFarAhead);
    }

    let list = device_list::read(&pinned.aik, list, list_budget).map_err(Refusal::List)?;
    if list.list().install != pinned.install {
        return Err(Refusal::WrongListInstall);
    }
    if list.hash() != bundle.keys().device_list_hash {
        return Err(Refusal::WrongListHash);
    }
    Ok(VerifiedPair { bundle, list })
}
