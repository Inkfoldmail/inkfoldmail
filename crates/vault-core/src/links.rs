//! The open device links, which live in this memory only (SCR-071, decisions 1 and 3; SCR-101, point 9). Nothing here
//! checks a signature: only the two apps can. The proof of the caller, the account's lock and the stores are the
//! caller's.
//!
//! No type here but [`Refusal`] has a `Debug`: a link holds keys and what is sealed for the new device (INV-7). `r` and
//! `sealed` are wiped when their link goes. The copies in the types of `inkfold-wire`, in and out, are not.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use inkfold_wire::{
    AccountId, DeviceId, FixedBytes, Handover, LinkApproved, LinkCollected, SignedDeviceList,
};
use zeroize::Zeroizing;

/// How long a link lives. At this age it is over.
pub const LIFE: Duration = Duration::from_mins(15);
/// The most links of an account.
pub const EACH: usize = 4;
/// The most links of all accounts: four for each of the 250 accounts of spec B0.4. A link holds less than 20 KiB
/// (1,432 bytes of hand-over, 1,268 sealed, 264 of approval and a list of 16,384 at most), so all hold less than 20 MiB.
pub const MOST: usize = 1_000;

/// The public half of the key of a link.
pub type LinkKey = FixedBytes<32>;

/// Who made a link. For everybody else it is not there, another device of the same account included.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub account: AccountId,
    pub device: DeviceId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `x:linkUsed`: there is no such link, it is over, it is another's, or it is not at this step. Which one is not
    /// said.
    Used,
    /// `limit` with `maxLinks`: the account has [`EACH`] links.
    AccountFull,
    /// There are [`MOST`] links.
    Full,
}

struct Link {
    owner: Owner,
    made: Instant,
    /// The first one counts, and it never changes.
    handover: Option<Box<Handover>>,
    step: Step,
}

/// What has happened beside the hand-over.
enum Step {
    Made,
    /// The owner has been given the hand-over.
    Seen,
    /// The owner has revealed `r`. Once the new device is told it, it can show the digits.
    Revealed {
        r: Held<32>,
        told: bool,
    },
    Approved {
        sealed: Held<1268>,
        approval: Box<FixedBytes<264>>,
        signed_device_list: SignedDeviceList,
        fetched: bool,
    },
}

/// Boxed, because a move would leave a copy that nobody wipes.
type Held<const N: usize> = Box<Zeroizing<[u8; N]>>;

/// Every `now` comes from one clock, which never goes back and does not stand still while the host sleeps.
#[derive(Default)]
pub struct Links(Mutex<BTreeMap<LinkKey, Link>>);

impl Links {
    /// Step 1. A link that is approved and fetched has served: it makes room for a new one of its account, and stays
    /// until then, so that a lost answer can be fetched again.
    ///
    /// # Errors
    /// [`Refusal::Used`] if there is a link with this key, whoever made it; then the two limits.
    pub fn create(&self, owner: Owner, key: LinkKey, now: Instant) -> Result<(), Refusal> {
        let mut links = self.alive(now);
        if links.contains_key(&key) {
            return Err(Refusal::Used);
        }
        let mine = || {
            links
                .iter()
                .filter(|(_, link)| link.owner.account == owner.account)
        };
        if mine().count() >= EACH {
            let served = mine()
                .filter(|(_, link)| matches!(link.step, Step::Approved { fetched: true, .. }))
                .min_by_key(|(_, link)| link.made)
                .map(|(key, _)| key.clone());
            links.remove(&served.ok_or(Refusal::AccountFull)?);
        }
        if links.len() >= MOST {
            return Err(Refusal::Full);
        }
        let link = Link {
            owner,
            made: now,
            handover: None,
            step: Step::Made,
        };
        links.insert(key, link);
        Ok(())
    }

    /// Whether there is a link with this key, to be asked before the proof of the new device is checked.
    pub fn is_there(&self, key: &LinkKey, now: Instant) -> bool {
        self.alive(now).contains_key(key)
    }

    /// Step 2, by the new device. The same bytes again are taken again, and change nothing.
    ///
    /// # Errors
    /// [`Refusal::Used`]
    pub fn hand_over(&self, key: &LinkKey, bytes: Handover, now: Instant) -> Result<(), Refusal> {
        let mut links = self.alive(now);
        let link = links.get_mut(key).ok_or(Refusal::Used)?;
        match &link.handover {
            None => link.handover = Some(Box::new(bytes)),
            Some(first) if **first == bytes => {}
            Some(_) => return Err(Refusal::Used),
        }
        Ok(())
    }

    /// Step 3. `None` while there is no hand-over.
    ///
    /// # Errors
    /// [`Refusal::Used`], also once the link is approved.
    pub fn pending(
        &self,
        owner: Owner,
        key: &LinkKey,
        now: Instant,
    ) -> Result<Option<Handover>, Refusal> {
        let mut links = self.alive(now);
        let link = own(&mut links, owner, key)?;
        if matches!(link.step, Step::Approved { .. }) {
            return Err(Refusal::Used);
        }
        let Some(handover) = &link.handover else {
            return Ok(None);
        };
        if matches!(link.step, Step::Made) {
            link.step = Step::Seen;
        }
        Ok(Some(Handover::clone(handover)))
    }

    /// Step 4, once, and only after [`pending`](Self::pending) has given the hand-over.
    ///
    /// # Errors
    /// [`Refusal::Used`]
    pub fn reveal(
        &self,
        owner: Owner,
        key: &LinkKey,
        r: &FixedBytes<32>,
        now: Instant,
    ) -> Result<(), Refusal> {
        let mut links = self.alive(now);
        let link = own(&mut links, owner, key)?;
        if !matches!(link.step, Step::Seen) {
            return Err(Refusal::Used);
        }
        link.step = Step::Revealed {
            r: hold(r),
            told: false,
        };
        Ok(())
    }

    /// The hand-over of a link that can be approved now: the new device has been told `r`. It changes nothing. This is
    /// the third refusal of `/link/approve`, before every later check and every write (SCR-071, decision 5).
    ///
    /// # Errors
    /// [`Refusal::Used`]
    pub fn to_approve(
        &self,
        owner: Owner,
        key: &LinkKey,
        now: Instant,
    ) -> Result<Handover, Refusal> {
        let mut links = self.alive(now);
        let handover = approvable(own(&mut links, owner, key)?)?;
        Ok(handover.clone())
    }

    /// Step 7, after the three writes. `handover` is what [`to_approve`](Self::to_approve) gave before them.
    ///
    /// # Errors
    /// [`Refusal::Used`], also if the link ended since then, and if its owner has made it again with another
    /// hand-over. The device is then stored and its answer lost, and a new link with the same id and key finishes it
    /// (SCR-071, decision 5).
    pub fn approve(
        &self,
        owner: Owner,
        key: &LinkKey,
        handover: &Handover,
        made: &LinkApproved,
        now: Instant,
    ) -> Result<(), Refusal> {
        let mut links = self.alive(now);
        let link = own(&mut links, owner, key)?;
        if approvable(link)? != handover {
            return Err(Refusal::Used);
        }
        link.step = Step::Approved {
            sealed: hold(&made.sealed),
            approval: Box::new(made.approval.clone()),
            signed_device_list: made.signed_device_list.clone(),
            fetched: false,
        };
        Ok(())
    }

    /// Steps 5 and 8, by the new device, as often as it asks.
    ///
    /// # Errors
    /// [`Refusal::Used`]
    pub fn collect(&self, key: &LinkKey, now: Instant) -> Result<LinkCollected, Refusal> {
        let mut links = self.alive(now);
        let link = links.get_mut(key).ok_or(Refusal::Used)?;
        Ok(match &mut link.step {
            Step::Made | Step::Seen => LinkCollected::Waiting { r: None },
            Step::Revealed { r, told } => {
                *told = true;
                LinkCollected::Waiting {
                    r: Some(FixedBytes(***r)),
                }
            }
            Step::Approved {
                sealed,
                approval,
                signed_device_list,
                fetched,
            } => {
                *fetched = true;
                LinkCollected::Approved(Box::new(LinkApproved {
                    sealed: FixedBytes(***sealed),
                    approval: FixedBytes::clone(approval),
                    signed_device_list: signed_device_list.clone(),
                }))
            }
        })
    }

    /// Ends a link of this owner at any step. For any other key it does nothing, and does not say so.
    pub fn end(&self, owner: Owner, key: &LinkKey, now: Instant) {
        let mut links = self.alive(now);
        if own(&mut links, owner, key).is_ok() {
            links.remove(key);
        }
    }

    /// The links that are not over. The others go here, and at no other time: there is no timer.
    fn alive(&self, now: Instant) -> MutexGuard<'_, BTreeMap<LinkKey, Link>> {
        // Nothing can panic between two changes, so the links are whole even then.
        let mut links = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        links.retain(|_, link| now.saturating_duration_since(link.made) < LIFE);
        links
    }
}

fn own<'a>(
    links: &'a mut BTreeMap<LinkKey, Link>,
    owner: Owner,
    key: &LinkKey,
) -> Result<&'a mut Link, Refusal> {
    let link = links.get_mut(key).filter(|link| link.owner == owner);
    link.ok_or(Refusal::Used)
}

/// Its hand-over, if the link is at the approval.
fn approvable(link: &Link) -> Result<&Handover, Refusal> {
    match (&link.step, &link.handover) {
        (Step::Revealed { told: true, .. }, Some(handover)) => Ok(handover),
        _ => Err(Refusal::Used),
    }
}

fn hold<const N: usize>(bytes: &FixedBytes<N>) -> Held<N> {
    let mut held = Box::new(Zeroizing::new([0; N]));
    held.copy_from_slice(&bytes.0);
    held
}

#[cfg(test)]
mod tests;
