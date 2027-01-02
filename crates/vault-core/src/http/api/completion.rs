//! Disposable witness for the original-caller completion boundary (T17e2a).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use inkfold_wire::{AccountId, DeviceId};

use super::Member;

const MAX_ACCOUNTS: usize = 250;
const MAX_BYTES: usize = 16_384;

pub(crate) struct Candidate {
    version: u64,
    bytes: Vec<u8>,
}

impl Candidate {
    pub(crate) fn keep(place: &mut Option<Self>, bytes: Vec<u8>) {
        let Ok(hint) = <[u8; 8]>::try_from(bytes.get(60..68).unwrap_or_default()) else {
            return;
        };
        let version = u64::from_be_bytes(hint);
        if bytes.len() <= MAX_BYTES && place.as_ref().is_none_or(|old| version > old.version) {
            *place = Some(Self { version, bytes });
        }
    }
}

struct Checked {
    account: AccountId,
    device: DeviceId,
    ends: u64,
}

impl Checked {
    fn matches<C: Member>(&self, caller: &C, ends: fn(&C) -> u64) -> bool {
        caller.account() == self.account
            && caller.device() == self.device
            && ends(caller) == self.ends
    }
}

/// A checked request identity, valid only with the observer that issued it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Generation {
    sequence: u64,
    account: AccountId,
}

struct Offer<C> {
    generation: Generation,
    checked: Checked,
    caller: C,
    bundle: Candidate,
}

struct State<C> {
    next: u64,
    pending: BTreeMap<Generation, Checked>,
    offers: BTreeMap<AccountId, Offer<C>>,
}

pub(crate) struct Observer<C> {
    state: Mutex<State<C>>,
    now: Box<dyn Fn() -> u64 + Send + Sync>,
    ends: fn(&C) -> u64,
    fail_envelope: AtomicBool,
}

impl<C: Member> Observer<C> {
    pub(crate) fn new(now: impl Fn() -> u64 + Send + Sync + 'static, ends: fn(&C) -> u64) -> Self {
        Self {
            state: Mutex::new(State {
                next: 0,
                pending: BTreeMap::new(),
                offers: BTreeMap::new(),
            }),
            now: Box::new(now),
            ends,
            fail_envelope: AtomicBool::new(false),
        }
    }

    pub(crate) fn start(self: &Arc<Self>, caller: &C) -> Option<Ticket<C>> {
        let mut state = self.state.lock().unwrap();
        self.expire(&mut state);
        let ends = (self.ends)(caller);
        if ends <= (self.now)() {
            return None;
        }
        let sequence = state.next.checked_add(1)?;
        state.next = sequence;
        let generation = Generation {
            sequence,
            account: caller.account(),
        };
        // The HTTP request already owns a bounded API place. Drop releases this entry
        // even when the queued worker that owns the ticket has never begun.
        state.pending.insert(
            generation,
            Checked {
                account: generation.account,
                device: caller.device(),
                ends,
            },
        );
        Some(Ticket {
            observer: Arc::clone(self),
            generation,
        })
    }

    pub(crate) fn invalidate(&self, account: AccountId, device: DeviceId) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let other = |checked: &Checked| checked.account != account || checked.device != device;
        state.pending.retain(|_, checked| other(checked));
        state.offers.retain(|_, offer| other(&offer.checked));
    }

    /// Applies an in-memory action only while this request is pending. The action
    /// must not await, do I/O or call back into this observer.
    pub(crate) fn with_current<T>(
        &self,
        generation: Generation,
        action: impl FnOnce() -> T,
    ) -> Option<T> {
        let mut state = self.state.lock().unwrap();
        self.expire(&mut state);
        state.pending.contains_key(&generation).then(action)
    }

    /// Applies an in-memory action only while this exact offer is recorded.
    /// The action has the same constraints as [`Self::with_current`].
    pub(crate) fn with_offered<T>(
        &self,
        generation: Generation,
        action: impl FnOnce() -> T,
    ) -> Option<T> {
        let mut state = self.state.lock().unwrap();
        self.expire(&mut state);
        state
            .offers
            .get(&generation.account)
            .is_some_and(|offer| offer.generation == generation)
            .then(action)
    }

    fn expire(&self, state: &mut State<C>) {
        let now = (self.now)();
        state.pending.retain(|_, checked| checked.ends > now);
        state.offers.retain(|_, offer| offer.checked.ends > now);
    }

    pub(crate) fn fail_next_envelope(&self) {
        self.fail_envelope.store(true, Ordering::SeqCst);
    }

    /// Drops only the fixture offer that belonged to the ended link.
    pub(crate) fn discard_offered(&self, generation: Generation) {
        let mut state = self.state.lock().unwrap();
        if state
            .offers
            .get(&generation.account)
            .is_some_and(|offer| offer.generation == generation)
        {
            state.offers.remove(&generation.account);
        }
    }

    pub(crate) fn observe(&self, account: AccountId) -> Option<(C, Vec<u8>)> {
        let mut state = self.state.lock().unwrap();
        self.expire(&mut state);
        let offer = state.offers.remove(&account)?;
        Some((offer.caller, offer.bundle.bytes))
    }

    pub(crate) fn pending(&self) -> usize {
        let mut state = self.state.lock().unwrap();
        self.expire(&mut state);
        state.pending.len()
    }
}

pub(crate) struct Ticket<C> {
    observer: Arc<Observer<C>>,
    generation: Generation,
}

impl<C: Member> Ticket<C> {
    pub(crate) fn generation(&self) -> Generation {
        self.generation
    }

    /// Applies an in-memory action only for the caller's exact pending ticket.
    pub(crate) fn with_current_caller<T>(
        &self,
        caller: &C,
        action: impl FnOnce() -> T,
    ) -> Option<T> {
        self.with_current_caller_and_occupancy(caller, |_| action())
    }

    /// Reads occupancy while reserving the first-read witness under the same validity lock.
    pub(crate) fn with_current_caller_and_occupancy<T>(
        &self,
        caller: &C,
        action: impl FnOnce(bool) -> T,
    ) -> Option<T> {
        let mut state = self.observer.state.lock().unwrap();
        self.observer.expire(&mut state);
        state
            .pending
            .get(&self.generation)
            .is_some_and(|checked| checked.matches(caller, self.observer.ends))
            .then(|| action(state.offers.contains_key(&self.generation.account)))
    }

    pub(crate) fn complete(self, caller: C, bundle: Option<Candidate>) -> bool {
        let fail = self.observer.fail_envelope.swap(false, Ordering::SeqCst);
        self.record(caller, bundle);
        fail
    }

    fn record(self, caller: C, bundle: Option<Candidate>) {
        let mut state = self.observer.state.lock().unwrap();
        self.observer.expire(&mut state);
        let Some(checked) = state.pending.remove(&self.generation) else {
            return;
        };
        let Some(bundle) = bundle else { return };
        let account = checked.account;
        if !checked.matches(&caller, self.observer.ends) {
            return;
        }
        if let Some(old) = state.offers.get(&account) {
            if bundle.version < old.bundle.version
                || (bundle.version == old.bundle.version
                    && (bundle.bytes != old.bundle.bytes || self.generation <= old.generation))
            {
                return;
            }
        } else if state.offers.len() == MAX_ACCOUNTS {
            return;
        }
        state.offers.insert(
            account,
            Offer {
                generation: self.generation,
                checked,
                caller,
                bundle,
            },
        );
    }
}

impl<C> Drop for Ticket<C> {
    fn drop(&mut self) {
        self.observer
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending
            .remove(&self.generation);
    }
}

#[test]
fn publication_candidate_length_is_bounded() {
    let mut place = None;
    Candidate::keep(&mut place, vec![0; 67]);
    Candidate::keep(&mut place, vec![0; MAX_BYTES + 1]);
    assert!(place.is_none());
    Candidate::keep(&mut place, vec![0; 68]);
    assert_eq!(place.take().unwrap().bytes.len(), 68);
    Candidate::keep(&mut place, vec![0; MAX_BYTES]);
    assert_eq!(place.unwrap().bytes.len(), MAX_BYTES);
}

#[test]
fn publication_capacity_preserves_one_offer_per_account() {
    struct Fixture(AccountId);

    impl Member for Fixture {
        fn account(&self) -> AccountId {
            self.0
        }

        fn role(&self) -> super::Role {
            super::Role::Member
        }

        fn device(&self) -> DeviceId {
            DeviceId(self.0.0)
        }
    }

    let observer = Arc::new(Observer::new(|| 0, |_| 1));
    let account = |n: u16| AccountId(u128::from(n).to_be_bytes());
    for n in 0..=250 {
        let caller = Fixture(account(n));
        let ticket = observer.start(&caller).unwrap();
        let generation = ticket.generation();
        let mut bundle = None;
        Candidate::keep(&mut bundle, vec![0; MAX_BYTES]);
        ticket.complete(caller, bundle);
        assert_eq!(
            observer.with_offered(generation, || ()),
            (n < 250).then_some(())
        );
    }
    {
        let state = observer.state.lock().unwrap();
        assert_eq!(state.offers.len(), MAX_ACCOUNTS);
        assert_eq!(
            state
                .offers
                .values()
                .map(|offer| offer.bundle.bytes.len())
                .sum::<usize>(),
            MAX_ACCOUNTS * MAX_BYTES
        );
        assert!(state.pending.is_empty());
    }
    assert!(observer.observe(account(250)).is_none());
    observer.invalidate(account(0), DeviceId(account(0).0));
    assert!(observer.observe(account(0)).is_none());
    assert_eq!(observer.observe(account(1)).unwrap().1.len(), MAX_BYTES);
}
