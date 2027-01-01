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

struct Offer<C> {
    checked: Checked,
    caller: C,
    bundle: Candidate,
}

struct State<C> {
    next: u64,
    pending: BTreeMap<u64, Checked>,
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
        let generation = state.next.checked_add(1)?;
        state.next = generation;
        // The HTTP request already owns a bounded API place. Drop releases this entry
        // even when the queued worker that owns the ticket has never begun.
        state.pending.insert(
            generation,
            Checked {
                account: caller.account(),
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

    fn expire(&self, state: &mut State<C>) {
        let now = (self.now)();
        state.pending.retain(|_, checked| checked.ends > now);
        state.offers.retain(|_, offer| offer.checked.ends > now);
    }

    pub(crate) fn fail_next_envelope(&self) {
        self.fail_envelope.store(true, Ordering::SeqCst);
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
    generation: u64,
}

impl<C: Member> Ticket<C> {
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
        if caller.account() != account
            || caller.device() != checked.device
            || (self.observer.ends)(&caller) != checked.ends
        {
            return;
        }
        if let Some(old) = state.offers.get(&account) {
            if bundle.version < old.bundle.version
                || (bundle.version == old.bundle.version && bundle.bytes != old.bundle.bytes)
            {
                return;
            }
        } else if state.offers.len() == MAX_ACCOUNTS {
            return;
        }
        state.offers.insert(
            account,
            Offer {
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
