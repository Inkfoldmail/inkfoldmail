//! Test-only K2 first access. Its link and frame completion are simulated.

use std::collections::BTreeMap;
use std::sync::Mutex;

use inkfold_wire::{AccountId, BlobId, Budget};

use crate::http::api::{
    Member,
    completion::{Candidate, Generation, Observer, Ticket},
};
use crate::http::path::Route;

const ACCOUNTS: usize = 250;
const SHORT_BUNDLE: &str = "a stored key bundle is too short to offer";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Eligibility {
    Read,
    PasswordOnly,
    None,
}

/// This tests route eligibility at the boundary where work has been admitted.
/// A rejected header, envelope or transfer body does not reach that boundary.
fn eligibility(route: &Route, caller: &impl Member) -> Eligibility {
    let own = caller.account().to_text();
    match route {
        Route::Session | Route::Api => Eligibility::Read,
        Route::Upload { account } if *account == own => Eligibility::Read,
        Route::Download { account, blob }
            if *account == own
                && BlobId::from_text(
                    blob,
                    &mut Budget {
                        bytes: 32,
                        items: 0,
                        depth: 0,
                    },
                )
                .is_ok() =>
        {
            Eligibility::Read
        }
        Route::PasswordStart | Route::PasswordFinish => Eligibility::PasswordOnly,
        Route::Upload { .. } | Route::Download { .. } | Route::Logout | Route::WebSocket => {
            Eligibility::None
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Entry {
    Reading(Generation),
    Offered(Generation),
    Served,
}

#[derive(Clone, Copy)]
struct ReadReceipt {
    link: u64,
    account: AccountId,
    request: Generation,
}

#[derive(Default)]
struct Link {
    generation: u64,
    up: bool,
    accounts: BTreeMap<AccountId, Entry>,
}

#[derive(Default)]
struct FirstAccessReservations {
    // Link changes and publication take this first. No store read takes it.
    transition: Mutex<()>,
    link: Mutex<Link>,
}

impl FirstAccessReservations {
    fn welcome(&self, observer: &Observer<Checked>) {
        self.change_link(observer, true);
    }

    fn broken(&self, observer: &Observer<Checked>) {
        self.change_link(observer, false);
    }

    fn change_link(&self, observer: &Observer<Checked>, up: bool) {
        let _transition = self.transition.lock().unwrap();
        let entries = {
            let mut link = self.link.lock().unwrap();
            link.generation = link.generation.checked_add(1).unwrap();
            link.up = up;
            std::mem::take(&mut link.accounts)
        };
        // Release the link mutex before entering the observer. A guarded
        // reservation or confirmation uses observer -> link ordering.
        for entry in entries.into_values() {
            if let Entry::Offered(request) = entry {
                observer.discard_offered(request);
            }
        }
    }

    fn reserve(&self, account: AccountId, request: Generation) -> Option<Reservation<'_>> {
        let mut link = self.link.lock().unwrap();
        if !link.up || link.accounts.contains_key(&account) || link.accounts.len() == ACCOUNTS {
            return None;
        }
        link.accounts.insert(account, Entry::Reading(request));
        Some(Reservation {
            owner: self,
            receipt: ReadReceipt {
                link: link.generation,
                account,
                request,
            },
        })
    }

    fn replace(&self, receipt: ReadReceipt, was: Entry, now: Option<Entry>) -> bool {
        let mut link = self.link.lock().unwrap();
        if !link.up || link.generation != receipt.link {
            return false;
        }
        if link.accounts.get(&receipt.account) != Some(&was) {
            return false;
        }
        if let Some(now) = now {
            link.accounts.insert(receipt.account, now);
        } else {
            link.accounts.remove(&receipt.account);
        }
        true
    }

    fn offered(&self, account: AccountId) -> Option<ReadReceipt> {
        let link = self.link.lock().unwrap();
        let Entry::Offered(request) = *link.accounts.get(&account)? else {
            return None;
        };
        Some(ReadReceipt {
            link: link.generation,
            account,
            request,
        })
    }

    fn served(&self, account: AccountId) -> bool {
        self.link.lock().unwrap().accounts.get(&account) == Some(&Entry::Served)
    }

    /// The only valid-bundle transition to Served. Only the simulated frame
    /// owner calls this, using the identity of the bytes it finished writing.
    fn written<C: Member>(&self, observer: &Observer<C>, receipt: ReadReceipt) -> bool {
        let served = observer
            .with_offered(receipt.request, || {
                self.replace(
                    receipt,
                    Entry::Offered(receipt.request),
                    Some(Entry::Served),
                )
            })
            .unwrap_or(false);
        if served {
            observer.discard_offered(receipt.request);
        }
        served
    }
}

struct Reservation<'a> {
    owner: &'a FirstAccessReservations,
    receipt: ReadReceipt,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.owner
            .replace(self.receipt, Entry::Reading(self.receipt.request), None);
    }
}

#[derive(Clone, Copy)]
enum ReadOutcome {
    Skipped,
    Retry,
    Empty,
    Short(&'static str),
    Offered(ReadReceipt),
}

/// Enter only from admitted work. A ticket comes from the original caller's
/// existing registration after acceptance of the second proof.
fn first_access<C: Member>(
    owner: &FirstAccessReservations,
    observer: &Observer<C>,
    route: &Route,
    caller: C,
    ticket: Option<Ticket<C>>,
    read: impl FnOnce(&C) -> Result<Option<Vec<u8>>, ()>,
) -> ReadOutcome {
    let Some(ticket) = ticket.filter(|_| eligibility(route, &caller) == Eligibility::Read) else {
        return ReadOutcome::Skipped;
    };
    let account = caller.account();
    let request = ticket.generation();
    if let Some(old) = owner.offered(account)
        && observer.with_offered(old.request, || ()).is_none()
    {
        // State may have changed since offered() returned, so erase only the
        // matching expired, superseded or invalidated offer.
        owner.replace(old, Entry::Offered(old.request), None);
    }
    let Some(reservation) = ticket
        .with_current_caller_and_occupancy(&caller, |occupied| {
            (!occupied)
                .then(|| owner.reserve(account, request))
                .flatten()
        })
        .flatten()
    else {
        return ReadOutcome::Skipped;
    };

    // Neither observer validity nor the slot mutex is held over the read.
    let receipt = reservation.receipt;
    let Ok(bytes) = read(&caller) else {
        return ReadOutcome::Retry;
    };
    let short = bytes.as_ref().is_some_and(|bytes| bytes.len() < 68);
    if short || bytes.is_none() {
        let served = ticket
            .with_current_caller(&caller, || {
                owner.replace(receipt, Entry::Reading(request), Some(Entry::Served))
            })
            .unwrap_or(false);
        return match (served, short) {
            (true, true) => ReadOutcome::Short(SHORT_BUNDLE),
            (true, false) => ReadOutcome::Empty,
            (false, _) => ReadOutcome::Retry,
        };
    }
    let Some(bytes) = bytes else {
        return ReadOutcome::Retry;
    };
    let mut candidate = None;
    Candidate::keep(&mut candidate, bytes);
    if candidate.is_none() {
        return ReadOutcome::Retry;
    }
    // A Welcome may replace the fixture link during I/O. Serialize this
    // validity check and recording with that transition, never the store read.
    let _transition = owner.transition.lock().unwrap();
    let still_reading = {
        let link = owner.link.lock().unwrap();
        link.up
            && link.generation == receipt.link
            && link.accounts.get(&account) == Some(&Entry::Reading(request))
    };
    if !still_reading {
        return ReadOutcome::Retry;
    }
    ticket.complete(caller, candidate);
    if observer
        .with_offered(request, || {
            owner.replace(
                receipt,
                Entry::Reading(request),
                Some(Entry::Offered(request)),
            )
        })
        .unwrap_or(false)
    {
        ReadOutcome::Offered(receipt)
    } else {
        ReadOutcome::Retry
    }
}

struct Checked {
    account: AccountId,
    device: inkfold_wire::DeviceId,
}

impl Member for Checked {
    fn account(&self) -> AccountId {
        self.account
    }

    fn role(&self) -> inkfold_jmap::Role {
        inkfold_jmap::Role::Member
    }

    fn device(&self) -> inkfold_wire::DeviceId {
        self.device
    }
}

fn checked(account: AccountId) -> Checked {
    Checked {
        account,
        device: inkfold_wire::DeviceId(account.0),
    }
}

fn observer() -> std::sync::Arc<Observer<Checked>> {
    std::sync::Arc::new(Observer::new(|| 1, |_| 900))
}

const MEMBER: AccountId = AccountId(crate::callers::tests::fixture::ANNA);
const OTHER: AccountId = AccountId(crate::callers::tests::fixture::OWNER);

fn bundle(marker: u8) -> Vec<u8> {
    let mut bytes = vec![marker; 68];
    bytes[60..68].copy_from_slice(&u64::from(marker).to_be_bytes());
    bytes
}

fn offer(outcome: ReadOutcome) -> ReadReceipt {
    let ReadOutcome::Offered(receipt) = outcome else {
        panic!("expected an offer from the checked request");
    };
    receipt
}

#[test]
fn k2_routes_require_admitted_access_and_password_is_eligibility_only() {
    let owner = FirstAccessReservations::default();
    let observer = observer();
    owner.welcome(&observer);
    let caller = checked(MEMBER);
    assert_eq!(
        eligibility(&Route::PasswordStart, &caller),
        Eligibility::PasswordOnly
    );
    assert_eq!(
        eligibility(&Route::PasswordFinish, &caller),
        Eligibility::PasswordOnly
    );
    let own = MEMBER.to_text();
    for route in [
        Route::Session,
        Route::Api,
        Route::Upload {
            account: own.clone(),
        },
        Route::Download {
            account: own.clone(),
            blob: BlobId([0; 16]).to_text(),
        },
    ] {
        assert_eq!(eligibility(&route, &caller), Eligibility::Read);
        assert!(matches!(
            first_access(&owner, &observer, &route, checked(MEMBER), None, |_| {
                panic!("an unadmitted request read a bundle")
            }),
            ReadOutcome::Skipped
        ));
    }
    for route in [
        Route::Download {
            account: own,
            blob: "bad".into(),
        },
        Route::Download {
            account: OTHER.to_text(),
            blob: BlobId([0; 16]).to_text(),
        },
        Route::Upload {
            account: OTHER.to_text(),
        },
        Route::PasswordStart,
        Route::PasswordFinish,
        Route::Logout,
        Route::WebSocket,
    ] {
        let caller = checked(MEMBER);
        let ticket = observer.start(&caller);
        assert!(matches!(
            first_access(&owner, &observer, &route, caller, ticket, |_| {
                panic!("an ineligible route read a bundle")
            }),
            ReadOutcome::Skipped
        ));
    }
    let caller = checked(MEMBER);
    let foreign = observer.start(&checked(OTHER));
    assert!(matches!(
        first_access(&owner, &observer, &Route::Session, caller, foreign, |_| {
            panic!("another account's ticket authorized a read")
        }),
        ReadOutcome::Skipped
    ));
    assert_eq!(observer.pending(), 0);
    assert!(owner.link.lock().unwrap().accounts.is_empty());
}

#[test]
fn k2_no_bundle_and_short_bundle_are_served_but_store_failure_can_retry() {
    let owner = FirstAccessReservations::default();
    let observer = observer();
    let run = |account, result| {
        let caller = checked(account);
        let ticket = observer.start(&caller);
        first_access(&owner, &observer, &Route::Api, caller, ticket, |_| result)
    };
    assert!(matches!(
        run(MEMBER, Ok(Some(bundle(1)))),
        ReadOutcome::Skipped
    ));
    owner.welcome(&observer);
    assert!(owner.link.lock().unwrap().accounts.is_empty());
    assert!(matches!(run(MEMBER, Err(())), ReadOutcome::Retry));
    assert!(!owner.served(MEMBER));
    let ReadOutcome::Short(diagnostic) = run(MEMBER, Ok(Some(vec![9; 67]))) else {
        panic!("a short bundle needs one constant diagnostic");
    };
    assert_eq!(diagnostic, SHORT_BUNDLE);
    assert!(owner.served(MEMBER));
    assert!(observer.observe(MEMBER).is_none());
    assert!(matches!(
        run(MEMBER, Ok(Some(bundle(1)))),
        ReadOutcome::Skipped
    ));
    assert!(matches!(run(OTHER, Ok(None)), ReadOutcome::Empty));
    assert!(owner.served(OTHER));
    owner.welcome(&observer);
    assert!(matches!(run(MEMBER, Ok(None)), ReadOutcome::Empty));
}

#[test]
fn k2_matches_confirmed_write_and_does_not_accept_an_old_frame() {
    let owner = FirstAccessReservations::default();
    let observer = observer();
    let run = |bytes| {
        let caller = checked(MEMBER);
        let ticket = observer.start(&caller);
        offer(first_access(
            &owner,
            &observer,
            &Route::Session,
            caller,
            ticket,
            |_| Ok(Some(bytes)),
        ))
    };
    owner.welcome(&observer);
    let partial = run(bundle(1));
    assert!(!owner.served(MEMBER));
    owner.broken(&observer);
    assert!(!owner.written(&observer, partial));
    owner.welcome(&observer);
    let current = run(bundle(2));
    assert!(!owner.written(&observer, partial));
    assert!(!owner.served(MEMBER));
    assert!(owner.written(&observer, current));
    assert!(owner.served(MEMBER));
    assert!(observer.observe(MEMBER).is_none());
}

#[test]
fn k2_shared_generation_discards_a_stale_or_invalidated_read() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };

    let owner = FirstAccessReservations::default();
    let clock = Arc::new(AtomicU64::new(1));
    let now = Arc::clone(&clock);
    let observer = Arc::new(Observer::new(move || now.load(Ordering::SeqCst), |_| 900));
    owner.welcome(&observer);
    let caller = checked(MEMBER);
    let ticket = observer.start(&caller);
    let outcome = first_access(&owner, &observer, &Route::Api, caller, ticket, |caller| {
        observer.invalidate(caller.account(), caller.device());
        Ok(Some(bundle(1)))
    });
    assert!(matches!(outcome, ReadOutcome::Retry));
    assert!(observer.observe(MEMBER).is_none());
    assert!(!owner.served(MEMBER));
    let caller = checked(MEMBER);
    let ticket = observer.start(&caller);
    let outcome = first_access(&owner, &observer, &Route::Api, caller, ticket, |_| {
        owner.welcome(&observer);
        Ok(Some(bundle(2)))
    });
    assert!(matches!(outcome, ReadOutcome::Retry));
    assert!(observer.observe(MEMBER).is_none());
    let caller = checked(MEMBER);
    let ticket = observer.start(&caller);
    let outcome = first_access(&owner, &observer, &Route::Api, caller, ticket, |_| {
        clock.store(900, Ordering::SeqCst);
        Ok(Some(vec![9; 67]))
    });
    assert!(matches!(outcome, ReadOutcome::Retry));
    assert!(!owner.served(MEMBER));
    assert!(observer.observe(MEMBER).is_none());
}

#[test]
fn k2_keeps_one_reservation_per_account_and_bounds_fixture_link_state() {
    let owner = FirstAccessReservations::default();
    let observer = observer();
    owner.welcome(&observer);
    let caller = checked(MEMBER);
    let ticket = observer.start(&caller).unwrap();
    let original = ticket
        .with_current_caller(&caller, || owner.reserve(MEMBER, ticket.generation()))
        .flatten()
        .unwrap();
    let caller = checked(MEMBER);
    let later = observer.start(&caller);
    assert!(matches!(
        first_access(&owner, &observer, &Route::Api, caller, later, |_| {
            panic!("concurrent request started a second read")
        }),
        ReadOutcome::Skipped
    ));
    drop(original);
    drop(ticket);
    for number in 0..ACCOUNTS {
        let mut id = [0; 16];
        id[..2].copy_from_slice(&u16::try_from(number).unwrap().to_be_bytes());
        let caller = checked(AccountId(id));
        let ticket = observer.start(&caller);
        assert!(matches!(
            first_access(&owner, &observer, &Route::Api, caller, ticket, |_| Ok(None)),
            ReadOutcome::Empty
        ));
    }
    let caller = checked(MEMBER);
    let ticket = observer.start(&caller);
    assert!(matches!(
        first_access(&owner, &observer, &Route::Api, caller, ticket, |_| {
            panic!("full fixture link admitted another account")
        }),
        ReadOutcome::Skipped
    ));
    assert_eq!(owner.link.lock().unwrap().accounts.len(), ACCOUNTS);
}

#[test]
fn k2_reads_only_the_checked_accounts_bundle_via_both_existing_openers() {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use inkfold_store::{AccountUuid, AuthContext, KeysPatch, MessageStore};

    use crate::callers::tests::fixture::plain_store;
    use crate::methods::{NotKnown, Standing, StoreMethods};
    use crate::ports::{Refusal, Store};
    use crate::upload_store::UploadStore;

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    struct NoWrite;
    impl Standing for NoWrite {
        fn stands(&self, _: inkfold_wire::DeviceId, _: AccountId) -> Result<bool, NotKnown> {
            panic!("the read did not ask for write standing");
        }
    }

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = Directory(std::env::temp_dir().join(format!(
        "inkfold-first-read-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    )));
    fs::create_dir(&dir.0).unwrap();
    let store = plain_store(&dir.0.canonicalize().unwrap());
    for (account, marker) in [(MEMBER, 1), (OTHER, 2)] {
        let uuid = AccountUuid(account.0);
        let handle = store
            .account(uuid, &AuthContext::made_by_vault_core(uuid))
            .unwrap();
        let bytes = bundle(marker);
        assert!(
            handle
                .set_keys(
                    &KeysPatch {
                        key_bundle: Some(&bytes),
                        ..KeysPatch::default()
                    },
                    |_| Some(())
                )
                .unwrap()
                .is_some()
        );
    }
    let owner = FirstAccessReservations::default();
    let observer = observer();
    let methods = StoreMethods::new(store.clone(), std::sync::Arc::new(NoWrite), &[]);
    let transfers = UploadStore::new(store, || None, Duration::from_hours(1));
    assert!(matches!(
        transfers.open(OTHER, BlobId([0; 16])),
        Err(Refusal::NoSuchBlob)
    ));
    owner.welcome(&observer);
    for (account, marker, route) in [
        (MEMBER, 1, Route::Session),
        (
            OTHER,
            2,
            Route::Download {
                account: OTHER.to_text(),
                blob: BlobId([0; 16]).to_text(),
            },
        ),
    ] {
        let caller = checked(account);
        let ticket = observer.start(&caller);
        let receipt = offer(first_access(
            &owner,
            &observer,
            &route,
            caller,
            ticket,
            |caller| match route {
                Route::Session => methods.read_first_bundle(caller).map_err(|_| ()),
                _ => transfers.read_first_bundle(caller).map_err(|_| ()),
            },
        ));
        assert!(observer.with_offered(receipt.request, || ()).is_some());
        let (original, bytes) = observer.observe(account).unwrap();
        assert_eq!(original.account(), account);
        assert_eq!(bytes, bundle(marker));
    }
}

#[test]
fn k2_old_link_discard_does_not_remove_a_newer_committed_offer() {
    let owner = FirstAccessReservations::default();
    let observer = observer();
    owner.welcome(&observer);
    let caller = checked(MEMBER);
    let ticket = observer.start(&caller);
    let old = offer(first_access(
        &owner,
        &observer,
        &Route::Session,
        caller,
        ticket,
        |_| Ok(Some(bundle(1))),
    ));

    // A commit on the same account supplies a newer candidate while the
    // fixture still has the original read receipt.
    let caller = checked(MEMBER);
    let ticket = observer.start(&caller).unwrap();
    let current = ticket.generation();
    let mut candidate = None;
    Candidate::keep(&mut candidate, bundle(2));
    ticket.complete(caller, candidate);
    assert!(observer.with_offered(current, || ()).is_some());

    owner.broken(&observer);
    assert!(!owner.written(&observer, old));
    let (caller, bytes) = observer.observe(MEMBER).unwrap();
    assert_eq!(caller.account(), MEMBER);
    assert_eq!(bytes, bundle(2));
}

#[test]
fn k2_a_newly_committed_candidate_wins_over_a_stale_read() {
    let owner = FirstAccessReservations::default();
    let observer = observer();
    owner.welcome(&observer);
    let caller = checked(MEMBER);
    let ticket = observer.start(&caller);
    let outcome = first_access(&owner, &observer, &Route::Api, caller, ticket, |_| {
        let writer = checked(MEMBER);
        let write_ticket = observer.start(&writer).unwrap();
        let mut candidate = None;
        Candidate::keep(&mut candidate, bundle(2));
        write_ticket.complete(writer, candidate);
        Ok(Some(bundle(1)))
    });
    assert!(matches!(outcome, ReadOutcome::Retry));
    assert!(!owner.served(MEMBER));
    assert_eq!(observer.observe(MEMBER).unwrap().1, bundle(2));
}

#[test]
fn k2_an_existing_confirmed_offer_suppresses_the_first_access_read() {
    let owner = FirstAccessReservations::default();
    let observer = observer();
    owner.welcome(&observer);
    let writer = checked(MEMBER);
    let write_ticket = observer.start(&writer).unwrap();
    let mut candidate = None;
    Candidate::keep(&mut candidate, bundle(2));
    write_ticket.complete(writer, candidate);

    let reader = checked(MEMBER);
    let ticket = observer.start(&reader);
    assert!(matches!(
        first_access(&owner, &observer, &Route::Session, reader, ticket, |_| {
            panic!("a checked account already had a pending offer")
        }),
        ReadOutcome::Skipped
    ));
    assert!(!owner.served(MEMBER));
    let (caller, bytes) = observer.observe(MEMBER).unwrap();
    assert_eq!(caller.account(), MEMBER);
    assert_eq!(bytes, bundle(2));
}
