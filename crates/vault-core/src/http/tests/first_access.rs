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
    fn welcome<C: Member>(&self, observer: &Observer<C>) {
        self.change_link(observer, true);
    }

    fn broken<C: Member>(&self, observer: &Observer<C>) {
        self.change_link(observer, false);
    }

    fn change_link<C: Member>(&self, observer: &Observer<C>, up: bool) {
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

fn first_access_or_commit<C: Member>(
    owner: &FirstAccessReservations,
    observer: &Observer<C>,
    caller: C,
    ticket: Ticket<C>,
    committed: Option<Candidate>,
    fallback: impl FnOnce(&C) -> Result<Option<Vec<u8>>, ()>,
) -> bool {
    if let Some(bundle) = committed {
        let request = ticket.generation();
        ticket.complete(caller, Some(bundle));
        observer.with_offered(request, || ()).is_some()
    } else {
        matches!(
            first_access(owner, observer, &Route::Api, caller, Some(ticket), fallback),
            ReadOutcome::Offered(_)
        )
    }
}

struct TestStore {
    path: std::path::PathBuf,
    store: std::sync::Arc<inkfold_store::AccountStore>,
}

impl TestStore {
    fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "inkfold-first-access-transfer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir(&path).unwrap();
        let store = crate::callers::tests::fixture::plain_store(&path.canonicalize().unwrap());
        Self { path, store }
    }

    fn account(&self) -> inkfold_store::AccountHandle {
        use inkfold_store::{AccountUuid, AuthContext, MessageStore};
        let account = AccountUuid(MEMBER.0);
        self.store
            .account(account, &AuthContext::made_by_vault_core(account))
            .unwrap()
    }
}

impl Drop for TestStore {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.path).unwrap();
    }
}

#[test]
fn k2_confirmed_key_set_uses_the_single_ticket_without_a_fallback_read() {
    use std::sync::Arc;

    use inkfold_jmap::{Caller, DeviceStanding, Role, serve};
    use inkfold_store::Role as MailboxRole;

    use crate::account_locks::AccountLocks;
    use crate::http::api::Methods;
    use crate::methods::{NotKnown, Standing, StoreMethods};

    struct OwnStanding;
    impl Standing for OwnStanding {
        fn stands(&self, _: inkfold_wire::DeviceId, account: AccountId) -> Result<bool, NotKnown> {
            assert_eq!(account, MEMBER);
            Ok(true)
        }
    }

    let fixture = TestStore::new();
    let handle = fixture.account();
    handle.add_mailbox(MailboxRole::Inbox, b"inbox").unwrap();
    handle.add_mailbox(MailboxRole::Junk, b"junk").unwrap();
    let observer = observer();
    let worker_observer = Arc::clone(&observer);
    super::on_loopback(async {
        let store = Arc::clone(&fixture.store);
        tokio::task::spawn_blocking(move || {
            let owner = FirstAccessReservations::default();
            owner.welcome(&worker_observer);
            let caller = checked(MEMBER);
            let ticket = worker_observer.start(&caller).unwrap();
            let methods = StoreMethods::new(store, Arc::new(OwnStanding), &[])
                .with_key_set_for_test(Arc::new(AccountLocks::default()));
            let mut handlers = methods.of(&caller);
            let account = MEMBER.to_text();
            let bytes = inkfold_wire::Bytes(bundle(3)).to_text();
            let body = format!(
                r#"{{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],"methodCalls":[["Key/set",{{"accountId":"{account}","ifUnchanged":{{"keyBundle":null}},"update":{{"singleton":{{"keyBundle":"{bytes}"}}}}}},"c0"]]}}"#
            );
            let answer = serve(
                Caller { account: &account, role: Role::Member, device: DeviceStanding::Registered },
                body.as_bytes(),
                &mut Budget { bytes: 65_536, items: 512, depth: 16 },
                &["urn:ietf:params:jmap:core", "urn:x-inkfoldmail:crypto"],
                &mut handlers,
            )
            .unwrap()
            .finish(&inkfold_wire::FixedBytes([0; 32]))
            .unwrap();
            assert!(String::from_utf8(answer).unwrap().contains(r#""updated":{"singleton":null}"#));
            let candidate = StoreMethods::<OwnStanding, Checked>::committed(handlers);
            assert!(first_access_or_commit(&owner, &worker_observer, caller, ticket, candidate, |_| {
                panic!("confirmed Key/set attempted a fallback read")
            }));
            assert_eq!(worker_observer.pending(), 0);
            let (original, offered) = worker_observer.observe(MEMBER).unwrap();
            assert_eq!(original.account(), MEMBER);
            assert_eq!(offered, bundle(3));
            assert!(worker_observer.observe(MEMBER).is_none());
        })
        .await
        .unwrap();
    });
    assert_eq!(handle.keys().unwrap().key_bundle, Some(bundle(3)));
}

mod coordinated_transfers {
    use std::io::{self, Read};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

    use super::*;
    use crate::http::answer::{Answer, Refusal as HttpRefusal};
    use crate::http::serve::{Ended, Limits, Listener, Settings, Work, listen};
    use crate::http::tests::fakes::{Accepted, Call, World};
    use crate::ports::{Opened, Refusal, Store, Stored};
    use crate::upload_store::UploadStore;

    struct Pipes(UnboundedReceiver<DuplexStream>);

    impl Listener for Pipes {
        type Stream = DuplexStream;

        async fn accept(&mut self) -> io::Result<(DuplexStream, SocketAddr)> {
            let stream = self.0.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
            Ok((stream, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))))
        }
    }

    type Blobs = UploadStore<fn() -> Option<[u8; 16]>>;

    struct StoreWitness {
        blobs: Arc<Blobs>,
        finished: UnboundedSender<bool>,
    }

    impl Store for StoreWitness {
        fn put(
            &self,
            account: AccountId,
            body: &mut dyn Read,
            most: u64,
        ) -> Result<Stored, Refusal> {
            let result = self.blobs.put(account, body, most);
            self.finished.send(result.is_ok()).ok();
            result
        }

        fn open(&self, account: AccountId, blob: BlobId) -> Result<Opened, Refusal> {
            self.blobs.open(account, blob)
        }
    }

    struct ReadWitness {
        observer: Arc<Observer<Accepted>>,
        reservations: FirstAccessReservations,
        blobs: Arc<Blobs>,
        read: UnboundedSender<ReadOutcome>,
    }

    impl Work for ReadWitness {
        type Accepted = Accepted;
        type Request = ();

        fn read(&self, _: &Route, _: Vec<u8>) -> Result<(), HttpRefusal> {
            panic!("the transfer entered ordinary API work")
        }

        fn run(&self, _: Route, _: Accepted, (): ()) -> Option<Answer> {
            panic!("the transfer entered ordinary API work")
        }

        fn completion(&self, caller: &Accepted) -> Option<Ticket<Accepted>> {
            self.observer.start(caller)
        }

        fn transfer_first_access(&self, route: Route, caller: Accepted, ticket: Ticket<Accepted>) {
            let outcome = first_access(
                &self.reservations,
                &self.observer,
                &route,
                caller,
                Some(ticket),
                |caller| self.blobs.read_first_bundle(caller).map_err(|_| ()),
            );
            self.read.send(outcome).unwrap();
        }
    }

    struct TransferFixture {
        _store: TestStore,
        world: Arc<World>,
        observer: Arc<Observer<Accepted>>,
        pipes: UnboundedSender<DuplexStream>,
        reads: UnboundedReceiver<ReadOutcome>,
        uploads: UnboundedReceiver<bool>,
    }

    impl TransferFixture {
        fn new() -> Self {
            let fixture = TestStore::new();
            fixture
                .account()
                .set_keys(
                    &inkfold_store::KeysPatch {
                        key_bundle: Some(&bundle(7)),
                        ..inkfold_store::KeysPatch::default()
                    },
                    |_| Some(()),
                )
                .unwrap();
            let blobs: Arc<Blobs> = Arc::new(UploadStore::new(
                Arc::clone(&fixture.store),
                || Some([4; 16]),
                Duration::from_hours(1),
            ));
            let world = Arc::new(World::default());
            let observer = Arc::new(Observer::new(|| 1, |_| 900));
            let reservations = FirstAccessReservations::default();
            reservations.welcome(&observer);
            let (read, reads) = unbounded_channel();
            let (finished, uploads) = unbounded_channel();
            let (pipes, accept) = unbounded_channel();
            tokio::spawn(listen(
                Pipes(accept),
                Settings::new(super::super::base(), Limits::START).unwrap(),
                Arc::clone(&world),
                ReadWitness {
                    observer: Arc::clone(&observer),
                    reservations,
                    blobs: Arc::clone(&blobs),
                    read,
                },
                StoreWitness { blobs, finished },
            ));
            Self {
                _store: fixture,
                world,
                observer,
                pipes,
                reads,
                uploads,
            }
        }

        fn connect(&self) -> DuplexStream {
            let (client, server) = duplex(8_192);
            self.pipes.send(server).unwrap();
            client
        }

        fn saw_second_proof(&self) -> bool {
            self.world
                .calls()
                .iter()
                .any(|call| matches!(call, Call::SecondStep(..)))
        }

        fn assert_offer(&mut self) {
            assert!(matches!(
                self.reads.try_recv().unwrap(),
                ReadOutcome::Offered(_)
            ));
            let (caller, bytes) = self.observer.observe(MEMBER).unwrap();
            assert_eq!(caller.account(), MEMBER);
            assert_eq!(bytes, bundle(7));
            assert!(self.reads.try_recv().is_err());
        }

        fn assert_no_offer(&mut self) {
            assert!(self.reads.try_recv().is_err());
            assert!(self.observer.observe(MEMBER).is_none());
            assert_eq!(self.observer.pending(), 0);
        }
    }

    fn upload_head(expect: &str) -> String {
        format!(
            "POST /jmap/upload/{} HTTP/1.1\r\nHost: vault.example.org\r\nAuthorization: DPoP token\r\nDPoP: proof\r\nContent-Type: application/octet-stream\r\nContent-Length: 3\r\nConnection: close\r\n{expect}\r\n",
            MEMBER.to_text()
        )
    }

    async fn response(client: &mut DuplexStream) -> String {
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).await.unwrap();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn k2_actual_upload_with_second_proof_can_offer() {
        super::super::on_loopback(async {
            let mut fixture = TransferFixture::new();
            let mut client = fixture.connect();
            client.write_all(upload_head("").as_bytes()).await.unwrap();
            client.write_all(b"abc").await.unwrap();
            assert!(response(&mut client).await.starts_with("HTTP/1.1 200"));
            assert_eq!(fixture.uploads.recv().await, Some(true));
            assert!(fixture.saw_second_proof());
            fixture.assert_offer();
        });
    }

    #[test]
    fn k2_actual_upload_with_refused_second_proof_never_offers() {
        super::super::on_loopback(async {
            let mut fixture = TransferFixture::new();
            *fixture.world.ended.lock().unwrap() = Some(Ended::NotValid);
            let mut client = fixture.connect();
            client.write_all(upload_head("").as_bytes()).await.unwrap();
            client.write_all(b"abc").await.unwrap();
            assert!(response(&mut client).await.starts_with("HTTP/1.1 401"));
            assert_eq!(fixture.uploads.recv().await, Some(false));
            assert!(fixture.saw_second_proof());
            fixture.assert_no_offer();
        });
    }

    #[test]
    fn k2_actual_abandoned_upload_never_reaches_the_second_proof_or_reader() {
        super::super::on_loopback(async {
            let mut fixture = TransferFixture::new();
            let mut client = fixture.connect();
            client
                .write_all(upload_head("Expect: 100-continue\r\n").as_bytes())
                .await
                .unwrap();
            let mut hundred = [0; 25];
            client.read_exact(&mut hundred).await.unwrap();
            assert_eq!(&hundred, b"HTTP/1.1 100 Continue\r\n\r\n");
            client.write_all(b"a").await.unwrap();
            drop(client);
            assert_eq!(fixture.uploads.recv().await, Some(false));
            assert!(!fixture.saw_second_proof());
            fixture.assert_no_offer();
        });
    }

    #[test]
    fn k2_actual_upload_with_malformed_body_never_offers() {
        super::super::on_loopback(async {
            let mut fixture = TransferFixture::new();
            let mut client = fixture.connect();
            let request =
                upload_head("").replace("Content-Length: 3", "Transfer-Encoding: chunked");
            client.write_all(request.as_bytes()).await.unwrap();
            client.write_all(b"z\r\nabc\r\n").await.unwrap();
            let reply = response(&mut client).await;
            assert!(!reply.starts_with("HTTP/1.1 200"));
            assert_eq!(fixture.uploads.recv().await, Some(false));
            assert!(!fixture.saw_second_proof());
            fixture.assert_no_offer();
        });
    }

    #[test]
    fn k2_actual_download_with_missing_own_blob_keeps_404_and_offers() {
        super::super::on_loopback(async {
            let mut fixture = TransferFixture::new();
            let mut client = fixture.connect();
            let blob = BlobId([0; 16]).to_text();
            let request = format!(
                "GET /jmap/download/{}/{blob}/application%2Foctet-stream/blob HTTP/1.1\r\nHost: vault.example.org\r\nAuthorization: DPoP token\r\nDPoP: proof\r\nConnection: close\r\n\r\n",
                MEMBER.to_text(),
            );
            client.write_all(request.as_bytes()).await.unwrap();
            assert!(response(&mut client).await.starts_with("HTTP/1.1 404"));
            assert!(fixture.saw_second_proof());
            fixture.assert_offer();
        });
    }
}
