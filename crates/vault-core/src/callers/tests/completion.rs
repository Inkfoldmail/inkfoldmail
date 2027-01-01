//! Test-only publication completion using the real access-token gate and disposable stores.

use std::sync::{Arc, Mutex, mpsc};

use inkfold_jmap::HANDLERS;
use inkfold_store::{AccountUuid, AuthContext, MessageStore, database_path};
use inkfold_tenancy::open_database;
use inkfold_wire::{AccountId, Bytes, DeviceId, FixedBytes};
use tokio::time::sleep;

use super::*;
use crate::account_locks::AccountLocks;
use crate::http::api::completion::{Candidate, Observer};
use crate::http::serve::FirstStep;
use crate::methods::{NotKnown, Standing, StoreMethods};

type GateObserver = Arc<Observer<gate::Caller>>;

struct Paused {
    started: mpsc::Sender<()>,
    proceed: mpsc::Receiver<()>,
}

#[derive(Default)]
struct Pause(Mutex<Option<Paused>>);

impl Standing for Pause {
    fn stands(&self, _: DeviceId, _: AccountId) -> Result<bool, NotKnown> {
        let paused = self.0.lock().unwrap().take();
        if let Some(Paused { started, proceed }) = paused {
            started.send(()).unwrap();
            proceed.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        Ok(true)
    }
}

async fn fixture() -> (Vault, GateObserver, Arc<Pause>) {
    let mut vault = Vault::new().await;
    let clock = Arc::clone(&vault.clock);
    let observer = Arc::new(Observer::new(
        move || clock.load(Ordering::SeqCst),
        gate::Caller::ends,
    ));
    *vault.callers.completion.lock().unwrap() = Some(Arc::clone(&observer));
    let pause = Arc::new(Pause::default());
    let methods = StoreMethods::new(
        Arc::clone(&vault.callers.store),
        Arc::clone(&pause),
        HANDLERS,
    )
    .with_key_set_for_test(Arc::new(AccountLocks::default()))
    .with_completion(Arc::clone(&observer));
    vault.listen_for_publication(methods, Limits::START).await;
    (vault, observer, pause)
}

fn mailboxes(vault: &Vault, who: Who) {
    let account = AccountUuid(who.account);
    let auth = AuthContext::made_by_vault_core(account);
    let handle = vault.callers.store.account(account, &auth).ok().unwrap();
    handle
        .add_mailbox(inkfold_store::Role::Inbox, b"inbox")
        .unwrap();
    handle
        .add_mailbox(inkfold_store::Role::Junk, b"junk")
        .unwrap();
}

fn bundle(mark: u8, version: u64) -> Vec<u8> {
    let mut bytes = vec![mark; 68];
    bytes[60..68].copy_from_slice(&version.to_be_bytes());
    bytes
}

fn update(who: Who, old: Option<&[u8]>, next: &[u8], call_id: &str) -> String {
    let account = who.id();
    let expected = old.map_or("null".to_owned(), |old| {
        format!(r#""{}""#, FixedBytes(sha256(old)).to_text())
    });
    let bytes = Bytes(next.to_vec()).to_text();
    format!(
        r#"["Key/set",{{"accountId":"{account}","ifUnchanged":{{"keyBundle":{expected}}},"update":{{"singleton":{{"keyBundle":"{bytes}"}}}}}},"{call_id}"]"#
    )
}

fn request(calls: &[String]) -> String {
    let calls = calls.join(",");
    format!(
        r#"{{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],"methodCalls":[{calls}]}}"#
    )
}

fn observed(observer: &GateObserver, who: Who, bytes: &[u8]) {
    let (caller, completed) = observer.observe(AccountId(who.account)).unwrap();
    assert_eq!(caller.account().to_text(), who.id());
    assert_eq!(caller.device().0, who.device);
    assert_eq!(completed, bytes);
    assert!(observer.observe(AccountId(who.account)).is_none());
}

#[test]
fn publication_completion_survives_the_lost_http_reply() {
    run(async {
        let (vault, observer, pause) = fixture().await;
        mailboxes(&vault, ANNAS);
        let bytes = bundle(14, 4);
        let body = request(&[update(ANNAS, None, &bytes, "first")]);
        let route = Route { body: &body, ..API };
        let nonce = vault.nonce(ANNAS).await;
        let (started, entered) = mpsc::channel();
        let (proceed, waiting) = mpsc::channel();
        *pause.0.lock().unwrap() = Some(Paused {
            started,
            proceed: waiting,
        });

        let mut client = vault.connect().await;
        client
            .send(&vault.signed(ANNAS, ANNAS.seed, route, Some(&nonce)))
            .await;
        tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(5)).unwrap())
            .await
            .unwrap();
        assert_eq!(observer.pending(), 1);
        drop(client);
        proceed.send(()).unwrap();
        while observer.pending() != 0 {
            sleep(Duration::from_millis(10)).await;
        }
        observed(&observer, ANNAS, &bytes);
        assert!(observer.observe(AccountId(OWNER)).is_none());
    });
}

#[test]
fn publication_completion_keeps_the_highest_commit_despite_a_later_error() {
    run(async {
        let (vault, observer, _) = fixture().await;
        mailboxes(&vault, ANNAS);
        let high = bundle(14, 7);
        let low = bundle(16, 4);
        let tied = bundle(19, 7);
        let body = request(&[
            update(ANNAS, None, &high, "first"),
            update(ANNAS, Some(&high), &low, "second"),
            update(ANNAS, Some(&low), &tied, "third"),
            update(ANNAS, None, &low, "refused"),
        ]);
        observer.fail_next_envelope();
        let reply = vault.request(ANNAS, Route { body: &body, ..API }).await;
        assert_eq!(reply.said(), "500 serverFail nonce");
        observed(&observer, ANNAS, &high);
        assert_eq!(observer.pending(), 0);
        let body = request(&[update(ANNAS, None, &low, "refused")]);
        let reply = vault.request(ANNAS, Route { body: &body, ..API }).await;
        assert!(reply.body.contains("stateMismatch"));
        assert!(observer.observe(AccountId(ANNA)).is_none());
    });
}

#[test]
fn publication_completion_excludes_refused_and_failed_commits() {
    run(async {
        let (vault, observer, _) = fixture().await;
        let bytes = bundle(17, 4);
        let body = request(&[update(ANNAS, None, &bytes, "first")]);
        let route = Route { body: &body, ..API };
        let reply = vault.request(ANNAS, route).await;
        assert!(reply.body.contains("invalidProperties"));
        assert!(observer.observe(AccountId(ANNA)).is_none());
        mailboxes(&vault, ANNAS);
        let account = ANNAS.id();
        let list = FixedBytes(sha256(&[1])).to_text();
        let omitted = request(&[format!(
            r#"["Key/set",{{"accountId":"{account}","ifUnchanged":{{"signedDeviceList":"{list}"}},"update":{{"singleton":{{"signedDeviceList":"Ag"}}}}}},"other"]"#
        )]);
        let reply = vault
            .request(
                ANNAS,
                Route {
                    body: &omitted,
                    ..API
                },
            )
            .await;
        assert!(reply.body.contains(r#""updated":{"singleton":null}"#));
        assert!(observer.observe(AccountId(ANNA)).is_none());
        let path = database_path(&vault.data, AccountUuid(ANNA));
        let db = open_database(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE completion_parent(id INTEGER PRIMARY KEY);
             CREATE TABLE completion_child(id INTEGER REFERENCES completion_parent(id)
                 DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER completion_failure AFTER UPDATE OF key_bundle ON keyset
             BEGIN INSERT INTO completion_child VALUES (1); END;",
        )
        .unwrap();
        let reply = vault.request(ANNAS, route).await;
        assert!(reply.body.contains("serverFail"));
        assert!(observer.observe(AccountId(ANNA)).is_none());
        let kept: Option<Vec<u8>> = db
            .query_row("SELECT key_bundle FROM keyset", [], |row| row.get(0))
            .unwrap();
        assert!(kept.is_none());
        assert_eq!(observer.pending(), 0);
    });
}

async fn checked(vault: &Vault, who: Who, jti: &str) -> gate::Caller {
    let nonce = vault.nonce(who).await;
    let token = vault.callers.token(who.token).await.unwrap().unwrap();
    let signed = proof(
        who.seed,
        "POST",
        API.path,
        who.token,
        Some(&nonce),
        API.body,
        vault.now(),
        jti,
    );
    let url = format!("{BASE}{}", API.path);
    let FirstStep::Passed(first, _) = vault
        .callers
        .first_step(token, &signed, "POST", &url, Purpose::Any)
        .await
    else {
        panic!("fixture proof was refused");
    };
    vault
        .callers
        .second_step(first, sha256(API.body.as_bytes()))
        .await
        .0
        .unwrap()
}

fn candidate(version: u64) -> Option<Candidate> {
    let mut place = None;
    Candidate::keep(&mut place, bundle(19, version));
    place
}

#[test]
fn publication_logout_invalidates_old_work_and_preserves_a_fresh_checked_request() {
    run(async {
        let (vault, observer, _) = fixture().await;
        let anna = checked(&vault, ANNAS, "generation-old").await;
        let prior = observer.start(&anna).unwrap();
        let owner = checked(&vault, OWNERS, "generation-owner").await;
        let independent = observer.start(&owner).unwrap();
        let nonce = vault.nonce(ANNAS).await;
        vault.asked();
        vault.state().slow_logout = Duration::from_millis(300);
        let mut client = vault.connect().await;
        client
            .send(&vault.signed(ANNAS, ANNAS.seed, LOGOUT, Some(&nonce)))
            .await;
        until(&vault, "LogOut").await;
        drop(client);
        while observer.pending() != 1 {
            sleep(Duration::from_millis(10)).await;
        }
        let new = Who {
            token: "fresh-access-token-bbbbbbbbbbbbbbbbbbbbbbbb",
            ..ANNAS
        };
        vault.state().tokens.insert(
            sha256(new.token.as_bytes()),
            Token {
                account: new.account,
                device: new.device,
                key: public(new.seed),
                end: vault.now() + 900,
                from_login: true,
                first_use: true,
            },
        );
        let fresh = checked(&vault, new, "generation-fresh").await;
        let next = observer.start(&fresh).unwrap();
        next.complete(fresh, candidate(2));
        prior.complete(anna, candidate(80));
        assert_eq!(observer.pending(), 1);
        independent.complete(owner, candidate(3));
        observed(&observer, OWNERS, &bundle(19, 3));
        observed(&observer, ANNAS, &bundle(19, 2));
    });
}

#[test]
fn publication_fixture_revocation_and_expiry_remove_only_matching_generations() {
    run(async {
        let (vault, observer, _) = fixture().await;
        let anna = checked(&vault, ANNAS, "revoked-fixture").await;
        let prior = observer.start(&anna).unwrap();
        let nonce = vault.nonce(ANNAS).await;
        vault.wrong(6, Wrong::Lost);
        let refused = vault
            .send(&vault.signed(ANNAS, ANNAS.seed, LOGOUT, Some(&nonce)))
            .await;
        assert_eq!(refused.said(), "500 serverFail nonce");
        assert_eq!(observer.pending(), 1);
        let cancelled = observer.start(&anna).unwrap();
        assert_eq!(observer.pending(), 2);
        drop(cancelled);
        assert_eq!(observer.pending(), 1);
        observer.invalidate(AccountId(ANNA), DeviceId(PHONE));
        prior.complete(anna, candidate(8));
        assert!(observer.observe(AccountId(ANNA)).is_none());

        let owner = checked(&vault, OWNERS, "expired-fixture").await;
        let waiting = observer.start(&owner).unwrap();
        vault.advance(900);
        assert_eq!(observer.pending(), 0);
        waiting.complete(owner, candidate(9));
        assert!(observer.observe(AccountId(OWNER)).is_none());
    });
}

#[test]
fn publication_cancelled_before_the_worker_starts_releases_its_generation() {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (vault, observer, _) = fixture().await;
        let caller = checked(&vault, ANNAS, "queued-abort").await;
        let ticket = observer.start(&caller).unwrap();
        let (proceed, waiting) = mpsc::channel();
        let ahead = tokio::task::spawn_blocking(move || {
            waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        let mut queued = tokio::task::JoinSet::new();
        queued.spawn_blocking(move || ticket.complete(caller, candidate(4)));
        assert_eq!(observer.pending(), 1);
        queued.abort_all();
        proceed.send(()).unwrap();
        assert!(
            queued
                .join_next()
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
        ahead.await.unwrap();
        assert_eq!(observer.pending(), 0);
        assert!(observer.observe(AccountId(ANNA)).is_none());
    });
}

#[test]
fn publication_identical_bytes_keep_the_newer_checked_device_in_reverse_completion() {
    use inkfold_store::NewDevice;
    use std::time::SystemTime;

    run(async {
        let (vault, observer, _) = fixture().await;
        let second = Who {
            device: [0xc9; 16],
            token: "second-access-token-bbbbbbbbbbbbbbbbbbbbbbb",
            seed: 9,
            ..ANNAS
        };
        let account = AccountUuid(ANNA);
        let auth = AuthContext::made_by_vault_core(account);
        let handle = vault.callers.store.account(account, &auth).ok().unwrap();
        let key = public(second.seed);
        handle
            .add_device(
                &NewDevice {
                    id: second.device,
                    pubkey: key,
                },
                &[1, 2],
                SystemTime::now(),
                |_| true,
            )
            .unwrap();
        let [device, account] = [second.device, ANNA].map(|id| {
            id.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join("")
        });
        vault.sql(&format!(
            "INSERT INTO device_index(device_id,account_uuid) VALUES (x'{device}',x'{account}')"
        ));
        {
            let mut state = vault.state();
            state.devices.insert(second.device, (ANNA, key));
            state.tokens.insert(
                sha256(second.token.as_bytes()),
                Token {
                    account: ANNA,
                    device: second.device,
                    key,
                    end: vault.now() + 900,
                    from_login: true,
                    first_use: true,
                },
            );
        }
        let first = checked(&vault, ANNAS, "out-of-order-old").await;
        let old = observer.start(&first).unwrap();
        let newer = checked(&vault, second, "out-of-order-new").await;
        let new = observer.start(&newer).unwrap();
        assert_eq!(new.with_current_caller(&newer, || ()), Some(()));
        assert!(new.with_current_caller(&first, || ()).is_none());
        let generation = new.generation();
        new.complete(newer, candidate(10));
        old.complete(first, candidate(10));
        assert_eq!(
            observer.with_offered(generation, || "current"),
            Some("current")
        );
        observer.invalidate(AccountId(ANNA), DeviceId(ANNAS.device));
        observed(&observer, second, &bundle(19, 10));

        let newer = checked(&vault, second, "late-returned-check").await;
        let ticket = observer.start(&newer).unwrap();
        let generation = ticket.generation();
        assert_eq!(observer.with_current(generation, || ()), Some(()));
        ticket.complete(newer, candidate(11));
        assert!(observer.with_current(generation, || ()).is_none());
        assert_eq!(observer.with_offered(generation, || ()), Some(()));
        observer.invalidate(AccountId(ANNA), DeviceId(second.device));
        assert!(
            observer
                .with_offered(generation, || panic!("late result ran"))
                .is_none()
        );
        assert!(observer.observe(AccountId(ANNA)).is_none());
    });
}
