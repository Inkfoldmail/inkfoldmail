//! T47b5 through test-only dispatch and disposable account storage.

use sha2::{Digest, Sha256};

use super::*;

#[derive(Clone, Copy)]
struct KeyCaller {
    device: DeviceId,
    from_login: bool,
}

impl Member for KeyCaller {
    fn account(&self) -> AccountId {
        ANNA
    }

    fn role(&self) -> Role {
        Role::Member
    }

    fn device(&self) -> DeviceId {
        self.device
    }

    fn is_login_origin(&self) -> bool {
        self.from_login
    }
}

struct StandingWrites(bool);

impl Standing for StandingWrites {
    fn stands(&self, _: DeviceId, account: AccountId) -> Result<bool, NotKnown> {
        assert_eq!(account, ANNA);
        Ok(self.0)
    }
}

type KeyMethods = StoreMethods<StandingWrites, KeyCaller>;

fn methods(fixture: &Fixture, standing: bool) -> Arc<KeyMethods> {
    Arc::new(
        StoreMethods::new(
            Arc::clone(&fixture.store),
            Arc::new(StandingWrites(standing)),
            HANDLERS,
        )
        .with_key_set_for_test(Arc::new(AccountLocks::default())),
    )
}

fn submit(
    methods: &KeyMethods,
    caller: KeyCaller,
    account: AccountId,
    id: &str,
    hashes: &str,
    patch: &str,
) -> String {
    let account = account.to_text();
    let body = format!(
        r#"{{"using":["{CORE}","{CRYPTO}"],"methodCalls":[["Key/set",{{"accountId":"{account}","ifUnchanged":{hashes},"update":{{"{id}":{patch}}}}},"c0"]]}}"#
    );
    let owner = ANNA.to_text();
    let mut budget = Budget {
        bytes: 1_048_576,
        items: 65_536,
        depth: 16,
    };
    let response = serve(
        Caller {
            account: &owner,
            role: Role::Member,
            device: DeviceStanding::Registered,
        },
        body.as_bytes(),
        &mut budget,
        &[CORE, CRYPTO],
        &mut methods.of(caller),
    )
    .unwrap()
    .finish(&FixedBytes([0; 32]))
    .unwrap();
    String::from_utf8(response).unwrap()
}

fn hash(bytes: &[u8]) -> String {
    FixedBytes(<[u8; 32]>::from(Sha256::digest(bytes))).to_text()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
}

#[test]
fn key_set_checks_origin_mailboxes_and_owner_before_an_atomic_patch() {
    let fixture = Fixture::new();
    fixture.enrol(ANNA, &[1, 2]);
    fixture.enrol(BEN, &[9]);
    let methods = methods(&fixture, true);
    let caller = KeyCaller {
        device: DeviceId([1; 16]),
        from_login: true,
    };
    let runtime = runtime();
    let run = |caller, account, id, hashes: String, patch: String| {
        let methods = Arc::clone(&methods);
        runtime.block_on(async {
            tokio::task::spawn_blocking(move || {
                submit(&methods, caller, account, id, &hashes, &patch)
            })
            .await
            .unwrap()
        })
    };
    let wrapped = Bytes(vec![8; 97]).to_text();
    let hashes = format!(r#"{{"wrappedOpenpgp":"{}"}}"#, hash(&[3; 97]));
    let patch = format!(r#"{{"wrappedOpenpgp":"{wrapped}"}}"#);
    let refreshed = KeyCaller {
        from_login: false,
        ..caller
    };
    assert!(
        run(refreshed, ANNA, "singleton", hashes.clone(), patch.clone())
            .contains(r#""type":"forbidden""#)
    );
    assert!(
        run(caller, ANNA, "other", hashes.clone(), patch.clone()).contains(r#""type":"notFound""#)
    );
    assert!(run(caller, BEN, "singleton", hashes, patch).contains(r#""type":"forbidden""#));

    for (property, byte, length) in [
        ("wrappedArks", 2, 213),
        ("wrappedMek", 4, 126),
        ("wrappedThreadHmac", 5, 132),
        ("wrappedAik", 6, 124),
    ] {
        let hashes = format!(r#"{{"{property}":"{}"}}"#, hash(&vec![byte; length]));
        let patch = format!(r#"{{"{property}":"{}"}}"#, Bytes(vec![9; length]).to_text());
        assert!(run(caller, ANNA, "singleton", hashes, patch).contains(r#""type":"forbidden""#));
    }

    let hashes = format!(
        r#"{{"keyBundle":null,"signedDeviceList":"{}","wrappedOpenpgp":"{}"}}"#,
        hash(&[1, 2]),
        hash(&[3; 97]),
    );
    let patch =
        format!(r#"{{"keyBundle":"AQID","signedDeviceList":"BAUG","wrappedOpenpgp":"{wrapped}"}}"#);
    let reply = run(caller, ANNA, "singleton", hashes.clone(), patch.clone());
    assert!(reply.contains(r#""type":"invalidProperties","properties":["keyBundle"]"#));
    let handle = fixture.handle(ANNA);
    let before = handle.keys().unwrap();
    assert!(before.key_bundle.is_none());
    assert_eq!(before.signed_device_list, [1, 2]);
    assert_eq!(before.wrapped_openpgp, [3; 97]);
    handle
        .add_mailbox(inkfold_store::Role::Inbox, b"inbox")
        .unwrap();
    handle
        .add_mailbox(inkfold_store::Role::Junk, b"junk")
        .unwrap();
    assert!(
        run(caller, ANNA, "singleton", hashes.clone(), patch.clone())
            .contains(r#""updated":{"singleton":null}"#)
    );
    let after = handle.keys().unwrap();
    assert_eq!(after.key_bundle.as_deref(), Some([1, 2, 3].as_slice()));
    assert_eq!(after.signed_device_list, [4, 5, 6]);
    assert_eq!(after.wrapped_openpgp, [8; 97]);
    assert!(run(caller, ANNA, "singleton", hashes, patch).contains(r#""type":"stateMismatch""#));
    assert_eq!(fixture.handle(BEN).keys().unwrap().signed_device_list, [9]);
}

#[test]
fn key_set_two_devices_with_the_same_state_have_one_winner() {
    let fixture = Fixture::new();
    fixture.enrol(ANNA, &[1, 2]);
    let methods = methods(&fixture, true);
    let runtime = runtime();
    let handle = fixture.handle(ANNA);
    let mut current = vec![1, 2];
    for turn in 0..1000_u16 {
        let [low, high] = turn.to_le_bytes();
        let candidates = [[low, high, 1], [low, high, 2]];
        let hashes = format!(r#"{{"signedDeviceList":"{}"}}"#, hash(&current));
        let results = runtime.block_on(async {
            let tasks = [1, 2].map(|number| {
                let methods = Arc::clone(&methods);
                let hashes = hashes.clone();
                let bytes = Bytes(candidates[usize::from(number - 1)].to_vec()).to_text();
                tokio::task::spawn_blocking(move || {
                    submit(
                        &methods,
                        KeyCaller {
                            device: DeviceId([number; 16]),
                            from_login: false,
                        },
                        ANNA,
                        "singleton",
                        &hashes,
                        &format!(r#"{{"signedDeviceList":"{bytes}"}}"#),
                    )
                })
            });
            let [first, second] = tasks;
            [first.await.unwrap(), second.await.unwrap()]
        });
        let winners = results
            .iter()
            .filter(|reply| reply.contains(r#""updated":{"singleton":null}"#))
            .count();
        let stale = results
            .iter()
            .filter(|reply| reply.contains(r#""type":"stateMismatch""#))
            .count();
        assert_eq!((winners, stale), (1, 1));
        current = handle.keys().unwrap().signed_device_list;
        assert!(candidates.iter().any(|candidate| current == *candidate));
    }
}

#[test]
fn key_set_refuses_a_revoked_device_before_decoding_the_patch() {
    let fixture = Fixture::new();
    let methods = methods(&fixture, false);
    let reply = runtime().block_on(async {
        tokio::task::spawn_blocking(move || {
            submit(
                &methods,
                KeyCaller {
                    device: DeviceId([1; 16]),
                    from_login: true,
                },
                ANNA,
                "singleton",
                "null",
                "null",
            )
        })
        .await
        .unwrap()
    });
    assert!(reply.contains(r#""type":"forbidden""#));
}
