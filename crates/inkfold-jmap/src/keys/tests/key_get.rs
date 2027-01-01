//! Exercise the prepared Key/get handler against a disposable account store.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use inkfold_store::{
    AccountHandle, AccountStore, AccountUuid, AuthContext, CreateAccount, Created, Databases,
    FirstKeys, Joined, KeysPatch, Lease, LeaseError, MessageStore, NewDevice, database_path,
};
use inkfold_tenancy::AccountDbPool;
use inkfold_wire::{AccountId, Budget, Response, read};

use super::*;

const ACCOUNT: AccountUuid = AccountUuid([17; 16]);
const ID: &str = r#"{"id":"singleton"}"#;
const NO_KEYS: MethodErrorType = MethodErrorType::ServerFail;

struct Pool {
    db: AccountDbPool<AccountUuid>,
    reads: Arc<AtomicUsize>,
}

impl Databases for Pool {
    fn reader(&self, account: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.db
            .reader(&account, Duration::from_secs(5))
            .map(Lease::new)
            .map_err(|_| LeaseError::Failed)
    }

    fn writer(&self, account: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.db
            .writer(&account, Duration::from_secs(5))
            .map(Lease::new)
            .map_err(|_| LeaseError::Failed)
    }
}

struct Fixture {
    root: PathBuf,
    handle: AccountHandle,
    reads: Arc<AtomicUsize>,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("key-get-jmap-{}-{id}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let location = root.clone();
        let reads = Arc::new(AtomicUsize::new(0));
        let db = AccountDbPool::new(
            8_192,
            move |account: &AccountUuid| database_path(Path::new(&location), *account),
            || Duration::ZERO,
        )
        .unwrap();
        let store = AccountStore::new(
            &root,
            Pool {
                db,
                reads: Arc::clone(&reads),
            },
        )
        .unwrap();
        fs::create_dir_all(database_path(&root, ACCOUNT).parent().unwrap()).unwrap();
        let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
        assert_eq!(create.create(ACCOUNT, 1_000_000), Created::Made);
        let handle = store
            .account(ACCOUNT, &AuthContext::made_by_vault_core(ACCOUNT))
            .unwrap();
        let keys = FirstKeys {
            device: NewDevice {
                id: [8; 16],
                pubkey: [9; 32],
            },
            signed_device_list: &[1],
            wrapped_arks: &[2; 213],
            wrapped_openpgp: &[3; 97],
            wrapped_mek: &[4; 126],
            wrapped_thread_hmac: &[5; 132],
            wrapped_aik: &[6; 124],
            enrolment_binding: &[7; 244],
        };
        assert_eq!(handle.enrol(&keys, UNIX_EPOCH).unwrap(), Joined::Done);
        Self {
            root,
            handle,
            reads,
        }
    }

    fn call(
        &self,
        request: &str,
        newest: impl FnOnce() -> Result<Option<Vec<u8>>, MethodErrorType> + 'static,
    ) -> Result<String, MethodErrorType> {
        let prepared = key_get(arguments(request), newest)?;
        let answer = prepared(&self.handle)?;
        let mut response = Response::default();
        response.push("Key/get", &answer, "c0").unwrap();
        let response = String::from_utf8(response.finish(&FixedBytes([0; 32])).unwrap()).unwrap();
        Ok(response
            .split_once(r#","sessionState":"#)
            .unwrap()
            .0
            .to_owned())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn arguments(suffix: &str) -> Arguments {
    let account = AccountId(ACCOUNT.0).to_text();
    let body = format!(r#"{{"accountId":"{account}"{suffix}}}"#);
    read(
        body.as_bytes(),
        &mut Budget {
            bytes: 1024,
            items: 128,
            depth: 16,
        },
    )
    .unwrap()
}

fn expected(list: &str, not_found: &str) -> String {
    let account = AccountId(ACCOUNT.0).to_text();
    format!(
        r#"{{"methodResponses":[["Key/get",{{"accountId":"{account}","list":[{list}],"notFound":[{not_found}]}},"c0"]]"#
    )
}

#[test]
fn selects_the_singleton_and_only_reads_a_selected_account() {
    let fixture = Fixture::new();
    for (ids, list, missing, reads) in [
        ("null", ID, "", 1),
        (r#"["singleton"]"#, ID, "", 1),
        (r#"["other"]"#, "", r#""other""#, 0),
        (r#"["other","singleton","singleton"]"#, ID, r#""other""#, 1),
        ("[]", "", "", 0),
    ] {
        let suffix = format!(r#","ids":{ids},"properties":["id"]"#);
        let previous = fixture.reads.load(Ordering::Relaxed);
        let answer = fixture.call(&suffix, || Err(NO_KEYS)).unwrap();
        assert_eq!(answer, expected(list, missing), "ids {ids}");
        assert_eq!(
            fixture.reads.load(Ordering::Relaxed) - previous,
            reads,
            "ids {ids}"
        );
    }
    let before_missing_ids = fixture.reads.load(Ordering::Relaxed);
    assert_eq!(
        fixture
            .call(r#","properties":["id"]"#, || Err(NO_KEYS))
            .err(),
        Some(MethodErrorType::InvalidArguments)
    );
    assert_eq!(fixture.reads.load(Ordering::Relaxed), before_missing_ids);
}

#[test]
fn selected_optional_keys_distinguish_null_and_bytes_from_omission() {
    let fixture = Fixture::new();
    let both = r#","ids":["singleton"],"properties":["keyBundle","submissionKey"]"#;
    let absent = fixture.call(both, || Ok(None)).unwrap();
    assert_eq!(
        absent,
        expected(
            r#"{"id":"singleton","submissionKey":null,"keyBundle":null}"#,
            ""
        )
    );

    let patch = KeysPatch {
        key_bundle: Some(&[9, 10]),
        ..KeysPatch::default()
    };
    assert_eq!(
        fixture.handle.set_keys(&patch, |_| Some(())).unwrap(),
        Some(())
    );
    let present = fixture.call(both, || Ok(Some(vec![7, 8]))).unwrap();
    assert_eq!(
        present,
        expected(
            r#"{"id":"singleton","submissionKey":"Bwg","keyBundle":"CQo"}"#,
            ""
        )
    );

    let bundle_only = r#","ids":["singleton"],"properties":["keyBundle"]"#;
    let only_bundle = fixture.call(bundle_only, || Err(NO_KEYS)).unwrap();
    assert_eq!(
        only_bundle,
        expected(r#"{"id":"singleton","keyBundle":"CQo"}"#, "")
    );
    assert_eq!(fixture.call(both, || Err(NO_KEYS)).err(), Some(NO_KEYS));

    let without_singleton = r#","ids":["other"],"properties":["submissionKey"]"#;
    let previous = fixture.reads.load(Ordering::Relaxed);
    let no_read = fixture.call(without_singleton, || Err(NO_KEYS)).unwrap();
    assert_eq!(no_read, expected("", r#""other""#));
    assert_eq!(fixture.reads.load(Ordering::Relaxed), previous);
}
