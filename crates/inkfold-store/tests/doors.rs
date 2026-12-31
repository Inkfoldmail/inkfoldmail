#![forbid(unsafe_code)]
//! Mail from a new account to its reader, with the public names only, as `vault-core` will join them.

use std::fs;
use std::io::Read;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use inkfold_store::{
    AccountStore, AccountUuid, AuthContext, BlobId, Budget, CreateAccount, Created, Databases,
    Delivery, Edit, Email, EmailPatch, EmailRefused, EmailSet, Emails, Filter, FirstKeys,
    InsertDelivery, Inserted, ItemType, Joined, KeysPatch, Lease, LeaseError, LimitSet, Listed,
    MessageStore, NewDevice, NewSubmission, OutboundQueue, OutboundRow, OutboundState, PushHandles,
    Role, SetQuotaLimit, StoreError, SubmissionRefused, SubmissionSet, SweepAccount, Sweeping,
    Thread, database_path,
};
use rusqlite::{Connection, OpenFlags};

struct Files(PathBuf);

impl Files {
    fn open(&self, a: AccountUuid, access: OpenFlags) -> Result<Lease<'_>, LeaseError> {
        let flags = access | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(database_path(&self.0, a), flags)
            .map_err(|_| LeaseError::NoDatabase)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
             PRAGMA secure_delete=ON; PRAGMA trusted_schema=OFF;",
        )
        .map_err(|_| LeaseError::Failed)?;
        Ok(Lease::new(Box::new(conn)))
    }
}

impl Databases for Files {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.open(a, OpenFlags::SQLITE_OPEN_READ_WRITE)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.open(a, OpenFlags::SQLITE_OPEN_READ_ONLY)
    }
}

#[test]
fn a_delivery_reaches_its_reader_through_the_doors() {
    let data = std::env::temp_dir().join(format!("inkfold-doors-{}", std::process::id()));
    let (alice, bob) = (AccountUuid([1; 16]), AccountUuid([2; 16]));
    fs::create_dir_all(database_path(&data, alice).parent().unwrap()).unwrap();
    let store = AccountStore::new(&data, Files(data.clone())).unwrap();

    let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
    assert_eq!(create.create(alice, 100), Created::Made);
    assert_eq!(create.create(bob, 100), Created::NoSuchAccount);

    let auth = AuthContext::made_by_vault_core(alice);
    let handle = store.account(alice, &auth).ok().unwrap();
    assert_eq!(handle.add_mailbox(Role::Inbox, b"name"), Ok(1));
    let refused = store.account(bob, &auth).err();
    assert_eq!(refused, Some(StoreError::NotYourAccount));

    let insert = InsertDelivery::made_by_vault_core(Arc::clone(&store), || Some([7; 16]));
    let delivery = Delivery {
        id: [1; 16],
        routing: b"routing",
        pkesk: b"pkesk",
        envelope: b"envelope",
        edge_sig: [0; 64],
        seal_epoch: 1,
        received_hour: 2,
        size_bucket: 0,
        mailbox: Role::Inbox,
        body_length: 4,
        body: &mut &b"body"[..],
        budget: &mut Budget::new(100),
        now: SystemTime::now(),
    };
    assert_eq!(
        insert.insert(alice, delivery),
        Inserted::Committed(PushHandles::default())
    );

    let limit = SetQuotaLimit::made_by_vault_core(Arc::clone(&store));
    assert_eq!(limit.set(alice, 23), LimitSet::BelowUse);
    assert_eq!(limit.set(alice, 24), LimitSet::Set);
    let sweep = SweepAccount::made_by_vault_core(Arc::clone(&store));
    let later = SystemTime::now() + Duration::from_hours(2);
    let nothing = Sweeping::Done {
        deleted: 0,
        strange: 0,
    };
    assert_eq!(sweep.sweep(alice, later), nothing);

    let changes = handle
        .changes(ItemType::EncryptedEmail, 0, NonZeroUsize::MIN)
        .ok()
        .unwrap();
    assert_eq!(changes.rows.len(), 1);
    let id = changes.rows[0].item_id;
    assert_eq!(handle.message(id).ok().unwrap().envelope, b"envelope");
    let mut body = String::new();
    handle.body(id).unwrap().read_to_string(&mut body).unwrap();
    assert_eq!(body, "body");
    let usage = handle.usage().ok().unwrap();
    assert_eq!((usage.used, usage.limit), (24, 24));

    // Listed, marked and read again.
    let patch = EmailPatch {
        keywords: [("$seen", true)].into(),
        mailboxes: [].into(),
        thread_hint: Edit::Set([7; 32]),
    };
    let set = EmailSet {
        if_in_state: Some(changes.last_change),
        update: &[(id, patch)],
        destroy: &[id + 1],
    };
    let done = handle.set_emails(&set, |done| Some((done.updated[0], done.destroyed[0])));
    let not_found: Result<(), EmailRefused> = Err(EmailRefused::NotFound);
    assert_eq!(done, Ok(Some((Ok(()), not_found))));
    let seen = Filter {
        has_keyword: Some("$seen"),
        ..Filter::default()
    };
    let listed: Listed = handle.query(&seen, false, 0, 256, true).ok().unwrap();
    assert_eq!((&listed.ids[..], listed.total), (&[id][..], Some(1)));
    let threads: Vec<Thread> = handle
        .threads(&[[7; 32]].into(), NonZeroUsize::MIN)
        .ok()
        .unwrap();
    assert_eq!(threads[0].emails, [id]);
    let found: Emails = handle.emails(&[id].into(), true, false, 0).ok().unwrap();
    let email: &Email = &found.list[0];
    assert_eq!(
        (email.pkesk.as_deref(), &email.envelope),
        (Some(&b"pkesk"[..]), &None)
    );
    assert_eq!(
        (email.blob_id, &email.keywords[..]),
        (BlobId([7; 16]), &["$seen".to_owned()][..])
    );
    fs::remove_dir_all(data).unwrap();
}

#[test]
fn an_upload_is_sent_and_cancelled_through_the_doors() {
    let data = std::env::temp_dir().join(format!("inkfold-doors-sent-{}", std::process::id()));
    let alice = AccountUuid([1; 16]);
    fs::create_dir_all(database_path(&data, alice).parent().unwrap()).unwrap();
    let store = AccountStore::new(&data, Files(data.clone())).unwrap();
    let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
    assert_eq!(create.create(alice, 100), Created::Made);
    let auth = AuthContext::made_by_vault_core(alice);
    let handle = store.account(alice, &auth).ok().unwrap();
    let used = || handle.usage().ok().unwrap().used;

    // Three uploads: one is sent and cancelled, one is sent, and one expires.
    let now = SystemTime::now();
    let second = now.duration_since(SystemTime::UNIX_EPOCH).unwrap();
    let expires = i64::try_from(second.as_secs()).unwrap() + 3_600;
    for n in 1..=3 {
        let mut budget = Budget::new(10);
        let added = handle.add_upload(BlobId([n; 16]), &mut &b"sealed"[..], &mut budget, expires);
        assert_eq!(added, Ok(6));
    }
    assert_eq!(used(), 18);
    let new = |n| NewSubmission {
        id: [n; 16],
        blob: BlobId([n; 16]),
        key_id: [0; 32],
        key_is_valid: true,
        recipients: 1,
        hold_until: None,
    };
    let set = |create: &[NewSubmission], cancel: &[[u8; 16]]| {
        let set = SubmissionSet {
            create,
            cancel,
            now,
        };
        let done = handle.set_submissions(&set, |done| {
            Some((done.created.clone(), done.canceled.clone()))
        });
        done.unwrap().unwrap()
    };
    let queued = (vec![Ok("queued"); 2], vec![]);
    assert_eq!(set(&[new(1), new(2)], &[]), queued);
    let again = (vec![Err(SubmissionRefused::Exists)], vec![]);
    assert_eq!(set(&[new(1)], &[]), again);
    assert_eq!(used(), 18);
    for _ in 0..2 {
        assert_eq!(set(&[], &[[1; 16]]), (vec![], vec![Ok(())]));
        assert_eq!(used(), 12);
    }

    let sweep = SweepAccount::made_by_vault_core(Arc::clone(&store));
    let later = now + Duration::from_hours(2);
    for deleted in [1, 0] {
        let done = Sweeping::Done {
            deleted,
            strange: 0,
        };
        assert_eq!(sweep.sweep(alice, later), done);
        assert_eq!(used(), 6);
    }
    let open = handle.open_submissions(NonZeroUsize::MAX).ok().unwrap();
    assert_eq!((open.len(), open[0].id), (1, [2; 16]));
    let first = &handle.submissions(&[[1; 16]]).ok().unwrap()[0];
    assert_eq!(first.state, "canceled");
    fs::remove_dir_all(data).unwrap();
}

/// An enrolment, the first `KeyBundle`, a link, a name and a label, each of them twice.
#[test]
fn a_member_enrols_and_links_a_device_through_the_doors() {
    let data = std::env::temp_dir().join(format!("inkfold-doors-keys-{}", std::process::id()));
    let alice = AccountUuid([1; 16]);
    fs::create_dir_all(database_path(&data, alice).parent().unwrap()).unwrap();
    let store = AccountStore::new(&data, Files(data.clone())).unwrap();
    let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
    assert_eq!(create.create(alice, 100), Created::Made);
    let auth = AuthContext::made_by_vault_core(alice);
    let handle = store.account(alice, &auth).ok().unwrap();
    let counts = || {
        let conn = Connection::open(database_path(&data, alice)).unwrap();
        let sql = "SELECT (SELECT count(*) FROM keyset), (SELECT count(*) FROM device),
                   (SELECT count(*) FROM alias_meta)";
        let read = |row: &rusqlite::Row<'_>| Ok([row.get(0)?, row.get(1)?, row.get(2)?]);
        let counts: [i64; 3] = conn.query_row(sql, [], read).unwrap();
        counts
    };
    assert_eq!(counts(), [0, 0, 0]);
    assert_eq!(handle.keys().err(), Some(StoreError::NotEnrolled));

    let device = |n| NewDevice {
        id: [n; 16],
        pubkey: [n; 32],
    };
    let first = FirstKeys {
        device: device(1),
        signed_device_list: b"one",
        wrapped_arks: &[1; 213],
        wrapped_openpgp: &[2; 97],
        wrapped_mek: &[3; 126],
        wrapped_thread_hmac: &[4; 132],
        wrapped_aik: &[5; 124],
        enrolment_binding: &[6; 244],
    };
    let now = SystemTime::now();
    for _ in 0..2 {
        assert_eq!(handle.enrol(&first, now), Ok(Joined::Done));
        assert_eq!(counts(), [1, 1, 0]);
    }
    let patch = KeysPatch {
        key_bundle: Some(b"bundle"),
        ..KeysPatch::default()
    };
    // The bytes stand for their hash. The second time another device came first.
    for expected in [Some(()), None] {
        let done = handle.set_keys(&patch, |now| now.keys.key_bundle.is_none().then_some(()));
        assert_eq!(done, Ok(expected));
    }
    for _ in 0..2 {
        let joined = handle.add_device(&device(2), b"two", now, |stored| stored == b"one");
        assert_eq!(joined, Ok(Joined::Done));
        assert_eq!(handle.rename_device([2; 16], Some(b"phone")), Ok(()));
        let labels = [([7; 32], Some(&b"label"[..]))].into();
        assert_eq!(handle.set_alias_labels(&labels, || Some(3)), Ok(Some(3)));
        assert_eq!(counts(), [1, 2, 1]);
    }
    let keys = handle.keys().ok().unwrap();
    assert_eq!(keys.signed_device_list, b"two");
    assert_eq!(keys.key_bundle.as_deref(), Some(&b"bundle"[..]));
    let devices = handle.devices().ok().unwrap();
    assert_eq!(devices[1].name_enc.as_deref(), Some(&b"phone"[..]));
    assert_eq!(handle.alias_labels().ok().unwrap()[0].enc_label, b"label");
    fs::remove_dir_all(data).unwrap();
}

/// INV-11: what the calls without a user give out. A field more in the row, more than a reader from *read*, or a
/// variant of the error with something else in it does not compile here.
#[test]
fn inv_11_the_row_has_these_fields_and_no_other() {
    // *Read* returns a reader and nothing else: no id and no row.
    type ReadCall =
        fn(&OutboundQueue, AccountUuid, [u8; 16]) -> Result<Box<dyn Read + Send>, StoreError>;
    let _: ReadCall = OutboundQueue::read;

    // Each payload has its type written, so an id cannot take its place.
    let kinds_and_codes = |error: StoreError| match error {
        StoreError::Reader(kind) | StoreError::Disk(kind) => {
            let _: std::io::ErrorKind = kind;
        }
        StoreError::Setting(name) => {
            let _: &'static str = name;
        }
        StoreError::Database(code) => {
            let _: i32 = code;
        }
        StoreError::OverBudget
        | StoreError::OverQuota
        | StoreError::NoSpace
        | StoreError::NoSuchAccount
        | StoreError::NoSuchBlob
        | StoreError::BlobExists
        | StoreError::RelativePath
        | StoreError::SecondStore
        | StoreError::NotYourAccount
        | StoreError::NoSuchMessage
        | StoreError::CannotCalculateChanges
        | StoreError::StateMismatch
        | StoreError::CommitFailed
        | StoreError::TooLarge
        | StoreError::TooManyKeys
        | StoreError::KeywordLength
        | StoreError::NameLength
        | StoreError::LabelLength
        | StoreError::KeyLength
        | StoreError::NotEnrolled
        | StoreError::NoSuchDevice
        | StoreError::MailboxExists
        | StoreError::Busy
        | StoreError::NoConnection
        | StoreError::WrongDatabase
        | StoreError::TemporaryObjects
        | StoreError::NotMigrated
        | StoreError::DatabaseNewer
        | StoreError::DatabaseInUse => {}
    };
    kinds_and_codes(StoreError::Busy);

    let data = std::env::temp_dir().join(format!("inkfold-doors-queue-{}", std::process::id()));
    let alice = AccountUuid([1; 16]);
    fs::create_dir_all(database_path(&data, alice).parent().unwrap()).unwrap();
    let store = AccountStore::new(&data, Files(data.clone())).unwrap();
    let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
    assert_eq!(create.create(alice, 100), Created::Made);
    let auth = AuthContext::made_by_vault_core(alice);
    let handle = store.account(alice, &auth).ok().unwrap();
    let mut budget = Budget::new(10);
    let added = handle.add_upload(BlobId([2; 16]), &mut &b"sealed"[..], &mut budget, i64::MAX);
    assert_eq!(added, Ok(6));
    let new = NewSubmission {
        id: [3; 16],
        blob: BlobId([2; 16]),
        key_id: [4; 32],
        key_is_valid: true,
        recipients: 1,
        hold_until: None,
    };
    let set = SubmissionSet {
        create: &[new],
        cancel: &[],
        now: SystemTime::UNIX_EPOCH + Duration::from_secs(5),
    };
    handle.set_submissions(&set, |_| Some(())).unwrap().unwrap();

    let queue = OutboundQueue::made_by_vault_core(Arc::clone(&store));
    let mut rows = queue.due(alice).ok().unwrap();
    // Without `..`.
    let OutboundRow {
        id,
        size,
        key_id,
        hold_until,
        state,
        edge_store,
        created,
    } = rows.pop().unwrap();
    assert_eq!((id, size, key_id), ([3; 16], 6, [4; 32]));
    assert_eq!((hold_until, edge_store, created), (None, None, 5));
    assert!(state == OutboundState::Queued);
    // Each without `_` and without a payload: a failed row's reason is not given (OP-1).
    match state {
        OutboundState::Held
        | OutboundState::Queued
        | OutboundState::Sending
        | OutboundState::Delivered
        | OutboundState::Failed
        | OutboundState::Canceled
        | OutboundState::Unknown => {}
    }
    fs::remove_dir_all(data).unwrap();
}
