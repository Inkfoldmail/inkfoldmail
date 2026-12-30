#![forbid(unsafe_code)]
//! Mail from a new account to its reader, with the public names only, as `vault-core` will join them.

use std::fs;
use std::io::Read;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use inkfold_store::{
    AccountStore, AccountUuid, AuthContext, Budget, CreateAccount, Created, Databases, Delivery,
    InsertDelivery, Inserted, ItemType, Lease, LeaseError, LimitSet, MessageStore, Role,
    SetQuotaLimit, StoreError, SweepAccount, Sweeping, database_path,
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
    assert_eq!(insert.insert(alice, delivery), Inserted::Committed);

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
    fs::remove_dir_all(data).unwrap();
}
