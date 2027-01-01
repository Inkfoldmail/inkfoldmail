//! A vault in a temporary directory, and whole requests to the methods of [`HANDLERS`].

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use inkfold_jmap::{
    AllowedCall, Caller, DeviceStanding, HANDLERS, Handlers, Role, read_request, run_request,
    store_failed,
};
use inkfold_store::{
    AccountHandle, AccountStore, AccountUuid, AuthContext, Budget, CreateAccount, Created,
    Databases, Delivery, Edit, EmailPatch, EmailSet, Filter, InsertDelivery, Inserted, Lease,
    LeaseError, MailboxPatch, MailboxSet, MessageStore, NewMailbox, Role as Delivered,
    database_path,
};
use inkfold_tenancy::{AccountDbPool, Error};
use inkfold_wire::{AccountId, Answer, Arguments, FixedBytes, MethodErrorType};

const WAIT: Duration = Duration::from_secs(30);

/// A value of the wire as it stands in a request, without its quotes.
fn text<T: std::fmt::Debug>(written: Result<Vec<u8>, T>) -> String {
    let written = written.unwrap();
    String::from_utf8(written[1..written.len() - 1].to_vec()).unwrap()
}

/// The text of a `threadHint` in a request.
pub fn hint_text(hint: [u8; 32]) -> String {
    text(inkfold_wire::write(&FixedBytes(hint)))
}

/// The one answer of a failed call.
pub fn error(kind: &str) -> String {
    format!(r#"["error",{{"type":"{kind}"}},"c0"]"#)
}

/// The id of an account.
pub fn id(account: u8) -> String {
    text(inkfold_wire::write(&AccountId([account; 16])))
}

struct Joined {
    pool: AccountDbPool<AccountUuid>,
    /// The account of every connection that was asked for.
    asked: Arc<Mutex<Vec<u8>>>,
}

fn lease_error(error: Error) -> LeaseError {
    match error {
        Error::Busy => LeaseError::Busy,
        Error::NoDatabase => LeaseError::NoDatabase,
        Error::NoSpace => LeaseError::NoSpace,
        _ => LeaseError::Failed,
    }
}

impl Databases for Joined {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.asked.lock().unwrap().push(a.0[0]);
        let lease = self.pool.writer(&a, WAIT).map_err(lease_error)?;
        Ok(Lease::new(lease))
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.asked.lock().unwrap().push(a.0[0]);
        let lease = self.pool.reader(&a, WAIT).map_err(lease_error)?;
        Ok(Lease::new(lease))
    }
}

/// What a delivery stores of a message.
pub struct Fields<'a> {
    pub pkesk: &'a [u8],
    pub envelope: &'a [u8],
    pub routing: &'a [u8],
    pub edge_sig: [u8; 64],
    pub hour: u32,
    pub bucket: u8,
    pub epoch: u32,
}

pub struct Vault {
    data: PathBuf,
    store: Arc<AccountStore>,
    insert: InsertDelivery,
    asked: Arc<Mutex<Vec<u8>>>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

impl Vault {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let data = std::env::temp_dir().join(format!("inkfold-mail-{}-{next}", std::process::id()));
        fs::remove_dir_all(&data).ok();
        fs::create_dir(&data).unwrap();
        let (root, started) = (data.clone(), Instant::now());
        let path = move |a: &AccountUuid| database_path(&root, *a);
        let pool = AccountDbPool::new(8_192, path, move || started.elapsed()).unwrap();
        let asked = Arc::default();
        let joined = Joined {
            pool,
            asked: Arc::clone(&asked),
        };
        let store = AccountStore::new(&data, joined).unwrap();
        let names = AtomicUsize::new(1);
        let random = move || {
            let name = names.fetch_add(1, Ordering::Relaxed) as u128;
            Some(name.to_le_bytes())
        };
        let insert = InsertDelivery::made_by_vault_core(Arc::clone(&store), random);
        Self {
            data,
            store,
            insert,
            asked,
        }
    }

    pub fn account(&self, account: u8) {
        let a = AccountUuid([account; 16]);
        fs::create_dir_all(database_path(&self.data, a).parent().unwrap()).unwrap();
        let create = CreateAccount::made_by_vault_core(Arc::clone(&self.store));
        assert_eq!(create.create(a, 100_000_000), Created::Made);
    }

    fn handle(&self, account: u8) -> AccountHandle {
        let a = AccountUuid([account; 16]);
        let auth = AuthContext::made_by_vault_core(a);
        self.store.account(a, &auth).ok().unwrap()
    }

    /// What is charged to an account.
    pub fn used(&self, account: u8) -> i64 {
        self.handle(account).usage().ok().unwrap().used
    }

    /// Every connection that was asked for, by account.
    pub fn asked_accounts(&self) -> Vec<u8> {
        self.asked.lock().unwrap().clone()
    }

    pub fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    /// Every file of an account with its bytes.
    pub fn files(&self, account: u8) -> BTreeMap<PathBuf, Vec<u8>> {
        let database = database_path(&self.data, AccountUuid([account; 16]));
        let mut found = BTreeMap::new();
        let mut directories = vec![database.parent().unwrap().to_owned()];
        while let Some(directory) = directories.pop() {
            for entry in fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    directories.push(path);
                } else {
                    let bytes = fs::read(&path).unwrap();
                    found.insert(path, bytes);
                }
            }
        }
        found
    }

    pub fn create_mailbox(&self, account: u8, new: NewMailbox<'_>) -> i64 {
        let set = MailboxSet {
            if_in_state: None,
            create: &[new],
            update: &[],
            destroy: &[],
            most: 256,
        };
        let done = self
            .handle(account)
            .set_mailboxes(&set, |done| done.created[0].ok());
        done.ok().unwrap().unwrap()
    }

    pub fn mailbox(&self, account: u8, role: Option<&str>, parent: Option<i64>) -> i64 {
        let new = NewMailbox {
            role,
            enc_name: b"name",
            parent,
            sort: 0,
        };
        self.create_mailbox(account, new)
    }

    /// One `Mailbox/set` of the store: these mailboxes get this place, and these go.
    pub fn change_mailboxes(&self, account: u8, sorts: &[(i64, i64)], destroy: &[i64]) {
        let update: Vec<_> = sorts
            .iter()
            .map(|&(mailbox, sort)| {
                let patch = MailboxPatch {
                    enc_name: None,
                    parent: Edit::Keep,
                    sort: Some(sort),
                };
                (mailbox, patch)
            })
            .collect();
        let set = MailboxSet {
            if_in_state: None,
            create: &[],
            update: &update,
            destroy,
            most: 256,
        };
        let done = self.handle(account).set_mailboxes(&set, |_| Some(()));
        assert_eq!(done, Ok(Some(())));
    }

    /// A message in the inbox, which is there.
    pub fn deliver(&self, account: u8, hour: u32) -> i64 {
        let fields = Fields {
            pkesk: b"pkesk",
            envelope: b"envelope",
            routing: b"routing",
            edge_sig: [0; 64],
            hour,
            bucket: 0,
            epoch: 1,
        };
        self.deliver_fields(account, &fields)
    }

    /// A message in the inbox with these stored bytes.
    pub fn deliver_fields(&self, account: u8, fields: &Fields<'_>) -> i64 {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        let delivery = Delivery {
            id: (NEXT.fetch_add(1, Ordering::Relaxed) as u128).to_le_bytes(),
            routing: fields.routing,
            pkesk: fields.pkesk,
            envelope: fields.envelope,
            edge_sig: fields.edge_sig,
            seal_epoch: fields.epoch,
            received_hour: fields.hour,
            size_bucket: fields.bucket,
            mailbox: Delivered::Inbox,
            body_length: 4,
            body: &mut &b"body"[..],
            budget: &mut Budget::new(16_777_216),
            now: SystemTime::now(),
        };
        let a = AccountUuid([account; 16]);
        // The push handles that a commit gives back are not this helper's to name (card T26c1).
        assert!(matches!(
            self.insert.insert(a, delivery),
            Inserted::Committed(_)
        ));
        // The id of a new message is the state that its creation raised.
        let listed = self
            .handle(account)
            .query(&Filter::default(), false, 0, 0, false);
        listed.ok().unwrap().state
    }

    pub fn patch(&self, account: u8, patches: &[(i64, EmailPatch<'_>)]) {
        let set = EmailSet {
            if_in_state: None,
            update: patches,
            destroy: &[],
        };
        let done = self
            .handle(account)
            .set_emails(&set, |done| Some(done.updated.iter().all(Result::is_ok)));
        assert_eq!(done, Ok(Some(true)));
    }

    pub fn hint(&self, account: u8, emails: &[i64], hint: [u8; 32]) {
        for some in emails.chunks(256) {
            let patches: Vec<_> = some
                .iter()
                .map(|&email| (email, patch(None, None, Edit::Set(hint))))
                .collect();
            self.patch(account, &patches);
        }
    }

    pub fn keyword(&self, account: u8, email: i64, keyword: &str, set: bool) {
        let patch = patch(Some((keyword, set)), None, Edit::Keep);
        self.patch(account, &[(email, patch)]);
    }

    /// The entries of the response to one request with these calls of this account.
    pub fn request(&self, account: u8, calls: &[String]) -> String {
        let calls = calls.join(",");
        let body = format!(r#"{{"using":["urn:x-inkfoldmail:crypto"],"methodCalls":[{calls}]}}"#);
        let account_id = id(account);
        let caller = Caller {
            account: &account_id,
            role: Role::Member,
            device: DeviceStanding::Registered,
        };
        let mut budget = budget();
        let request = read_request(body.as_bytes(), &mut budget, &["urn:x-inkfoldmail:crypto"]);
        let mut own = Own {
            vault: self,
            account,
        };
        let response = run_request(caller, request.ok().unwrap(), &mut own).unwrap();
        let written = String::from_utf8(response.finish(&FixedBytes([0; 32])).unwrap()).unwrap();
        let entries = written.strip_prefix(r#"{"methodResponses":["#).unwrap();
        entries
            .rsplit_once(r#"],"sessionState":"#)
            .unwrap()
            .0
            .to_owned()
    }

    /// The one entry of the response to one call. `more` stands behind the account, with its comma.
    pub fn call(&self, account: u8, method: &str, more: &str) -> String {
        let account_id = id(account);
        let call = format!(r#"["{method}",{{"accountId":"{account_id}"{more}}},"c0"]"#);
        self.request(account, &[call])
    }

    /// The arguments of the answer to one call that did not fail.
    pub fn answer(&self, account: u8, method: &str, more: &str) -> String {
        let entry = self.call(account, method, more);
        let head = format!(r#"["{method}","#);
        let entry = entry
            .strip_prefix(&head)
            .unwrap_or_else(|| panic!("{entry}"));
        entry.strip_suffix(r#","c0"]"#).unwrap().to_owned()
    }
}

pub fn patch(
    keyword: Option<(&str, bool)>,
    mailbox: Option<(i64, bool)>,
    thread_hint: Edit<[u8; 32]>,
) -> EmailPatch<'_> {
    EmailPatch {
        keywords: keyword.into_iter().collect(),
        mailboxes: mailbox.into_iter().collect(),
        thread_hint,
    }
}

/// The method table of the product on the real store, as `vault-core` joins them.
struct Own<'a> {
    vault: &'a Vault,
    account: u8,
}

impl Handlers for Own<'_> {
    fn handle(
        &mut self,
        call: AllowedCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        let row = HANDLERS.iter().find(|row| row.0 == call.method());
        let ready = row.ok_or(MethodErrorType::UnknownMethod)?.1(arguments)?;
        let a = AccountUuid([self.account; 16]);
        let auth = AuthContext::made_by_vault_core(a);
        ready(&self.vault.store.account(a, &auth).map_err(store_failed)?)
    }
}

/// The budget with which a test reads an answer.
pub fn budget() -> inkfold_wire::Budget {
    inkfold_wire::Budget {
        bytes: 1_048_576,
        items: 65_536,
        depth: 16,
    }
}
