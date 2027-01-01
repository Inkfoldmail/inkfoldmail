//! The doors to an account (INV-11), on real files and on both sources.

use std::collections::BTreeSet;
use std::sync::atomic::AtomicU8;

use super::super::super::outbound::{Begin, OutboundState, Settle};
use super::super::super::read::{Change, Usage};
use super::sweep::everything;
use super::*;
use crate::{
    AccountHandle, AuthContext, CreateAccount, Edit, FirstKeys, InsertDelivery, Joined, KeysPatch,
    MessageStore, NewDevice, NewSubmission, OutboundQueue, PushHandle, SetQuotaLimit,
    SubmissionRefused, SubmissionSet, SweepAccount,
};

/// An administrator's own account. To the store it is one like the others.
const ADMIN: AccountUuid = AccountUuid([0xad; 16]);
const NOBODY: AccountUuid = AccountUuid([0xee; 16]);
const EVERYBODY: [AccountUuid; 3] = [ALICE, BOB, ADMIN];

/// The calls without a user, and the store that they share.
struct Doors {
    store: Arc<AccountStore>,
    insert: InsertDelivery,
    create: CreateAccount,
    sweep: SweepAccount,
    limit: SetQuotaLimit,
    queue: OutboundQueue,
}

impl Doors {
    /// Names the blob of a delivery after its id, so two accounts have the same names.
    fn new(store: AccountStore, next: &Arc<AtomicU8>) -> Self {
        let store = Arc::new(store);
        let next = Arc::clone(next);
        let random = move || Some([next.load(Ordering::Relaxed); 16]);
        Self {
            insert: InsertDelivery::made_by_vault_core(Arc::clone(&store), random),
            create: CreateAccount::made_by_vault_core(Arc::clone(&store)),
            sweep: SweepAccount::made_by_vault_core(Arc::clone(&store)),
            limit: SetQuotaLimit::made_by_vault_core(Arc::clone(&store)),
            queue: OutboundQueue::made_by_vault_core(Arc::clone(&store)),
            store,
        }
    }

    fn own(&self, a: AccountUuid) -> AccountHandle {
        let auth = AuthContext::made_by_vault_core(a);
        self.store.account(a, &auth).ok().unwrap()
    }
}

fn directory(data: &Data, a: AccountUuid) -> PathBuf {
    database_path(&data.0, a).parent().unwrap().to_owned()
}

/// The body of a delivery to an account, of another length in each.
fn body(to: AccountUuid, id: u8) -> Vec<u8> {
    let place = EVERYBODY.iter().position(|a| *a == to).unwrap();
    [to.0[0], id].repeat(1 + place)
}

fn deliver(doors: &Doors, next: &AtomicU8, to: AccountUuid, id: u8) -> Inserted {
    next.store(id, Ordering::Relaxed);
    let body = body(to, id);
    let mail = Mail {
        to,
        ..mail(id, &body)
    };
    insert(doors, &mail, &body)
}

fn insert(doors: &Doors, mail: &Mail, mut body: &[u8]) -> Inserted {
    let mut budget = Budget::new(mail.budget);
    let delivery = mail.delivery(&mut body, &mut budget);
    doors.insert.insert(mail.to, delivery)
}

/// The three accounts, each with an inbox and with message 1, whose blob has the same name in all.
fn three(source: usize) -> (Data, Doors, Arc<AtomicU8>) {
    let data = Data::new();
    let next = Arc::default();
    let doors = Doors::new(data.on(source), &next);
    for a in EVERYBODY {
        fs::create_dir_all(directory(&data, a)).unwrap();
        assert_eq!(doors.create.create(a, 1_000), Created::Made);
        let inbox = doors.own(a).add_mailbox(Role::Inbox, &a.0);
        assert_eq!(inbox, Ok(1));
        assert_eq!(
            deliver(&doors, &next, a, 1),
            Inserted::Committed(PushHandles::default())
        );
    }
    (data, doors, next)
}

/// Two submissions with the same ids in each account, and in each with its own bytes and key: [`WAITS`] is
/// `queued` and [`GOES`] is `sending`.
const WAITS: u8 = 0x33;
const GOES: u8 = 0x34;

/// The bytes of a submission: of another length in each account.
fn sealed(a: AccountUuid, n: u8) -> Vec<u8> {
    let place = EVERYBODY.iter().position(|one| *one == a).unwrap();
    [a.0[0], n].repeat(1 + place)
}

fn submit(doors: &Doors) {
    for a in EVERYBODY {
        let handle = doors.own(a);
        for n in [WAITS, GOES] {
            let (body, mut budget) = (sealed(a, n), Budget::new(9));
            let added = handle.add_upload(BlobId([n; 16]), &mut &body[..], &mut budget, i64::MAX);
            assert_eq!(added, Ok(i64::try_from(body.len()).unwrap()));
            let new = NewSubmission {
                key_id: [a.0[0]; 32],
                ..super::submission::new(n)
            };
            let set = SubmissionSet {
                create: &[new],
                cancel: &[],
                now: SystemTime::now(),
            };
            let made = handle.set_submissions(&set, |done| Some(done.created[0]));
            assert_eq!(made, Ok(Some(Ok("queued"))));
        }
        let step = Begin::Sending { edge_store: 1 };
        let begun = doors.queue.begin(a, [GOES; 16], step, SystemTime::now());
        assert_eq!(begun, Ok(true));
    }
}

fn read(handle: &AccountHandle, id: i64) -> Result<Vec<u8>, StoreError> {
    let mut bytes = Vec::new();
    handle.body(id)?.read_to_end(&mut bytes).unwrap();
    Ok(bytes)
}

type Method = fn(&AccountHandle) -> Vec<i64>;

/// Every method of the handle, with what it says of the account that is asked, as numbers.
const METHODS: [(&str, Method); 29] = [
    ("changes", |handle| {
        let changes = handle
            .changes(ItemType::EncryptedEmail, 0, most(9))
            .ok()
            .unwrap();
        let ids = changes.rows.iter().map(|row| row.item_id);
        ids.chain([changes.last_change]).collect()
    }),
    ("message", |handle| {
        let message = handle.message(1).ok().unwrap();
        assert_eq!(handle.message(2).err(), Some(StoreError::NoSuchMessage));
        vec![message.size_bytes]
    }),
    ("body", |handle| {
        assert_eq!(read(handle, 2), Err(StoreError::NoSuchMessage));
        read(handle, 1)
            .unwrap()
            .into_iter()
            .map(i64::from)
            .collect()
    }),
    ("blob", |handle| {
        let unknown = handle.blob(BlobId([9; 16])).err();
        assert_eq!(unknown, Some(StoreError::NoSuchBlob));
        // Message 1 has this blob in every account.
        let (length, mut body) = handle.blob(BlobId([1; 16])).ok().unwrap();
        let mut bytes = Vec::new();
        body.read_to_end(&mut bytes).unwrap();
        assert_eq!(length, bytes.len() as u64);
        bytes.into_iter().map(i64::from).collect()
    }),
    ("usage", |handle| {
        let Usage { used, limit } = handle.usage().ok().unwrap();
        vec![used, limit]
    }),
    ("add_mailbox", |handle| {
        vec![handle.add_mailbox(Role::Junk, b"x").unwrap()]
    }),
    ("mailboxes", |handle| {
        let Mailboxes { state, list } = handle.mailboxes().ok().unwrap();
        // The name of the inbox is the account's id.
        let name = list[0].enc_name.iter().map(|byte| i64::from(*byte));
        let ids = list.iter().map(|mailbox| mailbox.id);
        [state].into_iter().chain(ids).chain(name).collect()
    }),
    ("set_mailboxes", |handle| {
        let set = MailboxSet {
            create: &[mailbox::named(b"x")],
            ..NOTHING
        };
        let id = handle.set_mailboxes(&set, |done| done.created[0].ok());
        vec![id.unwrap().unwrap()]
    }),
    ("emails", |handle| {
        let found = handle.emails(&[1, 2].into(), true, true, 99);
        let Emails { state, list } = found.ok().unwrap();
        let ids = list.iter().map(|email| email.id);
        [state].into_iter().chain(ids).collect()
    }),
    ("query", |handle| {
        let found = handle.query(&Filter::default(), false, 0, 9, true);
        let found = found.ok().unwrap();
        let numbers = [found.state, found.total.unwrap()];
        numbers.into_iter().chain(found.ids).collect()
    }),
    ("set_emails", |handle| {
        let patch = EmailPatch {
            keywords: [("$seen", true)].into(),
            mailboxes: [(2, true)].into(),
            thread_hint: Edit::Set([7; 32]),
        };
        let set = EmailSet {
            if_in_state: None,
            update: &[(1, patch)],
            destroy: &[2],
        };
        let done = handle.set_emails(&set, |done| Some(vec![done.old_state, done.new_state]));
        done.unwrap().unwrap()
    }),
    ("threads", |handle| {
        let mut found = handle.threads(&[[7; 32]].into(), most(9)).ok().unwrap();
        found.remove(0).emails
    }),
    // The next three have the same ids in every account.
    ("add_upload", |handle| {
        let mut budget = Budget::new(9);
        let blob = BlobId([3; 16]);
        let added = handle.add_upload(blob, &mut &b"up"[..], &mut budget, i64::MAX);
        vec![added.unwrap(), handle.usage().ok().unwrap().used]
    }),
    ("set_submissions", |handle| {
        let new = super::submission::new(3);
        let set = SubmissionSet {
            create: &[new],
            cancel: &[[8; 16]],
            now: SystemTime::now(),
        };
        let done = handle.set_submissions(&set, |done| {
            assert_eq!(done.canceled, [Err(SubmissionRefused::NotFound)]);
            Some(done.created[0])
        });
        assert_eq!(done, Ok(Some(Ok("queued"))));
        vec![handle.usage().ok().unwrap().used]
    }),
    ("submissions", |handle| {
        let found = handle.submissions(&[[3; 16], [8; 16]]).ok().unwrap();
        found.iter().map(|row| row.id[0].into()).collect()
    }),
    ("open_submissions", |handle| {
        let found = handle.open_submissions(most(9)).ok().unwrap();
        found.iter().map(|row| row.id[0].into()).collect()
    }),
    // The next eight have the same ids in every account, and in each a list of its own length.
    ("enrol", |handle| {
        let list = own_list(handle);
        let first = FirstKeys {
            signed_device_list: &list,
            ..keys::FIRST
        };
        assert_eq!(handle.enrol(&first, SystemTime::now()), Ok(Joined::Done));
        vec![]
    }),
    ("add_device", |handle| {
        let list = own_list(handle);
        let check = |_: &[u8]| -> bool { panic!("the list is the stored one") };
        let joined = handle.add_device(&keys::SECOND, &list, SystemTime::now(), check);
        assert_eq!(joined, Ok(Joined::Done));
        vec![]
    }),
    ("keys", |handle| {
        let list = handle.keys().ok().unwrap().signed_device_list;
        assert!(list == own_list(handle));
        vec![]
    }),
    ("set_keys", |handle| {
        let patch = KeysPatch {
            key_bundle: Some(b"bundle"),
            ..KeysPatch::default()
        };
        let list = own_list(handle);
        let done = handle.set_keys(&patch, |now| {
            (now.keys.signed_device_list == list).then_some(now.has_inbox_and_junk)
        });
        assert_eq!(done, Ok(Some(true)));
        vec![]
    }),
    ("rename_device", |handle| {
        assert_eq!(
            handle.rename_device([2; 16], Some(&own_list(handle))),
            Ok(())
        );
        vec![]
    }),
    ("rename_devices", |handle| {
        let name = own_list(handle);
        let patches = [([2; 16], Edit::Set(name.as_slice())), ([9; 16], Edit::Keep)].into();
        let done = handle.rename_devices(&patches, |outcomes| {
            assert_eq!(outcomes, [Ok(()), Err(StoreError::NoSuchDevice)]);
            Some(())
        });
        assert_eq!(done, Ok(Some(())));
        vec![]
    }),
    ("devices", |handle| {
        let found = handle.devices().ok().unwrap();
        assert_eq!(found[1].name_enc, Some(own_list(handle)));
        found.iter().map(|device| device.id[0].into()).collect()
    }),
    ("set_alias_labels", |handle| {
        let list = own_list(handle);
        let labels = [([1; 32], Some(&list[..])), ([9; 32], None)].into();
        assert_eq!(handle.set_alias_labels(&labels, || Some(())), Ok(Some(())));
        vec![]
    }),
    ("alias_labels", |handle| {
        let found = handle.alias_labels().ok().unwrap();
        assert!(found[0].enc_label == own_list(handle));
        found.iter().map(|label| label.id[0].into()).collect()
    }),
    ("set_push_handle", |handle| {
        let own = PushHandle::new(&own_handle(handle));
        let set = handle.set_push_handle([9; 16], &own, 1, &[[9; 16]]);
        assert_eq!(set, Ok(()));
        vec![]
    }),
    ("push_handle", |handle| {
        let found = handle.push_handle([9; 16]).ok().flatten().unwrap();
        assert_eq!(*found.bytes(), own_handle(handle));
        found.bytes().iter().copied().map(i64::from).collect()
    }),
    ("delete_push_handle", |handle| {
        assert_eq!(handle.delete_push_handle([9; 16]), Ok(()));
        assert!(handle.push_handle([9; 16]).ok().unwrap().is_none());
        vec![]
    }),
    ("change_push_handle", |handle| {
        let device = [9; 16];
        let own = PushHandle::new(&own_handle(handle));
        let done = handle.change_push_handle(device, Some((&own, 1)), true, &[device], |done| {
            Some(i64::from(done.destroyed))
        });
        assert!(handle.push_handle(device).unwrap().is_none());
        vec![done.unwrap().unwrap()]
    }),
];

/// The account's id, which is the name of its inbox.
fn own_list(handle: &AccountHandle) -> Vec<u8> {
    handle.mailboxes().ok().unwrap().list.remove(0).enc_name
}

/// The account's id, twice.
fn own_handle(handle: &AccountHandle) -> [u8; 32] {
    let own = own_list(handle);
    std::array::from_fn(|at| own[at % own.len()])
}

/// Counts the connections that are asked for.
struct Counted(OneAtATime, Arc<AtomicUsize>);

impl Databases for Counted {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.writer(a)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.reader(a)
    }
}

#[test]
fn inv_11_every_method_with_own_other_and_admin_auth() {
    on_both(|_, source| {
        let (data, doors, _) = three(source);
        for (place, a) in EVERYBODY.into_iter().enumerate() {
            let size = i64::try_from(SMALL + 2 * (1 + place)).unwrap();
            let handle = doors.own(a);
            for (name, method) in METHODS {
                let others = || {
                    let others = EVERYBODY.into_iter().filter(|other| *other != a);
                    others.map(|b| everything(&data, b)).collect::<Vec<_>>()
                };
                let before = others();
                let expected = match name {
                    "changes" | "emails" => vec![1, 1],
                    "message" => vec![size],
                    "body" | "blob" => body(a, 1).into_iter().map(i64::from).collect(),
                    "usage" => vec![size, 1_000],
                    "mailboxes" => [2, 1, 2].into_iter().chain(a.0.map(i64::from)).collect(),
                    "query" => vec![1, 1, 1],
                    "set_emails" | "devices" => vec![1, 2],
                    "threads" | "alias_labels" | "change_push_handle" => vec![1],
                    "add_upload" => vec![2, size + 2],
                    "set_submissions" => vec![size + 2],
                    "set_mailboxes" | "submissions" | "open_submissions" => vec![3],
                    "enrol" | "add_device" | "keys" | "set_keys" | "rename_device"
                    | "rename_devices" | "set_alias_labels" | "set_push_handle"
                    | "delete_push_handle" => vec![],
                    "push_handle" => a.0.iter().chain(&a.0).copied().map(i64::from).collect(),
                    _ => vec![2],
                };
                assert_eq!(method(&handle), expected, "{name}");
                assert!(before == others(), "{name} changed another account");
            }
        }

        // Another account is refused before anything is opened, and one that does not exist the same way.
        let asked = Arc::new(AtomicUsize::new(0));
        let real = OneAtATime {
            data: data.0.clone(),
        };
        let store = Arc::new(data.store(Counted(real, Arc::clone(&asked))));
        for who in EVERYBODY {
            let auth = AuthContext::made_by_vault_core(who);
            assert_eq!(format!("{auth:?}"), "AuthContext");
            for id in [ALICE, BOB, ADMIN, NOBODY] {
                if id != who {
                    let refused = store.account(id, &auth).err();
                    assert_eq!(refused, Some(StoreError::NotYourAccount));
                }
            }
        }
        assert_eq!(asked.load(Ordering::Relaxed), 0);
        let auth = AuthContext::made_by_vault_core(NOBODY);
        let own = store.account(NOBODY, &auth).err();
        assert_eq!(own, Some(StoreError::NoSuchAccount));
    });
}

/// The public functions that are no way to an account's data, by file.
const HARMLESS: [&str; 19] = [
    "budget new",
    "budget remaining",
    "database new", // of a lease
    "database new", // of the store
    // What a source of connections has to have. Nobody outside can run SQL on what it gives.
    "database reader",
    "database writer",
    // The makers, which `cargo xtask check-layers` guards.
    "doors made_by_vault_core",
    "doors made_by_vault_core",
    "doors made_by_vault_core",
    "doors made_by_vault_core",
    "doors made_by_vault_core",
    "doors made_by_vault_core",
    // Two of a type that is private to the crate.
    "names blob",
    "names database_path",
    "names new",
    // What is in the hand of one who has a handle already, and the sink, which only takes them.
    "push bytes",
    "push committed",
    "push new",
    "push open",
];

/// The name without `.rs`, and the text, of each source file that is not a test's.
fn product_files() -> Vec<(String, String)> {
    let mut files = Vec::new();
    let mut open = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(path) = open.pop() {
        let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
        if path.is_dir() {
            if name != "tests" {
                open.extend(
                    fs::read_dir(path)
                        .unwrap()
                        .map(|entry| entry.unwrap().path()),
                );
            }
        } else if !["tests", "sources", "model", "files"].contains(&name.as_str()) {
            files.push((name, fs::read_to_string(path).unwrap()));
        }
    }
    files
}

/// Whoever could make one of these two reaches any account. `check-layers` does not seal them, because
/// functions have to name them, and no gate runs the examples that must not compile. This reads text, not Rust.
#[test]
fn inv_11_nobody_else_makes_a_context_or_a_handle() {
    let types = ["AuthContext", "AccountHandle"];
    let mut impls = Vec::new();
    for (name, text) in product_files() {
        let lines = text.lines().map(|line| line.split("//").next().unwrap());
        let code: Vec<_> = lines.collect();
        for (at, line) in code.iter().enumerate() {
            if line.trim_start().starts_with("impl") {
                let rest = code[at..].join(" ");
                let head = rest.split('{').next().unwrap();
                if types.iter().any(|name| head.contains(name)) {
                    impls.push(head.split_whitespace().collect::<Vec<_>>().join(" "));
                }
            }
        }
        if name == "doors" {
            let code = code.join(" ");
            assert!(!code.contains("derive"), "a derive in doors.rs");
            for name in types {
                let (_, after) = code.split_once(&format!("pub struct {name} {{")).unwrap();
                let fields = after.split('}').next().unwrap();
                assert!(!fields.contains("pub"), "a field of {name} is public");
            }
        }
    }
    impls.sort();
    let expected = [
        "impl AccountHandle",
        "impl AuthContext",
        "impl fmt::Debug for AuthContext",
    ];
    assert_eq!(impls, expected);
}

/// The database file is checked by its path, and the bodies lie beside it.
#[test]
fn inv_11_a_link_to_the_blobs_of_another_account_is_refused() {
    on_both(|_, source| {
        let (data, doors, next) = three(source);
        let [alices, bobs] = [ALICE, BOB].map(|a| directory(&data, a).join("blobs"));
        fs::remove_dir_all(&alices).unwrap();
        std::os::unix::fs::symlink(bobs, alices).unwrap();
        let before = everything(&data, BOB);
        let refused = StoreError::Disk(ErrorKind::NotADirectory);
        assert_eq!(read(&doors.own(ALICE), 1), Err(refused));
        assert_eq!(deliver(&doors, &next, ALICE, 2), Inserted::Failed);
        assert_eq!(doors.sweep.sweep(ALICE, later()), Sweeping::Failed);
        assert!(before == everything(&data, BOB), "another account changed");
        assert_eq!(read(&doors.own(BOB), 1), Ok(body(BOB, 1)));
    });
}

/// A new public function fails here until it is in the matrix. This reads lines, not Rust: it does not see one
/// that a macro makes, nor the methods of a public trait of another crate.
#[test]
fn inv_11_every_public_call_is_in_the_matrix() {
    let mut found = Vec::new();
    for (name, text) in product_files() {
        let mut in_public_trait = false;
        for line in text.lines() {
            if line.starts_with(|first: char| first.is_alphabetic()) {
                in_public_trait = line.starts_with("pub trait ");
            }
            let line = line.trim_start();
            let Some((before, after)) = line.split_once("fn ") else {
                continue;
            };
            if before.starts_with("pub ") || (in_public_trait && before.is_empty()) {
                let function = after.split(['(', '<']).next().unwrap();
                found.push(format!("{name} {function}"));
            }
        }
    }
    found.sort();
    let calls: BTreeSet<_> = cases().iter().map(|case| case.call.0).collect();
    let methods = METHODS.iter().map(|(name, _)| *name);
    let matrix = methods.chain(calls).chain(["account"]);
    let mut expected: Vec<_> = matrix.map(|name| format!("doors {name}")).collect();
    expected.extend(HARMLESS.map(str::to_owned));
    expected.sort();
    assert_eq!(found, expected);
}

/// The calls without a user for Alice's account, and what each says.
type FourCall = (&'static str, fn(&Doors, &AtomicU8) -> &'static str);

const INSERT: FourCall = ("insert", |doors, next| {
    name_of_insert(deliver(doors, next, ALICE, 2))
});
const REPEAT: FourCall = ("insert", |doors, next| {
    name_of_insert(deliver(doors, next, ALICE, 1))
});
const LARGE: FourCall = ("insert", |doors, _| {
    let budget = SMALL;
    let mail = Mail {
        budget,
        ..mail(2, b"body")
    };
    name_of_insert(insert(doors, &mail, b"body"))
});
const SHORT: FourCall = ("insert", |doors, _| {
    name_of_insert(insert(doors, &mail(2, b"body"), b"bod"))
});
const CREATE: FourCall = ("create", |doors, _| {
    name_of_create(doors.create.create(ALICE, 500))
});
const NEGATIVE_CREATE: FourCall = ("create", |doors, _| {
    name_of_create(doors.create.create(ALICE, -1))
});
const SWEEP: FourCall = ("sweep", |doors, _| {
    name_of_sweep(doors.sweep.sweep(ALICE, later()))
});
const SET: FourCall = ("set", |doors, _| name_of_set(doors.limit.set(ALICE, 500)));
const LOW: FourCall = ("set", |doors, _| name_of_set(doors.limit.set(ALICE, 1)));
const NEGATIVE: FourCall = ("set", |doors, _| name_of_set(doors.limit.set(ALICE, -1)));

const DUE: FourCall = ("due", |doors, _| match doors.queue.due(ALICE) {
    Ok(rows) => {
        // Alice's two, by id, with her sizes and keys.
        let found: Vec<_> = rows
            .iter()
            .map(|row| (row.id, row.size, row.key_id))
            .collect();
        let size = 2;
        let own = [WAITS, GOES].map(|n| ([n; 16], size, [ALICE.0[0]; 32]));
        assert_eq!(found, own);
        assert!(rows[1].state == OutboundState::Sending);
        "Ok"
    }
    Err(why) => name_of_error(why),
});
const BEGIN: FourCall = ("begin", |doors, _| {
    let step = Begin::KeyExpired;
    name_of_written(
        doors
            .queue
            .begin(ALICE, [WAITS; 16], step, SystemTime::now()),
    )
});
const READ: FourCall = ("read", |doors, _| {
    match doors.queue.read(ALICE, [GOES; 16]) {
        Ok(mut reader) => {
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, sealed(ALICE, GOES));
            "Ok"
        }
        Err(why) => name_of_error(why),
    }
});
const UNREAD: FourCall = ("read", |doors, _| {
    match doors.queue.read(ALICE, [WAITS; 16]) {
        Ok(_) => "Ok",
        Err(why) => name_of_error(why),
    }
});
const SETTLE: FourCall = ("settle", |doors, _| {
    let now = SystemTime::now();
    let written = doors.queue.settle(ALICE, [GOES; 16], now, |row| {
        assert_eq!(row.unwrap().key_id, [ALICE.0[0]; 32]);
        Some(Settle::Delivered)
    });
    name_of_written(written)
});

fn name_of_written(result: Result<bool, StoreError>) -> &'static str {
    match result {
        Ok(written) => {
            assert!(written);
            "Ok"
        }
        Err(why) => name_of_error(why),
    }
}

fn name_of_error(error: StoreError) -> &'static str {
    match error {
        StoreError::OverBudget => "OverBudget",
        StoreError::OverQuota => "OverQuota",
        StoreError::NoSpace => "NoSpace",
        StoreError::NoSuchAccount => "NoSuchAccount",
        StoreError::NoSuchBlob => "NoSuchBlob",
        StoreError::BlobExists => "BlobExists",
        StoreError::Reader(_kind) => "Reader",
        StoreError::Disk(_kind) => "Disk",
        StoreError::RelativePath => "RelativePath",
        StoreError::SecondStore => "SecondStore",
        StoreError::NotYourAccount => "NotYourAccount",
        StoreError::NoSuchMessage => "NoSuchMessage",
        StoreError::CannotCalculateChanges => "CannotCalculateChanges",
        StoreError::StateMismatch => "StateMismatch",
        StoreError::CommitFailed => "CommitFailed",
        StoreError::TooLarge => "TooLarge",
        StoreError::TooManyKeys => "TooManyKeys",
        StoreError::KeywordLength => "KeywordLength",
        StoreError::NameLength => "NameLength",
        StoreError::LabelLength => "LabelLength",
        StoreError::KeyLength => "KeyLength",
        StoreError::NotEnrolled => "NotEnrolled",
        StoreError::NoSuchDevice => "NoSuchDevice",
        StoreError::MailboxExists => "MailboxExists",
        StoreError::Busy => "Busy",
        StoreError::NoConnection => "NoConnection",
        StoreError::WrongDatabase => "WrongDatabase",
        StoreError::Setting(_name) => "Setting",
        StoreError::TemporaryObjects => "TemporaryObjects",
        StoreError::NotMigrated => "NotMigrated",
        StoreError::DatabaseNewer => "DatabaseNewer",
        StoreError::DatabaseInUse => "DatabaseInUse",
        StoreError::Database(_code) => "Database",
    }
}

// `inv_11_no_result_carries_data`: these take every result apart, without `..` and `_`. A new variant, or a field
// in one, does not compile, and whoever adds it has to think of INV-11 here.
fn name_of_insert(result: Inserted) -> &'static str {
    match result {
        Inserted::Committed(handles) => {
            drop(handles);
            "Committed"
        }
        Inserted::StoredAlready => "StoredAlready",
        Inserted::NoSpace => "NoSpace",
        Inserted::NotMigrated => "NotMigrated",
        Inserted::OverQuota => "OverQuota",
        Inserted::NoMailbox => "NoMailbox",
        Inserted::NoSuchAccount => "NoSuchAccount",
        Inserted::Busy => "Busy",
        Inserted::OverBudget => "OverBudget",
        Inserted::BodyFailed => "BodyFailed",
        Inserted::BlobGone => "BlobGone",
        Inserted::CommitFailed => "CommitFailed",
        Inserted::Failed => "Failed",
    }
}

fn name_of_create(result: Created) -> &'static str {
    match result {
        Created::Made => "Made",
        Created::ExistsAlready => "ExistsAlready",
        Created::NoSuchAccount => "NoSuchAccount",
        Created::NoSpace => "NoSpace",
        Created::Failed => "Failed",
    }
}

fn name_of_sweep(result: Sweeping) -> &'static str {
    match result {
        Sweeping::Done { deleted, strange } => {
            // Two counts, of Alice's files only: Bob has a leftover too.
            let counts: [u64; 2] = [deleted, strange];
            assert_eq!(counts, [1, 0]);
            "Done"
        }
        Sweeping::Damaged {
            deleted,
            strange,
            lost,
            wrong_charge,
        } => {
            // Three counts and a yes or no, of Alice's account only.
            let counts: [u64; 3] = [deleted, strange, lost];
            assert_eq!((counts, wrong_charge), ([1, 0, 0], true));
            "Damaged"
        }
        Sweeping::NotMigrated => "NotMigrated",
        Sweeping::NoSuchAccount => "NoSuchAccount",
        Sweeping::Busy => "Busy",
        Sweeping::Failed => "Failed",
    }
}

fn name_of_set(result: LimitSet) -> &'static str {
    match result {
        LimitSet::Set => "Set",
        LimitSet::BelowUse => "BelowUse",
        LimitSet::NotMigrated => "NotMigrated",
        LimitSet::NoSuchAccount => "NoSuchAccount",
        LimitSet::Busy => "Busy",
        LimitSet::NoSpace => "NoSpace",
        LimitSet::Failed => "Failed",
    }
}

/// What is done to Alice's account before the call.
#[derive(Clone, Copy)]
enum Before {
    Nothing,
    Sql(&'static str),
    NoFiles,
    NoDirectory,
    Fail(Step, StoreError),
    /// No files, and then this failure.
    NewAndFail(Step, StoreError),
}

struct Case {
    call: FourCall,
    before: Before,
    result: &'static str,
}

fn cases() -> Vec<Case> {
    use Before::{Fail, NewAndFail, NoDirectory, NoFiles, Nothing, Sql};
    let old = Sql("PRAGMA user_version=0");
    let full = StoreError::NoSpace;
    let cases = [
        (INSERT, Nothing, "Committed"),
        (REPEAT, Nothing, "StoredAlready"),
        (INSERT, Fail(Step::Commit, full), "NoSpace"),
        (INSERT, old, "NotMigrated"),
        (
            INSERT,
            Sql("UPDATE quota SET limit_bytes=used_bytes"),
            "OverQuota",
        ),
        (INSERT, Sql("UPDATE mailbox SET role=NULL"), "NoMailbox"),
        (INSERT, NoDirectory, "NoSuchAccount"),
        (INSERT, Fail(Step::Begin, StoreError::Busy), "Busy"),
        (LARGE, Nothing, "OverBudget"),
        (SHORT, Nothing, "BodyFailed"),
        (
            INSERT,
            Fail(Step::FindBlob, StoreError::NoSuchBlob),
            "BlobGone",
        ),
        (INSERT, Fail(Step::Commit, BROKEN), "CommitFailed"),
        (INSERT, Fail(Step::Email, BROKEN), "Failed"),
        (CREATE, NoFiles, "Made"),
        (CREATE, Nothing, "ExistsAlready"),
        (CREATE, NoDirectory, "NoSuchAccount"),
        (CREATE, NewAndFail(Step::MakeFile, full), "NoSpace"),
        (NEGATIVE_CREATE, NoFiles, "Failed"),
        (SWEEP, Nothing, "Done"),
        (SWEEP, Sql("UPDATE quota SET used_bytes=0"), "Damaged"),
        (SWEEP, old, "NotMigrated"),
        (SWEEP, NoDirectory, "NoSuchAccount"),
        (SWEEP, Fail(Step::Checkpoint, StoreError::Busy), "Busy"),
        (SWEEP, Fail(Step::DropBlob, BROKEN), "Failed"),
        (SET, Nothing, "Set"),
        (LOW, Nothing, "BelowUse"),
        (SET, old, "NotMigrated"),
        (SET, NoDirectory, "NoSuchAccount"),
        (SET, Fail(Step::Begin, StoreError::Busy), "Busy"),
        (SET, Fail(Step::Commit, full), "NoSpace"),
        (NEGATIVE, Nothing, "Failed"),
        (DUE, Nothing, "Ok"),
        (DUE, old, "NotMigrated"),
        (DUE, NoDirectory, "NoSuchAccount"),
        (BEGIN, Nothing, "Ok"),
        (BEGIN, Fail(Step::Begin, StoreError::Busy), "Busy"),
        (BEGIN, Fail(Step::Commit, BROKEN), "CommitFailed"),
        (BEGIN, Fail(Step::Charge, BROKEN), "Database"),
        (BEGIN, old, "NotMigrated"),
        (BEGIN, NoDirectory, "NoSuchAccount"),
        (READ, Nothing, "Ok"),
        (UNREAD, Nothing, "NoSuchBlob"),
        (READ, old, "NotMigrated"),
        (READ, NoDirectory, "NoSuchAccount"),
        (SETTLE, Nothing, "Ok"),
        (SETTLE, Fail(Step::Begin, StoreError::Busy), "Busy"),
        (SETTLE, Fail(Step::Commit, BROKEN), "CommitFailed"),
        (SETTLE, Fail(Step::Charge, BROKEN), "Database"),
        (SETTLE, old, "NotMigrated"),
        (SETTLE, NoDirectory, "NoSuchAccount"),
    ];
    let case = |(call, before, result)| Case {
        call,
        before,
        result,
    };
    cases.map(case).into()
}

#[test]
fn inv_11_each_call_for_a_leaves_b_byte_for_byte() {
    // Every result of every call is in the list.
    let results = |call: &str| {
        let cases = cases().into_iter().filter(|case| case.call.0 == call);
        cases.map(|case| case.result).collect::<BTreeSet<_>>().len()
    };
    let numbers = [
        "insert", "create", "sweep", "set", "due", "begin", "read", "settle",
    ]
    .map(results);
    assert_eq!(numbers, [13, 5, 6, 7, 3, 6, 4, 6]);

    on_both(|_, source| {
        for Case {
            call: (name, call),
            before,
            result,
        } in cases()
        {
            let (data, doors, next) = three(source);
            submit(&doors);
            drop(doors);
            // A leftover of the same name in both, which a sweep takes.
            for a in [ALICE, BOB] {
                let left = AccountPaths::new(&data.0, a).blob(BlobId([9; 16]));
                fs::create_dir_all(&left.second).unwrap();
                fs::write(left.file, b"left").unwrap();
            }
            let mut store = data.on(source);
            match before {
                Before::Nothing => {}
                Before::Sql(sql) => data.sql(sql),
                Before::NoDirectory | Before::NoFiles | Before::NewAndFail(..) => {
                    fs::remove_dir_all(directory(&data, ALICE)).unwrap();
                }
                Before::Fail(step, error) => drop(fail_at(&mut store, &[step], error)),
            }
            if matches!(before, Before::NoFiles | Before::NewAndFail(..)) {
                fs::create_dir(directory(&data, ALICE)).unwrap();
            }
            if let Before::NewAndFail(step, error) = before {
                fail_at(&mut store, &[step], error);
            }
            let doors = Doors::new(store, &next);
            let others = || [BOB, ADMIN].map(|a| everything(&data, a));
            let files = others();
            assert_eq!(call(&doors, &next), result, "{name}");
            assert!(
                files == others(),
                "{name}, {result}: another account changed"
            );
            assert_eq!(read(&doors.own(BOB), 1).unwrap(), body(BOB, 1));
        }
    });
}

proptest! {
    // Each case makes three accounts on both sources.
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// INV-11: "fuzzing with swapped ids".
    #[test]
    fn inv_11_swapped_ids_never_reach_another_account(
        calls in prop::collection::vec((0..8_u8, 0..3_usize, 0..3_usize, 1..6_u8), 1..32),
    ) {
        on_both(|_, source| {
            let (_data, doors, next) = three(source);
            submit(&doors);
            // Of each account: whether `WAITS` has its blob still, and whether `GOES` has.
            let mut kept = [[true; 2]; 3];
            // The delivery ids of each account, in the order of its messages.
            let mut stored = [vec![1], vec![1], vec![1]];
            for (call, target, who, id) in &calls {
                let a = EVERYBODY[*target];
                match call {
                    0 => drop(doors.sweep.sweep(a, later())),
                    1 => assert_eq!(doors.limit.set(a, 5_000), LimitSet::Set),
                    2 => assert_eq!(doors.create.create(a, 1), Created::ExistsAlready),
                    3 => {
                        let known = stored[*target].contains(id);
                        let expected = if known { Inserted::StoredAlready } else { Inserted::Committed(PushHandles::default()) };
                        assert_eq!(deliver(&doors, &next, a, *id), expected);
                        if !known {
                            stored[*target].push(*id);
                        }
                    }
                    4 => {
                        let rows = doors.queue.due(a).ok().unwrap();
                        let found: Vec<_> = rows.iter().map(|row| (row.id[0], row.size, row.key_id)).collect();
                        let size = |n: u8| i64::try_from(sealed(a, n).len()).unwrap();
                        let own = [WAITS, GOES].into_iter().zip(kept[*target]);
                        let own: Vec<_> = own.filter(|(_, kept)| *kept).map(|(n, _)| (n, size(n), [a.0[0]; 32])).collect();
                        assert_eq!(found, own);
                    }
                    5 => {
                        let step = Begin::KeyExpired;
                        let begun = doors.queue.begin(a, [WAITS; 16], step, SystemTime::now());
                        assert_eq!(begun, Ok(std::mem::take(&mut kept[*target][0])));
                    }
                    6 => {
                        let found = doors.queue.read(a, [GOES; 16]).map(|mut reader| {
                            let mut bytes = Vec::new();
                            reader.read_to_end(&mut bytes).unwrap();
                            bytes
                        });
                        let expected = kept[*target][1].then(|| sealed(a, GOES));
                        assert_eq!(found.ok(), expected);
                    }
                    _ => {
                        let now = SystemTime::now();
                        let settled = doors.queue.settle(a, [GOES; 16], now, |_| Some(Settle::Delivered));
                        assert_eq!(settled, Ok(std::mem::take(&mut kept[*target][1])));
                    }
                }
                let auth = AuthContext::made_by_vault_core(EVERYBODY[*who]);
                let handle = match doors.store.account(a, &auth) {
                    Ok(handle) => handle,
                    Err(error) => {
                        assert!(who != target && error == StoreError::NotYourAccount);
                        continue;
                    }
                };
                assert_eq!(who, target);
                let own = &stored[*target];
                for n in 1..8 {
                    let expected = own.get(n - 1).map(|id| body(a, *id));
                    let n = i64::try_from(n).unwrap();
                    assert_eq!(read(&handle, n).ok(), expected);
                    assert_eq!(handle.message(n).is_ok(), expected.is_some());
                }
                let changes = handle.changes(ItemType::EncryptedEmail, 0, most(9)).ok().unwrap();
                assert_eq!(changes.rows.len(), own.len());
                // The mail, and each submission that has its blob still: `sealed` has this many bytes.
                let waiting = kept[*target].iter().filter(|kept| **kept).count();
                let used = own.len() * (SMALL + 2 * (1 + target)) + waiting * 2 * (1 + target);
                assert_eq!(handle.usage().ok().unwrap().used, i64::try_from(used).unwrap());
            }
        });
    }
}

#[test]
fn a_message_is_read_as_it_was_stored() {
    on_both(|_, source| {
        let (data, doors, _) = three(source);
        let handle = doors.own(ALICE);
        let message = handle.message(1).ok().unwrap();
        assert_eq!(message.pkesk.as_deref(), Some(PKESK));
        assert_eq!(message.envelope, ENVELOPE);
        assert_eq!(message.routing, ROUTING);
        assert_eq!(message.edge_sig, [0xe5; 64]);
        assert_eq!((message.seal_epoch, message.received_hour), (7, 494_112));
        assert_eq!((message.size_bucket, message.size_bytes), (3, 74));
        assert_eq!(message.mailboxes, [1]);
        // The body is lost: that is no message without one.
        fs::remove_file(AccountPaths::new(&data.0, ALICE).blob(BlobId([1; 16])).file).unwrap();
        assert_eq!(read(&handle, 1), Err(StoreError::NoSuchBlob));
    });
}

#[test]
fn a_message_has_its_own_mailboxes() {
    on_both(|data, source| {
        let store = data.on(source);
        for (id, role) in [(1, Role::Inbox), (2, Role::Junk)] {
            let mail = Mail {
                role,
                ..mail(id, b"body")
            };
            assert_eq!(
                mail.send(&store, &mut &b"body"[..]),
                Inserted::Committed(PushHandles::default())
            );
            let message = store.message(ALICE, id.into()).ok().unwrap();
            assert_eq!(message.mailboxes, [i64::from(id)]);
        }
        assert_eq!(store.message(ALICE, 1).ok().unwrap().mailboxes, [1]);
    });
}

#[test]
fn a_mailbox_name_has_1_to_1024_bytes() {
    on_both(|_, source| {
        let data = Data::new();
        data.empty().stores()[0].make_tables(ALICE, LIMIT).unwrap();
        let store = data.on(source);
        for length in [0, 1_025] {
            let refused = store.add_mailbox(ALICE, Role::Inbox, &vec![7; length]);
            assert_eq!(refused, Err(StoreError::NameLength), "{length}");
        }
        assert_eq!(mailboxes(&data), "0");
        assert_eq!(store.add_mailbox(ALICE, Role::Inbox, &[7; 1_024]), Ok(1));
        assert_eq!(store.add_mailbox(ALICE, Role::Junk, &[7]), Ok(2));
    });
}

#[test]
fn changes_loses_nothing_at_any_page_size() {
    on_both(|data, source| {
        let store = data.on(source);
        for id in 1..8 {
            assert_eq!(
                send(&store, id, b"body"),
                Inserted::Committed(PushHandles::default())
            );
        }
        // Message 3 is changed, and then message 1 destroyed.
        data.sql(
            "INSERT INTO changelog VALUES(2,8,3,2),(2,9,1,3);
             UPDATE state SET last_change=9 WHERE type=2",
        );
        let row = |row: &Change| (row.change_id, row.item_id, row.op);
        let mut all: Vec<_> = (1..8).map(|n| (n, n, 1)).collect();
        all.extend([(8, 3, 2), (9, 1, 3)]);
        for max in (1..11).chain([usize::MAX]) {
            let (mut since, mut seen) = (0, Vec::new());
            while seen.len() < all.len() {
                let changes = store.changes(ALICE, ItemType::EncryptedEmail, since, most(max));
                let changes = changes.ok().unwrap();
                assert_eq!((changes.last_change, changes.min_retained), (9, 0));
                // One more than the page, while there is one.
                let left = all.len() - seen.len();
                assert_eq!(changes.rows.len(), left.min(max.saturating_add(1)));
                seen.extend(changes.rows.iter().take(max).map(row));
                since = seen.last().unwrap().0;
            }
            assert_eq!(seen, all, "{max}");
        }
        // The other type has a log of its own.
        let mailboxes = store
            .changes(ALICE, ItemType::Mailbox, 0, most(9))
            .ok()
            .unwrap();
        let rows: Vec<_> = mailboxes.rows.iter().map(row).collect();
        assert_eq!(
            (rows, mailboxes.last_change),
            (vec![(1, 1, 1), (2, 2, 1)], 2)
        );
    });
}

/// A delivery between the two reads would show a change that the state does not know.
#[test]
fn changes_and_state_are_read_together() {
    on_both(|data, source| {
        let mut store = data.on(source);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let other = data.on(source);
        // Settled now: it could not empty the log beside the reader below.
        drop(other.writer(ALICE).unwrap());
        meanwhile(&mut store, Step::Ask, move || {
            assert_eq!(
                send(&other, 2, b"body"),
                Inserted::Committed(PushHandles::default())
            );
        });
        for expected in [1, 2] {
            let changes = store.changes(ALICE, ItemType::EncryptedEmail, 0, most(9));
            let changes = changes.ok().unwrap();
            assert_eq!(changes.rows.len(), expected);
            assert_eq!(changes.last_change, i64::try_from(expected).unwrap());
        }
    });
}

#[test]
fn an_id_ahead_is_refused() {
    on_both(|data, source| {
        let store = data.on(source);
        for id in 1..4 {
            assert_eq!(
                send(&store, id, b"body"),
                Inserted::Committed(PushHandles::default())
            );
        }
        let rows = |since| {
            let changes = store.changes(ALICE, ItemType::EncryptedEmail, since, most(9));
            changes.map(|changes| changes.rows.len())
        };
        let refused = Err(StoreError::CannotCalculateChanges);
        assert_eq!([rows(0), rows(2), rows(3)], [Ok(3), Ok(1), Ok(0)]);
        assert_eq!([rows(4), rows(i64::MAX), rows(-1)], [refused; 3]);
        data.sql("UPDATE state SET min_retained=2 WHERE type=2");
        assert_eq!([rows(1), rows(2)], [refused, Ok(1)]);
    });
}

/// Everything about the mailboxes of Alice.
pub(super) fn mailboxes(data: &Data) -> String {
    let sql = "SELECT concat_ws(' ',
        (SELECT group_concat(concat_ws('|', id, role, hex(enc_name), parent_id, sort)) FROM mailbox),
        (SELECT group_concat(concat_ws('|', change_id, item_id, op)) FROM changelog WHERE type=1),
        (SELECT last_change FROM state WHERE type=1))";
    text(&data.connection(), sql)
}

#[test]
fn a_second_inbox_is_refused() {
    on_both(|_, source| {
        let data = Data::new();
        data.empty().stores()[0].make_tables(ALICE, LIMIT).unwrap();
        let store = data.on(source);
        let one = "1|junk|0A0B|0 1|1|1 1";
        let both = "1|junk|0A0B|0,2|inbox|78|0 1|1|1,2|2|1 2";
        for (role, name, answer, after) in [
            (Role::Junk, &[10, 11][..], Ok(1), one),
            (Role::Junk, &[1], Err(StoreError::MailboxExists), one),
            (Role::Inbox, b"x", Ok(2), both),
            (Role::Inbox, &[1], Err(StoreError::MailboxExists), both),
        ] {
            assert_eq!(store.add_mailbox(ALICE, role, name), answer);
            assert_eq!(mailboxes(&data), after);
            assert!(store.is_settled(ALICE));
        }
    });
}

#[test]
fn one_of_many_makes_the_inbox() {
    on_both(|_, source| {
        let data = Data::new();
        data.empty().stores()[0].make_tables(ALICE, LIMIT).unwrap();
        let store = data.on(source);
        drop(store.writer(ALICE).unwrap());
        let made = AtomicUsize::new(0);
        thread::scope(|scope| {
            for _ in 0..6 {
                scope.spawn(|| match store.add_mailbox(ALICE, Role::Inbox, b"x") {
                    Ok(1) => drop(made.fetch_add(1, Ordering::Relaxed)),
                    other => assert_eq!(other, Err(StoreError::MailboxExists)),
                });
            }
        });
        assert_eq!(made.into_inner(), 1);
        assert_eq!(mailboxes(&data), "1|inbox|78|0 1|1|1 1");
    });
}

#[test]
fn a_mailbox_that_fails_is_there_whole_or_not_at_all() {
    on_both(|_, source| {
        for step in [
            Step::Begin,
            Step::Begun,
            Step::State,
            Step::Log,
            Step::Commit,
            Step::Committed,
        ] {
            let data = Data::new();
            data.empty().stores()[0].make_tables(ALICE, LIMIT).unwrap();
            let mut store = data.on(source);
            fail_at(&mut store, &[step], BROKEN);
            assert_eq!(store.add_mailbox(ALICE, Role::Inbox, b"x"), Err(BROKEN));
            let sent = [Step::Commit, Step::Committed].contains(&step);
            assert_eq!(store.is_settled(ALICE), !sent, "{step:?}");
            let made = step == Step::Committed;
            let whole = "1|inbox|78|0 1|1|1 1";
            assert_eq!(mailboxes(&data), if made { whole } else { "0" }, "{step:?}");
            let again = store.add_mailbox(ALICE, Role::Inbox, b"x");
            let expected = if made {
                Err(StoreError::MailboxExists)
            } else {
                Ok(1)
            };
            assert_eq!(again, expected, "{step:?}");
            assert_eq!(mailboxes(&data), whole);
        }
    });
}

#[test]
fn inv_11_a_mailbox_of_another_account_is_not_there() {
    on_both(|_, source| {
        let (data, doors, _) = three(source);
        // Both have 1. Only Bob has 2 and 3.
        let bob = doors.own(BOB);
        assert_eq!(bob.add_mailbox(Role::Junk, b"x"), Ok(2));
        let create = &[mailbox::named(b"x")];
        let made = bob.set_mailboxes(&MailboxSet { create, ..NOTHING }, |_| Some(()));
        assert_eq!(made, Ok(Some(())));
        let before = everything(&data, BOB);
        let patch = |parent| MailboxPatch {
            enc_name: Some(b"y"),
            parent,
            sort: None,
        };
        let set = MailboxSet {
            create: &[NewMailbox {
                parent: Some(3),
                ..mailbox::named(b"x")
            }],
            update: &[(3, patch(Edit::Keep)), (1, patch(Edit::Set(3)))],
            destroy: &[3],
            ..NOTHING
        };
        let alice = doors.own(ALICE);
        let done = alice.set_mailboxes(&set, |done| {
            let [created, updated] = [done.created[0].err(), done.updated[0].err()];
            let ends = [done.updated[1].err(), done.destroyed[0].err()];
            Some(([created, updated], ends))
        });
        let not_there = Some(MailboxRefused::NotFound);
        let no_parent = Some(MailboxRefused::NoSuchParent);
        let expected = ([no_parent, not_there], [no_parent, not_there]);
        assert_eq!(done, Ok(Some(expected)));
        assert_eq!(alice.mailboxes().ok().unwrap().list.len(), 1);
        assert!(before == everything(&data, BOB), "another account changed");
    });
}

#[test]
fn inv_11_mail_of_another_account_is_not_there() {
    const BOBS: [u8; 32] = [0xb0; 32];
    on_both(|_, source| {
        let (data, doors, next) = three(source);
        // Both have message 1 and mailbox 1. Only Bob has message 2, mailbox 2, and a hint.
        let bob = doors.own(BOB);
        assert_eq!(bob.add_mailbox(Role::Junk, b"x"), Ok(2));
        assert_eq!(
            deliver(&doors, &next, BOB, 2),
            Inserted::Committed(PushHandles::default())
        );
        let to = |mailbox, thread_hint| EmailPatch {
            keywords: [("$seen", true)].into(),
            mailboxes: [(mailbox, true)].into(),
            thread_hint,
        };
        let set = |handle: &AccountHandle| {
            let update = [(2, to(1, Edit::Set(BOBS))), (1, to(2, Edit::Set(BOBS)))];
            let set = EmailSet {
                if_in_state: None,
                update: &update,
                destroy: &[2],
            };
            let copy =
                |done: &SetDone<EmailRefused>| Some((done.updated.clone(), done.destroyed.clone()));
            handle.set_emails(&set, copy).unwrap().unwrap()
        };
        let read = |handle: &AccountHandle| {
            let emails = handle.emails(&[1, 2].into(), true, true, 999).ok().unwrap();
            let junk = Filter {
                mailbox: Some(2),
                ..Filter::default()
            };
            let junk = handle.query(&junk, false, 0, 9, true).ok().unwrap();
            let threads = handle.threads(&[BOBS].into(), most(9)).ok().unwrap();
            (emails.list.len(), junk.total, junk.ids.len(), threads.len())
        };
        let (ok, not_found) = (Ok(()), Err(EmailRefused::NotFound));
        let will_destroy = Err(EmailRefused::WillDestroy);
        assert_eq!(set(&bob), (vec![will_destroy, ok], vec![ok]));
        assert_eq!(read(&bob), (1, Some(1), 1, 1));
        let before = everything(&data, BOB);
        let alice = doors.own(ALICE);
        let bad = Err(EmailRefused::BadMailboxes);
        assert_eq!(set(&alice), (vec![not_found, bad], vec![not_found]));
        assert_eq!(read(&alice), (1, Some(0), 0, 0));
        assert!(before == everything(&data, BOB), "another account changed");
    });
}

#[test]
fn inv_11_destroy_of_another_accounts_id_is_not_found() {
    on_both(|_, source| {
        let (data, doors, next) = three(source);
        // Both have message 1, with a blob of the same name. Only Bob has message 2.
        assert_eq!(
            deliver(&doors, &next, BOB, 2),
            Inserted::Committed(PushHandles::default())
        );
        let before = everything(&data, BOB);
        let alice = doors.own(ALICE);
        let set = EmailSet {
            if_in_state: None,
            update: &[],
            destroy: &[2, 1],
        };
        let done = alice.set_emails(&set, |done| Some(done.destroyed.clone()));
        let destroyed = vec![Err(EmailRefused::NotFound), Ok(())];
        assert_eq!(done, Ok(Some(destroyed)));
        assert_eq!(read(&alice, 1), Err(StoreError::NoSuchMessage));
        assert!(before == everything(&data, BOB), "another account changed");
        let bobs = read(&doors.own(BOB), 1);
        assert_eq!(bobs, Ok(body(BOB, 1)));
    });
}

#[test]
fn a_download_that_is_open_reads_to_its_end() {
    on_both(|_, source| {
        let (_data, doors, _) = three(source);
        let alice = doors.own(ALICE);
        let (length, mut download) = alice.blob(BlobId([1; 16])).ok().unwrap();
        let mut first = [0];
        download.read_exact(&mut first).unwrap();
        let set = EmailSet {
            if_in_state: None,
            update: &[],
            destroy: &[1],
        };
        let done = alice.set_emails(&set, |done| Some(done.destroyed.clone()));
        assert_eq!(done, Ok(Some(vec![Ok(())])));
        let gone = alice.blob(BlobId([1; 16])).err();
        assert_eq!(gone, Some(StoreError::NoSuchBlob));
        let mut bytes = first.to_vec();
        download.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, body(ALICE, 1));
        assert_eq!(length, bytes.len() as u64);
    });
}

#[test]
fn inv_11_keys_devices_and_labels_of_another_account_are_not_there() {
    on_both(|_, source| {
        let (data, doors, _) = three(source);
        let (alice, bob) = (doors.own(ALICE), doors.own(BOB));
        let now = SystemTime::now();
        assert_eq!(bob.enrol(&keys::FIRST, now), Ok(Joined::Done));
        let labels = [([1; 32], Some(&b"bobs"[..]))].into();
        assert_eq!(bob.set_alias_labels(&labels, || Some(())), Ok(Some(())));
        let before = everything(&data, BOB);

        let none = StoreError::NotEnrolled;
        assert_eq!(alice.keys().err(), Some(none));
        let patch = KeysPatch::default();
        assert_eq!(alice.set_keys(&patch, |_| Some(())), Err(none));
        let NewDevice { id, .. } = keys::FIRST.device;
        let list = keys::FIRST.signed_device_list;
        let added = alice.add_device(&keys::FIRST.device, list, now, |_| true);
        assert_eq!(added, Err(none));
        assert_eq!(alice.devices().ok().unwrap().len(), 0);
        let gone = Err(StoreError::NoSuchDevice);
        assert_eq!(alice.rename_device(id, Some(b"x")), gone);
        let names = [(id, Edit::Set(&b"x"[..]))].into();
        let outcome = alice.rename_devices(&names, |results| {
            assert_eq!(results, [Err(StoreError::NoSuchDevice)]);
            Some(())
        });
        assert_eq!(outcome, Ok(Some(())));
        assert_eq!(alice.alias_labels().ok().unwrap().len(), 0);
        let labels = [([1; 32], None)].into();
        assert_eq!(alice.set_alias_labels(&labels, || Some(())), Ok(Some(())));
        // The same device id with another key is another account's business.
        let first = FirstKeys {
            device: NewDevice {
                id,
                pubkey: [9; 32],
            },
            ..keys::FIRST
        };
        assert_eq!(alice.enrol(&first, now), Ok(Joined::Done));
        assert!(before == everything(&data, BOB), "another account changed");
    });
}
