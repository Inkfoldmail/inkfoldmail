//! The keys, the devices and the alias labels of a member, on real files and on both sources.

use std::collections::BTreeMap;

use super::super::super::keys::{FirstKeys, Joined, Keys, KeysNow, KeysPatch, NewDevice};
use super::doors::mailboxes;
use super::mailbox::at_step;
use super::*;
use Joined::{Different, Done, ListChanged};

const LIST: &[u8] = b"the first list";
const OPENPGP: &[u8] = &[4; 97];
pub(super) const FIRST: FirstKeys<'_> = FirstKeys {
    device: NewDevice {
        id: [1; 16],
        pubkey: [0x11; 32],
    },
    signed_device_list: LIST,
    wrapped_arks: &[3; 213],
    wrapped_openpgp: OPENPGP,
    wrapped_mek: &[5; 126],
    wrapped_thread_hmac: &[6; 132],
    wrapped_aik: &[7; 124],
    enrolment_binding: &[8; 244],
};
pub(super) const SECOND: NewDevice = NewDevice {
    id: [2; 16],
    pubkey: [0x22; 32],
};
const KEEP: KeysPatch<'_> = KeysPatch {
    key_bundle: None,
    signed_device_list: None,
    wrapped_openpgp: None,
};
const CHECK: StoreError = StoreError::Database(275); // SQLITE_CONSTRAINT_CHECK
const NOT_NULL: StoreError = StoreError::Database(1299); // SQLITE_CONSTRAINT_NOTNULL

/// Second `n` after 1970, and a bit.
fn at(n: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(n) + Duration::from_millis(999)
}

/// Every value of the three tables. `NULL` is told from an empty blob.
fn stored(data: &Data) -> String {
    let keyset = "SELECT group_concat(concat_ws('|', id, quote(key_bundle), quote(signed_device_list), quote(wrapped_arks),
        quote(wrapped_openpgp), quote(wrapped_mek), quote(wrapped_thread_hmac), quote(wrapped_aik),
        quote(enrolment_binding))) FROM keyset";
    let device = "SELECT group_concat(concat_ws('|', quote(id), quote(pubkey), quote(push_pub), quote(cert_der),
        quote(name_enc), quote(created)) ORDER BY id) FROM device";
    let label = "SELECT group_concat(concat_ws('|', quote(hmac_addr), quote(enc_label)) ORDER BY hmac_addr) FROM alias_meta";
    let sql = format!("SELECT concat_ws(' ; ', ({keyset}), ({device}), ({label}))");
    text(&data.connection(), &sql)
}

/// What no call here may touch.
fn untouched(data: &Data) -> String {
    let sql = "SELECT concat_ws('|', (SELECT count(*) FROM changelog), (SELECT sum(last_change) FROM state),
        (SELECT used_bytes FROM quota))";
    mailboxes(data) + &text(&data.connection(), sql)
}

/// The store on an account that is enrolled.
fn enrolled(data: &Data, source: usize) -> AccountStore {
    let store = data.on(source);
    assert_eq!(store.enrol(ALICE, &FIRST, at(5)), Ok(Done));
    store
}

fn keys(store: &AccountStore) -> Keys {
    store.keys(ALICE).ok().unwrap()
}

fn set(store: &AccountStore, patch: KeysPatch<'_>) {
    assert_eq!(store.set_keys(ALICE, &patch, |_| Some(7)), Ok(Some(7)));
}

/// A check that must not be asked.
fn unasked(_: &[u8]) -> bool {
    panic!("the check was asked");
}

fn label(store: &AccountStore, labels: &[([u8; 32], Option<&[u8]>)]) {
    let labels = labels.iter().copied().collect();
    let done = store.set_alias_labels(ALICE, &labels, || Some(7));
    assert_eq!(done, Ok(Some(7)));
}

fn labels(store: &AccountStore) -> Vec<([u8; 32], Vec<u8>)> {
    let found = store.alias_labels(ALICE).ok().unwrap();
    found.into_iter().map(|l| (l.id, l.enc_label)).collect()
}

fn assert_closed_columns_stand(keys: &Keys) {
    assert_eq!(keys.wrapped_arks, *FIRST.wrapped_arks);
    assert_eq!(keys.wrapped_mek, *FIRST.wrapped_mek);
    assert_eq!(keys.wrapped_thread_hmac, *FIRST.wrapped_thread_hmac);
    assert_eq!(keys.wrapped_aik, *FIRST.wrapped_aik);
    assert_eq!(keys.enrolment_binding, *FIRST.enrolment_binding);
}

#[test]
fn an_enrolment_stores_the_first_keys_and_the_first_device() {
    on_both(|data, source| {
        let store = data.on(source);
        let rest = untouched(data);
        assert_eq!(store.enrol(ALICE, &FIRST, at(5)), Ok(Done));
        let found = keys(&store);
        assert!(found.key_bundle.is_none());
        assert!(found.signed_device_list == LIST && found.wrapped_openpgp == OPENPGP);
        assert_closed_columns_stand(&found);
        let devices = store.devices(ALICE).ok().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!((devices[0].id, devices[0].pubkey), ([1; 16], [0x11; 32]));
        assert_eq!(devices[0].created, 5);
        assert!(devices[0].name_enc.is_none() && devices[0].cert_der.is_none());

        // The same again, later: `created` stays. Also after a KeyBundle was set.
        let before = stored(data);
        assert_eq!(store.enrol(ALICE, &FIRST, at(6)), Ok(Done));
        assert_eq!(stored(data), before);
        let key_bundle = Some(&b"bundle"[..]);
        set(&store, KeysPatch { key_bundle, ..KEEP });
        let before = stored(data);
        assert_eq!(store.enrol(ALICE, &FIRST, at(6)), Ok(Done));
        assert_eq!(stored(data), before);
        assert_eq!(untouched(data), rest);
    });
}

#[test]
fn another_enrolment_is_different_and_overwrites_nothing() {
    fn flipped<const N: usize>(bytes: &[u8; N]) -> [u8; N] {
        let mut bytes = *bytes;
        bytes[N - 1] ^= 1;
        bytes
    }
    on_both(|data, source| {
        let store = enrolled(data, source);
        let before = stored(data);
        let device = |id, pubkey| NewDevice { id, pubkey };
        let NewDevice { id, pubkey } = FIRST.device;
        for other in [
            FirstKeys {
                signed_device_list: b"the first lisT",
                ..FIRST
            },
            FirstKeys {
                wrapped_arks: &flipped(FIRST.wrapped_arks),
                ..FIRST
            },
            FirstKeys {
                wrapped_openpgp: &flipped(&[4; 97]),
                ..FIRST
            },
            FirstKeys {
                wrapped_mek: &flipped(FIRST.wrapped_mek),
                ..FIRST
            },
            FirstKeys {
                wrapped_thread_hmac: &flipped(FIRST.wrapped_thread_hmac),
                ..FIRST
            },
            FirstKeys {
                wrapped_aik: &flipped(FIRST.wrapped_aik),
                ..FIRST
            },
            FirstKeys {
                enrolment_binding: &flipped(FIRST.enrolment_binding),
                ..FIRST
            },
            FirstKeys {
                device: device(flipped(&id), pubkey),
                ..FIRST
            },
            FirstKeys {
                device: device(id, flipped(&pubkey)),
                ..FIRST
            },
        ] {
            assert_eq!(store.enrol(ALICE, &other, at(6)), Ok(Different));
            assert_eq!(stored(data), before);
            assert!(store.is_settled(ALICE));
        }
        // Half of an enrolment is none, and it is not completed.
        for sql in ["DELETE FROM device", "DELETE FROM keyset"] {
            let half = account(1_000);
            let store = enrolled(&half, source);
            half.sql(sql);
            let before = stored(&half);
            assert_eq!(store.enrol(ALICE, &FIRST, at(6)), Ok(Different), "{sql}");
            assert_eq!(stored(&half), before);
        }
    });
}

#[test]
fn the_tables_refuse_a_missing_value_and_another_length() {
    let data = account(1_000);
    enrolled(&data, 0);
    label(&data.on(0), &[([1; 32], Some(b"a"))]);
    let conn = data.connection();
    let try_sql = |sql: &str| conn.execute(sql, []).map_err(StoreError::from);
    let columns = [
        ("signed_device_list", None),
        ("wrapped_arks", Some(213)),
        ("wrapped_openpgp", None),
        ("wrapped_mek", Some(126)),
        ("wrapped_thread_hmac", Some(132)),
        ("wrapped_aik", Some(124)),
        ("enrolment_binding", Some(244)),
    ];
    let columns = columns.map(|(name, length)| ("keyset", name, length));
    let others = [
        ("device", "pubkey", Some(32)),
        ("alias_meta", "enc_label", None),
    ];
    for (table, column, length) in columns.into_iter().chain(others) {
        let null = format!("UPDATE {table} SET {column}=NULL");
        assert_eq!(try_sql(&null), Err(NOT_NULL), "{column}");
        let Some(length) = length else { continue };
        for (given, expected) in [
            (length - 1, Err(CHECK)),
            (length, Ok(1)),
            (length + 1, Err(CHECK)),
        ] {
            let sql = format!("UPDATE {table} SET {column}=zeroblob({given})");
            assert_eq!(try_sql(&sql), expected, "{column} {given}");
        }
    }
    for length in [15, 17] {
        let sql = format!("UPDATE device SET id=zeroblob({length})");
        assert_eq!(try_sql(&sql), Err(CHECK));
    }
    assert_eq!(try_sql("UPDATE keyset SET key_bundle=NULL"), Ok(1));
    let second = "INSERT INTO keyset SELECT 2, key_bundle, signed_device_list, wrapped_arks, wrapped_openpgp,
        wrapped_mek, wrapped_thread_hmac, wrapped_aik, enrolment_binding FROM keyset";
    assert_eq!(try_sql(second), Err(CHECK));
    let revoked = "SELECT count(*) FROM pragma_table_info('device') WHERE name='revoked'";
    assert_eq!(text(&conn, revoked), "0");
}

#[test]
fn an_account_without_keys_is_not_enrolled() {
    on_both(|data, source| {
        let store = data.on(source);
        let before = stored(data);
        let none = StoreError::NotEnrolled;
        assert_eq!(store.keys(ALICE).err(), Some(none));
        let asked = |_: &KeysNow| -> Option<()> { panic!("the check was asked") };
        assert_eq!(store.set_keys(ALICE, &KEEP, asked), Err(none));
        let added = store.add_device(ALICE, &SECOND, LIST, at(6), unasked);
        assert_eq!(added, Err(none));
        assert_eq!(stored(data), before);
        // Names and labels do not ask for the keys.
        let gone = Err(StoreError::NoSuchDevice);
        assert_eq!(store.rename_device(ALICE, [1; 16], None), gone);
        label(&store, &[([1; 32], Some(b"a"))]);
    });
}

#[test]
fn a_further_device_comes_with_its_list() {
    on_both(|data, source| {
        let store = enrolled(data, source);
        let rest = untouched(data);
        let add = |device: &NewDevice, list: &[u8], n, old: &[u8]| {
            store.add_device(ALICE, device, list, at(n), |stored| stored == old)
        };
        let ids = || {
            let devices = store.devices(ALICE).ok().unwrap();
            let ids = devices.iter().map(|device| (device.id[0], device.created));
            ids.collect::<Vec<_>>()
        };
        // The check gets the stored list, and refuses the write.
        let before = stored(data);
        assert_eq!(add(&SECOND, b"two", 6, b"old"), Ok(ListChanged));
        assert_eq!(stored(data), before);
        assert_eq!(add(&SECOND, b"two", 6, LIST), Ok(Done));
        assert_eq!(ids(), [(1, 5), (2, 6)]);
        assert_eq!(keys(&store).signed_device_list, b"two");
        assert_closed_columns_stand(&keys(&store));

        // The same again passes without the check, and `created` stays.
        let before = stored(data);
        let again = store.add_device(ALICE, &SECOND, b"two", at(9), unasked);
        assert_eq!(again, Ok(Done));
        assert_eq!(stored(data), before);

        // A known id with another key comes before the list.
        let stranger = NewDevice {
            pubkey: [0x33; 32],
            ..SECOND
        };
        for list in [&b"two"[..], b"three"] {
            let refused = store.add_device(ALICE, &stranger, list, at(9), unasked);
            assert_eq!(refused, Ok(Different));
            assert_eq!(stored(data), before);
        }

        // A known device with a new list, and a new device in the stored list.
        assert_eq!(add(&SECOND, b"three", 9, b"two"), Ok(Done));
        assert_eq!(keys(&store).signed_device_list, b"three");
        let third = NewDevice {
            id: [0; 16],
            ..SECOND
        };
        let added = store.add_device(ALICE, &third, b"three", at(9), unasked);
        assert_eq!(added, Ok(Done));
        assert_eq!(ids(), [(0, 9), (1, 5), (2, 6)]);
        assert!(store.is_settled(ALICE));
        assert_eq!(untouched(data), rest);
    });
}

#[test]
fn a_patch_sets_what_it_names_and_leaves_the_rest() {
    on_both(|data, source| {
        let store = enrolled(data, source);
        let rest = untouched(data);
        let assert_keys = |bundle: Option<&[u8]>, list: &[u8], openpgp: &[u8]| {
            let found = keys(&store);
            assert_eq!(found.key_bundle.as_deref(), bundle);
            assert!(found.signed_device_list == list && found.wrapped_openpgp == openpgp);
            assert_closed_columns_stand(&found);
        };
        let (bundle, openpgp) = (&b"\xaa"[..], &[0x44; 98][..]);
        let key_bundle = Some(bundle);
        set(&store, KeysPatch { key_bundle, ..KEEP });
        assert_keys(key_bundle, LIST, OPENPGP);
        let wrapped_openpgp = Some(openpgp);
        set(
            &store,
            KeysPatch {
                wrapped_openpgp,
                ..KEEP
            },
        );
        assert_keys(key_bundle, LIST, openpgp);
        let signed_device_list = Some(&b"new"[..]);
        set(
            &store,
            KeysPatch {
                signed_device_list,
                ..KEEP
            },
        );
        assert_keys(key_bundle, b"new", openpgp);
        set(&store, KEEP);
        assert_keys(key_bundle, b"new", openpgp);
        let all = KeysPatch {
            key_bundle: Some(b"b"),
            signed_device_list: Some(b"l"),
            wrapped_openpgp: Some(OPENPGP),
        };
        set(&store, all);
        assert_keys(Some(b"b"), b"l", OPENPGP);
        assert_eq!(untouched(data), rest);
    });
}

#[test]
fn the_check_of_a_patch_sees_what_is_stored_and_can_refuse() {
    on_both(|data, source| {
        let store = enrolled(data, source);
        let key_bundle = Some(&b"one"[..]);
        let patch = KeysPatch { key_bundle, ..KEEP };
        let before = stored(data);
        let refused = store.set_keys(ALICE, &patch, |now| {
            assert!(now.keys.key_bundle.is_none() && now.keys.signed_device_list == LIST);
            assert_eq!(now.keys.wrapped_openpgp, OPENPGP);
            assert_closed_columns_stand(&now.keys);
            None::<()>
        });
        assert_eq!(refused, Ok(None));
        assert_eq!(stored(data), before);
        assert!(store.is_settled(ALICE));
        set(&store, patch);
        let seen = store.set_keys(ALICE, &KEEP, |now| now.keys.key_bundle.clone());
        assert_eq!(seen, Ok(Some(b"one".to_vec())));

        let both = || {
            let done = store.set_keys(ALICE, &KEEP, |now| Some(now.has_inbox_and_junk));
            done.unwrap().unwrap()
        };
        assert!(both());
        for role in ["inbox", "junk"] {
            data.sql(&format!("UPDATE mailbox SET role='x' WHERE role='{role}'"));
            assert!(!both(), "{role}");
            data.sql(&format!("UPDATE mailbox SET role='{role}' WHERE role='x'"));
            assert!(both(), "{role}");
        }
    });
}

/// Neither a connection nor a check is asked for before.
#[test]
fn every_length_is_checked_before_anything() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let seen = hook(&mut store, |_, _| Ok(()));
        let long = vec![4; 65_633];
        let mut errors = Vec::new();
        for list in [&[][..], &long[..16_385]] {
            let first = FirstKeys {
                signed_device_list: list,
                ..FIRST
            };
            errors.push(store.enrol(ALICE, &first, at(5)).err());
            let added = store.add_device(ALICE, &SECOND, list, at(5), unasked);
            errors.push(added.err());
            for patch in [
                KeysPatch {
                    key_bundle: Some(list),
                    ..KEEP
                },
                KeysPatch {
                    signed_device_list: Some(list),
                    ..KEEP
                },
            ] {
                errors.push(store.set_keys(ALICE, &patch, |_| Some(())).err());
            }
        }
        for wrapped_openpgp in [&long[..96], &long] {
            let first = FirstKeys {
                wrapped_openpgp,
                ..FIRST
            };
            errors.push(store.enrol(ALICE, &first, at(5)).err());
            let patch = KeysPatch {
                wrapped_openpgp: Some(wrapped_openpgp),
                ..KEEP
            };
            errors.push(store.set_keys(ALICE, &patch, |_| Some(())).err());
        }
        assert_eq!(errors, [Some(StoreError::KeyLength); 12]);
        for text in [&[][..], &long[..1_025]] {
            let refused = store.rename_device(ALICE, [1; 16], Some(text));
            assert_eq!(refused, Err(StoreError::NameLength));
            let labels = [([1; 32], Some(&b"a"[..])), ([2; 32], Some(text))].into();
            let refused = store.set_alias_labels(ALICE, &labels, || Some(()));
            assert_eq!(refused, Err(StoreError::LabelLength));
        }
        let ids = |count: u16| (0..count).map(|n| [n.to_be_bytes(); 16].concat());
        let many = |count| -> BTreeMap<[u8; 32], Option<&[u8]>> {
            ids(count)
                .map(|id| (id.try_into().unwrap(), None))
                .collect()
        };
        let refused = store.set_alias_labels(ALICE, &many(257), || Some(()));
        assert_eq!(refused, Err(StoreError::TooLarge));
        assert_eq!(take(&seen), []);

        // The longest and the shortest that are allowed.
        let done = store.set_alias_labels(ALICE, &many(256), || Some(()));
        assert_eq!(done, Ok(Some(())));
        let first = FirstKeys {
            signed_device_list: &long[..16_384],
            wrapped_openpgp: &long[..65_632],
            ..FIRST
        };
        assert_eq!(store.enrol(ALICE, &first, at(5)), Ok(Done));
        for (signed, openpgp) in [(1, 97), (16_384, 65_632)] {
            let patch = KeysPatch {
                key_bundle: Some(&long[..signed]),
                signed_device_list: Some(&long[..signed]),
                wrapped_openpgp: Some(&long[..openpgp]),
            };
            set(&store, patch);
        }
        for length in [1, 1_024] {
            let text = Some(&long[..length]);
            assert_eq!(store.rename_device(ALICE, [1; 16], text), Ok(()));
            label(&store, &[([1; 32], text)]);
            assert_eq!(labels(&store)[0].1, long[..length]);
        }
    });
}

#[test]
fn a_device_gets_a_name_and_loses_it() {
    on_both(|data, source| {
        let store = enrolled(data, source);
        let added = store.add_device(ALICE, &SECOND, LIST, at(6), unasked);
        assert_eq!(added, Ok(Done));
        data.sql("UPDATE device SET cert_der=x'0c' WHERE created=6");
        let names = || {
            let devices = store.devices(ALICE).ok().unwrap();
            devices.into_iter().map(|d| (d.name_enc, d.cert_der))
        };
        let assert_names = |first: Option<&[u8]>, second: Option<&[u8]>| {
            let expected = [
                (first.map(<[u8]>::to_vec), None),
                (second.map(<[u8]>::to_vec), Some(vec![0x0c])),
            ];
            assert!(names().eq(expected));
        };
        assert_names(None, None);
        for name in [Some(&b"phone"[..]), Some(b"tablet"), None] {
            assert_eq!(store.rename_device(ALICE, SECOND.id, name), Ok(()));
            assert_names(None, name);
        }
        let before = stored(data);
        let unknown = store.rename_device(ALICE, [9; 16], Some(b"x"));
        assert_eq!(unknown, Err(StoreError::NoSuchDevice));
        assert_eq!(stored(data), before);
    });
}

/// Not a shorter list.
#[test]
fn a_device_id_of_another_length_or_type_is_an_error() {
    on_both(|data, source| {
        let store = enrolled(data, source);
        let added = store.add_device(ALICE, &SECOND, LIST, at(6), unasked);
        assert_eq!(added, Ok(Done));
        for id in ["zeroblob(15)", "zeroblob(17)", "'0123456789abcdef'", "NULL"] {
            data.sql(&format!(
                "PRAGMA ignore_check_constraints=ON; UPDATE device SET id={id} WHERE created=5"
            ));
            let refused = store.devices(ALICE).err();
            assert_eq!(refused, Some(StoreError::Database(1)), "{id}");
        }
    });
}

#[test]
fn a_label_is_set_replaced_and_taken_away() {
    on_both(|data, source| {
        let store = data.on(source);
        let rest = untouched(data);
        let (one, two) = ([1; 32], [2; 32]);
        label(&store, &[(two, Some(b"b")), (one, Some(b"a"))]);
        assert_eq!(labels(&store), [(one, b"a".to_vec()), (two, b"b".to_vec())]);
        label(&store, &[(one, Some(b"c"))]);
        assert_eq!(labels(&store), [(one, b"c".to_vec()), (two, b"b".to_vec())]);
        // One that is not there can be taken away too.
        label(&store, &[(one, None), ([3; 32], None)]);
        assert_eq!(labels(&store), [(two, b"b".to_vec())]);
        let rows = "SELECT count(*) FROM alias_meta";
        assert_eq!(text(&data.connection(), rows), "1");
        assert_eq!(untouched(data), rest);
    });
}

#[test]
fn labels_wait_for_the_word_of_the_caller() {
    on_both(|data, source| {
        let mut store = data.on(source);
        label(&store, &[([1; 32], Some(b"a")), ([2; 32], Some(b"b"))]);
        let before = stored(data);
        let changes = [([1; 32], None), ([2; 32], Some(&b"c"[..]))].into();
        let seen = hook(&mut store, |_, _| Ok(()));
        let refused = store.set_alias_labels(ALICE, &changes, || {
            // Both are written, and nobody else sees it yet.
            let steps = [
                Step::Begin,
                Step::Begun,
                Step::Label,
                Step::Label,
                Step::Answer,
            ];
            assert_eq!(*seen.lock().unwrap(), steps);
            assert_eq!(stored(data), before);
            None::<()>
        });
        assert_eq!(refused, Ok(None));
        assert_eq!(stored(data), before);
        assert!(store.is_settled(ALICE));
        // Without a label it is asked all the same, and what it says counts.
        let none = BTreeMap::new();
        assert_eq!(
            store.set_alias_labels(ALICE, &none, || Some(3)),
            Ok(Some(3))
        );
        assert_eq!(
            store.set_alias_labels(ALICE, &none, || None::<()>),
            Ok(None)
        );
        assert_eq!(stored(data), before);
    });
}

/// What a write does to an account that [`prepared`] made. `true`: it is done.
type Write = fn(&AccountStore, &Data) -> Result<bool, StoreError>;

const FURTHER: KeysPatch<'_> = KeysPatch {
    key_bundle: Some(b"b"),
    signed_device_list: Some(b"l"),
    wrapped_openpgp: Some(&[9; 97]),
};

/// The five writes, whether the account is enrolled before, and the steps between `Begun` and `Commit`.
const WRITES: [(Write, bool, &[Step]); 5] = [
    (
        |store, _| Ok(store.enrol(ALICE, &FIRST, at(5))? == Done),
        false,
        &[Step::Keys, Step::Device, Step::Answer],
    ),
    (
        |store, _| Ok(store.add_device(ALICE, &SECOND, b"two", at(6), |_| true)? == Done),
        true,
        &[Step::Device, Step::Keys, Step::Answer],
    ),
    (
        |store, _| Ok(store.set_keys(ALICE, &FURTHER, |_| Some(()))?.is_some()),
        true,
        &[Step::Keys, Step::Answer],
    ),
    (
        |store, _| {
            store
                .rename_device(ALICE, [1; 16], Some(b"n"))
                .map(|()| true)
        },
        true,
        &[Step::Device, Step::Answer],
    ),
    (
        |store, data| {
            let labels = [([1; 32], None), ([2; 32], Some(&b"c"[..]))].into();
            // A file stands for the intent.
            let intent = || fs::write(data.0.join("intent"), b"").ok();
            Ok(store.set_alias_labels(ALICE, &labels, intent)?.is_some())
        },
        true,
        &[Step::Label, Step::Label, Step::Answer],
    ),
];
const LABELS: usize = 4;

fn prepared(is_enrolled: bool) -> Data {
    let data = account(1_000);
    if is_enrolled {
        label(&enrolled(&data, 0), &[([1; 32], Some(b"a"))]);
    }
    data
}

/// What is stored before and after each write.
fn before_and_after() -> Vec<[String; 2]> {
    let pair = |(write, is_enrolled, _): (Write, bool, &[Step])| {
        let data = prepared(is_enrolled);
        let before = stored(&data);
        assert_eq!(write(&data.on(0), &data), Ok(true));
        let after = stored(&data);
        assert_ne!(before, after);
        [before, after]
    };
    WRITES.map(pair).into()
}

/// Stops a process at every step. This shows nothing about a power cut: what the process wrote reaches the
/// disk all the same.
#[test]
fn a_crash_at_every_step_leaves_a_whole_write_or_none() {
    if let Some(([source, write, last], data)) = given() {
        let mut store = data.on(source);
        at_step(&mut store, last, || std::process::abort());
        assert_eq!(WRITES[write].0(&store, &data), Ok(true));
        return;
    }
    let test = "keys::a_crash_at_every_step_leaves_a_whole_write_or_none";
    let expected = before_and_after();
    on_both(|_, source| {
        for (n, (write, is_enrolled, steps)) in WRITES.into_iter().enumerate() {
            // The checkpoint, because the process is new, and the two of the beginning and of the commit.
            let count = steps.len() + 5;
            for step in 0..=count {
                let data = prepared(is_enrolled);
                let ended = child(test, &format!("{source}:{n}:{step}:{}", data.0.display()));
                if step == count {
                    assert!(ended.status.success(), "a step is not covered: {ended:?}");
                    assert!(String::from_utf8_lossy(&ended.stdout).contains("1 passed"));
                } else {
                    assert_eq!(ended.status.signal(), Some(SIGABRT), "{ended:?}");
                }
                let is_stored = step + 1 >= count;
                let left = &expected[n][usize::from(is_stored)];
                assert_eq!(stored(&data), *left, "{n}, step {step}");
                if n == LABELS {
                    // The word was given before the step of the commit, and never after a label changed.
                    let was_asked = data.0.join("intent").exists();
                    assert_eq!(was_asked, step + 2 >= count, "step {step}");
                }
                // A new process goes on from there.
                assert_eq!(write(&data.on(source), &data), Ok(true), "{n}, step {step}");
                assert_eq!(stored(&data), expected[n][1], "{n}, step {step}");
            }
        }
    });
}

#[test]
fn an_error_at_every_step_leaves_a_whole_write_or_none() {
    let expected = before_and_after();
    on_both(|_, source| {
        for (n, (write, is_enrolled, steps)) in WRITES.into_iter().enumerate() {
            // The full disk is one of the failures of a commit that say nothing about its outcome.
            for error in [BROKEN, StoreError::NoSpace] {
                let count = steps.len() + 5;
                for step in 0..count {
                    let data = prepared(is_enrolled);
                    let mut store = data.on(source);
                    at_step(&mut store, step, move || error);
                    let sent = step + 2 >= count;
                    let answer = if sent {
                        StoreError::CommitFailed
                    } else {
                        error
                    };
                    assert_eq!(write(&store, &data), Err(answer), "{n}, step {step}");
                    let settled = !sent && step > 0;
                    assert_eq!(store.is_settled(ALICE), settled, "{n}, step {step}");
                    let is_stored = step + 1 == count;
                    let left = &expected[n][usize::from(is_stored)];
                    assert_eq!(stored(&data), *left, "{n}, step {step}");
                    let seen = hook(&mut store, |_, _| Ok(()));
                    assert_eq!(write(&store, &data), Ok(true), "{n}, step {step}");
                    let seen = take(&seen);
                    assert_eq!(seen[0] == Step::Checkpoint, !settled, "{n}, step {step}");
                    assert_eq!(stored(&data), expected[n][1], "{n}, step {step}");
                }
            }
        }
    });
}

/// `SQLite` refuses this commit itself. The word of the caller was given before.
#[test]
fn a_label_whose_commit_is_refused_has_not_changed() {
    on_both(|data, source| {
        let mut store = data.on(source);
        hook(&mut store, |step, conn| {
            if step == Step::Commit {
                conn.unwrap().execute_batch(
                    "PRAGMA defer_foreign_keys=ON; INSERT INTO email_mailbox VALUES(77,77)",
                )?;
            }
            Ok(())
        });
        let before = stored(data);
        let asked = AtomicBool::new(false);
        let labels = [([1; 32], Some(&b"a"[..]))].into();
        let done = store.set_alias_labels(ALICE, &labels, || {
            asked.store(true, Ordering::Relaxed);
            Some(())
        });
        assert_eq!(done, Err(StoreError::CommitFailed));
        assert!(asked.into_inner() && !store.is_settled(ALICE));
        assert_eq!(stored(data), before);
    });
}

/// The refusal is the answer, and the account is not settled any more.
#[test]
fn a_rollback_that_fails_hides_no_refusal() {
    on_both(|data, source| {
        let mut store = enrolled(data, source);
        let before = stored(data);
        let fail = |store: &mut AccountStore| drop(fail_at(store, &[Step::RollBack], BROKEN));
        fail(&mut store);
        let refused = store.add_device(ALICE, &SECOND, b"two", at(6), |_| false);
        assert_eq!(refused, Ok(ListChanged));
        assert!(!store.is_settled(ALICE));
        // Each refusal ends with a rollback, also where nothing was written.
        fail(&mut store);
        let other = FirstKeys {
            wrapped_mek: &[9; 126],
            ..FIRST
        };
        assert_eq!(store.enrol(ALICE, &other, at(6)), Ok(Different));
        assert!(!store.is_settled(ALICE));
        fail(&mut store);
        let unknown = store.rename_device(ALICE, [9; 16], None);
        assert_eq!(unknown, Err(StoreError::NoSuchDevice));
        assert!(!store.is_settled(ALICE));
        assert_eq!(stored(data), before);
    });
}

/// So nobody can commit between the look at what is stored and the write.
#[test]
fn each_write_holds_the_write_lock_from_its_start() {
    on_both(|_, source| {
        for (write, is_enrolled, steps) in WRITES {
            let data = prepared(is_enrolled);
            let mut store = data.on(source);
            drop(store.writer(ALICE).unwrap());
            let path = data.0.clone();
            let locked = Arc::new(Mutex::new(Vec::new()));
            let found = Arc::clone(&locked);
            hook(&mut store, move |step, _| {
                let other = open(&path, ALICE, Access::Writer).unwrap();
                other.execute_batch("PRAGMA busy_timeout=0").unwrap();
                if other.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err() {
                    found.lock().unwrap().push(step);
                }
                Ok(())
            });
            assert_eq!(write(&store, &data), Ok(true));
            let expected = [&[Step::Begun], steps, &[Step::Commit]].concat();
            assert_eq!(*locked.lock().unwrap(), expected);
        }
    });
}

/// 1,000 times on each source. The bytes stand for their hashes.
#[test]
fn of_two_patches_for_the_same_keys_exactly_one_is_written() {
    on_both(|data, source| {
        let store = enrolled(data, source);
        for round in 0..1_000_u32 {
            let old = keys(&store).key_bundle;
            let patch = |who: u8| {
                let new = [&round.to_be_bytes()[..], &[who]].concat();
                let patch = KeysPatch {
                    key_bundle: Some(&new),
                    ..KEEP
                };
                let check = |now: &KeysNow| (now.keys.key_bundle == old).then_some(());
                let done = store.set_keys(ALICE, &patch, check).unwrap();
                done.map(|()| new)
            };
            let (one, two) = thread::scope(|scope| {
                let one = scope.spawn(|| patch(1));
                let two = patch(2);
                (one.join().unwrap(), two)
            });
            assert!(one.is_some() != two.is_some(), "round {round}");
            assert_eq!(keys(&store).key_bundle, one.or(two), "round {round}");
        }
    });
}

#[test]
fn of_a_patch_of_the_list_and_a_further_device_exactly_one_is_written() {
    on_both(|data, source| {
        let store = enrolled(data, source);
        for round in 1..=1_000_u32 {
            let old = keys(&store).signed_device_list;
            let new = |who: u8| [&round.to_be_bytes()[..], &[who]].concat();
            let device = NewDevice {
                id: [round.to_be_bytes(); 4].concat().try_into().unwrap(),
                ..SECOND
            };
            let (is_set, added) = thread::scope(|scope| {
                let is_set = scope.spawn(|| {
                    let list = new(1);
                    let patch = KeysPatch {
                        signed_device_list: Some(&list),
                        ..KEEP
                    };
                    let check = |now: &KeysNow| (now.keys.signed_device_list == old).then_some(());
                    store.set_keys(ALICE, &patch, check).unwrap().is_some()
                });
                let added = store.add_device(ALICE, &device, &new(2), at(6), |now| now == old);
                (is_set.join().unwrap(), added)
            });
            let (joined, who) = if is_set { (ListChanged, 1) } else { (Done, 2) };
            assert_eq!(added, Ok(joined), "round {round}");
            assert_eq!(keys(&store).signed_device_list, new(who));
            let devices = store.devices(ALICE).ok().unwrap();
            let is_there = devices.iter().any(|d| d.id == device.id);
            assert_eq!(is_there, !is_set, "round {round}");
        }
    });
}

#[test]
fn inv_7_no_error_repeats_a_key_a_list_or_a_label() {
    const LONG: &[u8; 252] = &{
        let mut bytes = [0; 252];
        let mut n = 0;
        while n < bytes.len() {
            bytes[n] = MARKER.as_bytes()[n % MARKER.len()];
            n += 1;
        }
        bytes
    };
    let first = FirstKeys {
        signed_device_list: LONG,
        wrapped_arks: LONG.first_chunk().unwrap(),
        wrapped_openpgp: LONG,
        enrolment_binding: LONG.first_chunk().unwrap(),
        ..FIRST
    };
    let labels = [([1; 32], Some(&LONG[..]))].into();
    let patch = KeysPatch {
        key_bundle: Some(LONG),
        ..KEEP
    };
    let write = |store: &AccountStore| {
        [
            store.enrol(ALICE, &first, at(5)).err(),
            store
                .add_device(ALICE, &SECOND, LONG, at(5), |_| true)
                .err(),
            store.set_keys(ALICE, &patch, |_| Some(())).err(),
            store.rename_device(ALICE, [1; 16], Some(LONG)).err(),
            store.set_alias_labels(ALICE, &labels, || Some(())).err(),
        ]
    };
    let mut errors = Vec::new();
    // Triggers that repeat what is written, tables that are gone, and values of another type.
    let raise = |table, event, column| {
        let name = format!("{table}_{event}");
        format!(
            "CREATE TRIGGER {name} BEFORE {event} ON {table}
             BEGIN SELECT RAISE(ABORT, 'xyzzy-marker') WHERE CAST(NEW.{column} AS TEXT) LIKE '%xyzzy%'; END;"
        )
    };
    let raising = [
        raise("keyset", "INSERT", "enrolment_binding"),
        raise("alias_meta", "INSERT", "enc_label"),
        raise("device", "UPDATE", "name_enc"),
        raise("keyset", "UPDATE", "key_bundle"),
    ];
    let gone = "DROP TABLE keyset; DROP TABLE device; DROP TABLE alias_meta;";
    for (is_enrolled, sql) in [
        (false, raising.concat()),
        (true, raising.concat()),
        (true, gone.to_owned()),
    ] {
        let data = prepared(is_enrolled);
        data.sql(&sql);
        errors.extend(write(&data.on(0)));
    }
    let data = account(1_000);
    let store = data.on(0);
    assert_eq!(store.enrol(ALICE, &first, at(5)), Ok(Done));
    data.sql("UPDATE keyset SET signed_device_list='xyzzy-marker'");
    errors.push(store.keys(ALICE).err());
    let errors: Vec<_> = errors.into_iter().flatten().collect();
    assert!(errors.len() >= 12, "{errors:?}");
    for error in errors {
        assert!(!format!("{error:?} {error}").contains("xyzzy"), "{error}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Whatever is called, and in whatever order.
    #[test]
    fn the_row_stays_and_the_key_bundle_is_never_lost(
        calls in prop::collection::vec((0..6_u8, 0..4_u8, any::<bool>()), 1..24),
    ) {
        on_both(|data, source| {
            let mut store = data.on(source);
            let rest = untouched(data);
            let (mut is_enrolled, mut has_bundle) = (false, false);
            for (call, n, yes) in &calls {
                let bytes = [*n + 1; 97];
                let some = |bit: u8| (n & bit != 0).then_some(&bytes[..]);
                match call {
                    0 => {
                        let first = FirstKeys {
                            wrapped_openpgp: if *yes { OPENPGP } else { &bytes },
                            wrapped_mek: if *n == 0 { FIRST.wrapped_mek } else { &[9; 126] },
                            ..FIRST
                        };
                        // The closed columns are compared with those of FIRST below.
                        if is_enrolled || *n == 0 {
                            is_enrolled |= store.enrol(ALICE, &first, at(5)) == Ok(Done);
                        }
                    }
                    1 => {
                        let device = NewDevice { id: [*n; 16], pubkey: bytes[..32].try_into().unwrap() };
                        let added = store.add_device(ALICE, &device, &bytes, at(6), |_| *yes);
                        assert_eq!(added == Err(StoreError::NotEnrolled), !is_enrolled);
                    }
                    2 | 3 => {
                        let patch = KeysPatch {
                            key_bundle: some(1),
                            signed_device_list: some(2),
                            wrapped_openpgp: some(1),
                        };
                        let done = store.set_keys(ALICE, &patch, |_| yes.then_some(()));
                        has_bundle |= done == Ok(Some(())) && patch.key_bundle.is_some();
                    }
                    4 => drop(store.rename_device(ALICE, [*n; 16], some(1))),
                    _ => {
                        if *yes {
                            fail_at(&mut store, &[Step::Commit], BROKEN);
                        }
                        let labels = [([*n; 32], some(1))].into();
                        let done = store.set_alias_labels(ALICE, &labels, || (*n != 2).then_some(()));
                        assert_eq!(done.is_err(), *yes && *n != 2);
                        store.hook = None;
                    }
                }
                let rows = text(&data.connection(), "SELECT count(*) FROM keyset");
                assert_eq!(rows, u8::from(is_enrolled).to_string());
                if is_enrolled {
                    let found = keys(&store);
                    assert_eq!(found.key_bundle.is_some(), has_bundle);
                    assert_closed_columns_stand(&found);
                }
                assert_eq!(untouched(data), rest);
            }
        });
    }
}

/// Like the calls in `insert.rs`: for each its answer while the checkpoint is busy, its answer when it goes
/// through, and how many steps it makes after the checkpoint. The account is not enrolled.
pub(super) fn calls() -> [(Call, &'static str, &'static str, usize); 8] {
    let busy = "Err(Busy)";
    let none = "Err(NotEnrolled)";
    [
        (
            |store| format!("{:?}", store.enrol(ALICE, &FIRST, at(5))),
            busy,
            "Ok(Done)",
            7,
        ),
        (
            |store| {
                let added = store.add_device(ALICE, &SECOND, LIST, at(6), unasked);
                format!("{added:?}")
            },
            busy,
            none,
            3,
        ),
        (
            |store| format!("{:?}", store.keys(ALICE).map(|_| ())),
            busy,
            none,
            0,
        ),
        (
            |store| format!("{:?}", store.set_keys(ALICE, &KEEP, |_| Some(()))),
            busy,
            none,
            3,
        ),
        (
            |store| format!("{:?}", store.devices(ALICE).map(|list| list.len())),
            busy,
            "Ok(0)",
            0,
        ),
        (
            |store| format!("{:?}", store.rename_device(ALICE, [1; 16], None)),
            busy,
            "Err(NoSuchDevice)",
            4,
        ),
        (
            |store| format!("{:?}", store.alias_labels(ALICE).map(|list| list.len())),
            busy,
            "Ok(0)",
            0,
        ),
        (
            |store| {
                let none = BTreeMap::new();
                format!("{:?}", store.set_alias_labels(ALICE, &none, || Some(1)))
            },
            busy,
            "Ok(Some(1))",
            5,
        ),
    ]
}

#[test]
fn device_names_roll_back_when_a_later_entry_or_answer_fails() {
    use crate::Edit;

    on_both(|data, source| {
        let mut store = enrolled(data, source);
        assert_eq!(
            store.add_device(ALICE, &SECOND, LIST, at(6), unasked),
            Ok(Done)
        );
        let before = stored(data);

        let invalid = [(FIRST.device.id, Edit::Set(&b""[..]))].into();
        let seen = hook(&mut store, |_, _| Ok(()));
        let result = store.rename_devices(ALICE, &invalid, |_| Some(()));
        assert_eq!(result, Err(StoreError::NameLength));
        assert_eq!(take(&seen), [] as [Step; 0]);

        let patches = [
            (FIRST.device.id, Edit::Set(&b"first"[..])),
            (SECOND.id, Edit::Set(&b"second"[..])),
        ]
        .into();
        let writes = std::sync::atomic::AtomicUsize::new(0);
        hook(&mut store, move |step, _| {
            if step == Step::Device && writes.fetch_add(1, Ordering::Relaxed) == 1 {
                return Err(BROKEN);
            }
            Ok(())
        });
        assert_eq!(
            store.rename_devices(ALICE, &patches, |_| Some(())),
            Err(BROKEN)
        );
        assert_eq!(stored(data), before);

        store.hook = None;
        let refused = store.rename_devices(ALICE, &patches, |outcomes| {
            assert_eq!(outcomes, [Ok(()), Ok(())]);
            assert_eq!(stored(data), before);
            None::<()>
        });
        assert_eq!(refused, Ok(None));
        assert_eq!(stored(data), before);

        hook(&mut store, |step, conn| {
            if step == Step::Commit {
                conn.unwrap().execute_batch(
                    "PRAGMA defer_foreign_keys=ON; INSERT INTO email_mailbox VALUES(77,77)",
                )?;
            }
            Ok(())
        });
        let asked = AtomicBool::new(false);
        let refused = store.rename_devices(ALICE, &patches, |_| {
            asked.store(true, Ordering::Relaxed);
            Some(())
        });
        assert_eq!(refused, Err(StoreError::CommitFailed));
        assert!(asked.into_inner() && !store.is_settled(ALICE));
        assert_eq!(stored(data), before);
    });
}
