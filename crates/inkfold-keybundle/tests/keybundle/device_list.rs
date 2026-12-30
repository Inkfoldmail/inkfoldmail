//! The device list: the tests that SCR-069 names for card T22c1, 1 to 6 and 8. Test 7 is the fuzz target.

use inkfold_crypto::ed25519::sign as sign_bytes;
use inkfold_crypto::labels::{DEVICE_LIST, KEYBUNDLE};
use inkfold_keybundle::device_list::{
    BUDGET, Device, DeviceList, Kind, SignedList, Step, WriteError, may_follow, read, sign,
};
use inkfold_keybundle::{Budget, ReadError};
use proptest::collection::{btree_map, btree_set};
use proptest::prelude::*;

use crate::support::{count, example as key_bundle, hex, lp, lp_claiming, pin_1, pin_2, test_1};

const LABEL: &[u8; 30] = b"inkfoldmail/v1/sig/device-list";

/// The signed part of version 1, copied from SCR-069.
const VERSION_1: &str = "\
    696e6b666f6c646d61696c2f76312f7369672f6465766963652d6c697374\
    00000000000000080000000000000001\
    00000000000000610000000000000059\
    0000000000000010202122232425262728292a2b2c2d2e2f\
    0000000000000020a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1\
    0000000000000008000000006b32f800\
    000000000000000101\
    0000000000000000\
    0000000000000010101112131415161718191a1b1c1d1e1f";

/// The hashes of the two signed parts, copied from SCR-069.
const HASH_1: &str = "6c2fc6fe6cc5f7c7ada2de0dcd71bc4e0765bc313ea23e5a3d14100f40c7fadd";
const HASH_2: &str = "2036ec773504b27d21d025d6cbc5e61156f7ad71dee62bc306c9052e8d302a0c";

fn device(first: u8, key: u8, added: u64, kind: Kind) -> Device {
    Device {
        id: count(first),
        public: [key; 32],
        added,
        kind,
    }
}

fn version_1() -> DeviceList {
    DeviceList {
        version: 1,
        devices: vec![device(0x20, 0xA1, 1_798_502_400, Kind::App)],
        revoked: vec![],
        install: count(0x10),
    }
}

fn version_2() -> DeviceList {
    let mut list = version_1();
    list.version = 2;
    list.devices
        .push(device(0x30, 0xA2, 1_798_502_460, Kind::App));
    list.revoked.push(count(0x01));
    list
}

fn changed(mut list: DeviceList, change: impl FnOnce(&mut DeviceList)) -> DeviceList {
    change(&mut list);
    list
}

fn signed(list: &DeviceList) -> Vec<u8> {
    sign(list, &test_1()).unwrap()
}

fn read_1(bytes: &[u8]) -> Result<SignedList<'_>, ReadError> {
    read(&pin_1(), bytes, &mut BUDGET.clone())
}

/// The refusal, or `None` for a list that is accepted.
fn refusal(bytes: &[u8]) -> Option<ReadError> {
    read_1(bytes).err()
}

/// An id that sorts by its number.
fn id(number: usize) -> [u8; 16] {
    (number as u128).to_be_bytes()
}

fn devices(number: usize) -> Vec<Device> {
    (0..number)
        .map(|i| Device {
            id: id(i),
            ..device(0, 0xA1, 7, Kind::App)
        })
        .collect()
}

/// Ids above those of [`devices`].
fn revoked(number: usize) -> Vec<[u8; 16]> {
    (1000..1000 + number).map(id).collect()
}

fn item(device: &Device) -> Vec<u8> {
    let kind = match device.kind {
        Kind::App => 1,
        Kind::WebDevice => 2,
        Kind::RememberedBrowser => 3,
    };
    raw_item(device, &[kind])
}

fn raw_item(device: &Device, kind: &[u8]) -> Vec<u8> {
    let added = device.added.to_be_bytes();
    [lp(&device.id), lp(&device.public), lp(&added), lp(kind)].concat()
}

/// The four fields by hand, without their own prefixes, so that a test can write what the writer refuses.
fn fields(list: &DeviceList) -> [Vec<u8>; 4] {
    [
        list.version.to_be_bytes().to_vec(),
        list.devices.iter().flat_map(|d| lp(&item(d))).collect(),
        list.revoked.iter().flat_map(|id| lp(id)).collect(),
        list.install.to_vec(),
    ]
}

/// The label, these bytes and the signature of TEST 1 over both.
fn signed_again(behind_the_label: &[u8]) -> Vec<u8> {
    let part = [LABEL, behind_the_label].concat();
    let signature = sign_bytes(DEVICE_LIST, &test_1(), &part).unwrap();
    [&part[..], &signature].concat()
}

fn signed_fields(fields: &[Vec<u8>]) -> Vec<u8> {
    signed_again(&fields.iter().flat_map(|f| lp(f)).collect::<Vec<_>>())
}

fn by_hand(list: &DeviceList) -> Vec<u8> {
    signed_fields(&fields(list))
}

/// Version 1 with the field of this number, from 1 to 4, replaced.
fn with_field(number: usize, field: Vec<u8>) -> Vec<u8> {
    let mut fields = fields(&version_1());
    fields[number - 1] = field;
    signed_fields(&fields)
}

/// The writer refuses the list with `error`, and the reader refuses it when somebody else wrote it.
fn assert_refused(list: &DeviceList, error: WriteError) {
    assert_eq!(sign(list, &test_1()), Err(error));
    assert_eq!(
        refusal(&by_hand(list)),
        Some(ReadError::Malformed),
        "{error}"
    );
}

fn assert_accepted(list: &DeviceList) {
    let bytes = signed(list);
    assert_eq!(bytes, by_hand(list));
    assert!(read_1(&bytes).unwrap().list() == list);
}

fn step(old: &DeviceList, new: &DeviceList) -> Step {
    let (old, new) = (signed(old), signed(new));
    may_follow(&read_1(&old).unwrap(), &read_1(&new).unwrap())
}

// Test 1.

#[test]
fn version_1_of_the_example_is_written_and_read() {
    let part: [u8; 183] = hex(VERSION_1);
    let bytes = signed(&version_1());
    assert_eq!(bytes.len(), 247);
    assert_eq!(bytes[..183], part);
    let list = read_1(&bytes).unwrap();
    assert!(list.list() == &version_1());
    assert_eq!(list.signed_part(), part);
    assert_eq!(list.hash(), hex(HASH_1));
}

#[test]
fn version_2_of_the_example_is_written_and_read() {
    let bytes = signed(&version_2());
    assert_eq!(bytes.len(), 368);
    let list = read_1(&bytes).unwrap();
    assert!(list.list() == &version_2());
    assert_eq!(list.signed_part().len(), 304);
    assert_eq!(list.hash(), hex(HASH_2));
}

/// Else the tests that change a field would start from something else.
#[test]
fn the_layout_written_by_hand_is_the_example() {
    assert_eq!(by_hand(&version_1()), signed(&version_1()));
    assert_eq!(by_hand(&version_2()), signed(&version_2()));
}

#[test]
fn a_list_stored_in_the_seeds_still_reads() {
    let stored: [(&[u8], _); 2] = [
        (
            include_bytes!("../../fuzz/seeds/device_list_decode/version-1"),
            version_1(),
        ),
        (
            include_bytes!("../../fuzz/seeds/device_list_decode/version-2"),
            version_2(),
        ),
    ];
    for (bytes, expected) in stored {
        assert_eq!(signed(&expected), bytes);
        assert!(read_1(bytes).unwrap().list() == &expected);
    }
}

// Test 2.

/// What the reader says of these bytes, and what it leaves of the budget.
fn read_with(bytes: &[u8], budget: (usize, usize)) -> (Option<ReadError>, (usize, usize)) {
    let mut left = Budget {
        bytes: budget.0,
        fields: budget.1,
    };
    let refusal = read(&pin_1(), bytes, &mut left).err();
    (refusal, (left.bytes, left.fields))
}

fn with_wrong_signature(mut bytes: Vec<u8>) -> Vec<u8> {
    *bytes.last_mut().unwrap() ^= 1;
    bytes
}

fn with_wrong_label(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes[0] ^= 1;
    bytes
}

#[test]
fn inv_5_the_reader_charges_the_whole_list_and_340_fields_once() {
    let bytes = signed(&version_1());
    let over = Some(ReadError::OverBudget);
    assert_eq!(read_with(&bytes, (247, 340)), (None, (0, 0)));
    assert_eq!(read_with(&bytes, (246, 340)), (over, (246, 340)));
    assert_eq!(read_with(&bytes, (247, 339)), (over, (247, 339)));
    // A later refusal gives nothing back.
    let malformed = with_wrong_label(bytes);
    assert_eq!(
        read_with(&malformed, (250, 342)),
        (Some(ReadError::Malformed), (3, 2))
    );
}

#[test]
fn of_two_faults_the_earlier_is_named() {
    let malformed = Some(ReadError::Malformed);
    let good = signed(&version_1());
    // Line 1 before line 2.
    let wrong_label = with_wrong_label(good.clone());
    assert_eq!(
        read_with(&wrong_label, (246, 340)).0,
        Some(ReadError::OverBudget)
    );
    // Line 2 before line 3: the label, no room for a signature, and the size.
    assert_eq!(refusal(&with_wrong_signature(wrong_label)), malformed);
    for length in 0..LABEL.len() + 64 {
        assert_eq!(refusal(&good[..length]), malformed, "{length} bytes");
    }
    let too_long = signed_again(&vec![0; 7_846 - 64 - LABEL.len() + 1]);
    assert_eq!(too_long.len(), 7_847);
    let too_long = with_wrong_signature(too_long);
    assert_eq!(read_with(&too_long, (7_847, 340)), (malformed, (0, 0)));
    // Line 3 before line 4.
    let wrong_width = with_field(1, vec![0; 7]);
    assert_eq!(refusal(&wrong_width), malformed);
    assert_eq!(
        refusal(&with_wrong_signature(wrong_width)),
        Some(ReadError::NotSigned)
    );
}

#[test]
fn a_field_missing_or_of_another_width_and_bytes_left_over_are_refused() {
    let malformed = Some(ReadError::Malformed);
    let all = fields(&version_1());
    for number in 0..4 {
        assert_eq!(refusal(&signed_fields(&all[..number])), malformed);
    }
    for (number, widths) in [
        (1, [0, 7, 9]),
        (2, [0, 1, 8]),
        (3, [1, 8, 16]),
        (4, [0, 15, 17]),
    ] {
        for width in widths {
            let bytes = with_field(number, vec![1; width]);
            assert_eq!(refusal(&bytes), malformed, "field {number}, {width} bytes");
        }
    }
    let good: Vec<u8> = all.iter().flat_map(|field| lp(field)).collect();
    assert_eq!(refusal(&signed_again(&good)), None);
    assert_eq!(
        refusal(&signed_again(&[&good[..], &[0]].concat())),
        malformed
    );
    assert_eq!(
        refusal(&signed_again(&[&good[..], &lp(&[])].concat())),
        malformed
    );
    let past_the_end = [&good[..good.len() - 24], &lp_claiming(17, &all[3])].concat();
    assert_eq!(refusal(&signed_again(&past_the_end)), malformed);
}

#[test]
fn an_item_of_another_form_is_refused() {
    let [device] = version_1().devices[..] else {
        panic!("the example has one device");
    };
    let added = device.added.to_be_bytes();
    let parts = [&device.id[..], &device.public, &added, &[1]];
    let good: Vec<u8> = parts.iter().flat_map(|part| lp(part)).collect();
    assert_eq!(refusal(&with_field(2, lp(&good))), None);
    let malformed = Some(ReadError::Malformed);
    for (number, part) in parts.iter().enumerate() {
        for width in [0, part.len() - 1, part.len() + 1] {
            let mut item = parts.map(<[u8]>::to_vec);
            item[number].resize(width, 0);
            let item: Vec<u8> = item.iter().flat_map(|part| lp(part)).collect();
            assert_eq!(
                refusal(&with_field(2, lp(&item))),
                malformed,
                "{number}, {width}"
            );
        }
    }
    assert_eq!(refusal(&with_field(2, lp(&good[..80]))), malformed);
    assert_eq!(
        refusal(&with_field(2, lp(&[&good[..], &[0]].concat()))),
        malformed
    );
    for width in [0, 15, 17] {
        assert_eq!(refusal(&with_field(3, lp(&vec![1; width]))), malformed);
    }
}

// Test 3.

#[test]
fn the_smallest_version_is_1() {
    assert_refused(
        &changed(version_1(), |list| list.version = 0),
        WriteError::VersionZero,
    );
    assert_accepted(&changed(version_1(), |list| list.version = u64::MAX));
}

#[test]
fn a_list_has_1_to_16_devices_and_0_to_256_revoked_ids() {
    for (number, error) in [
        (0, Some(WriteError::DeviceCount)),
        (1, None),
        (16, None),
        (17, Some(WriteError::DeviceCount)),
    ] {
        let list = changed(version_1(), |list| list.devices = devices(number));
        error.map_or_else(|| assert_accepted(&list), |e| assert_refused(&list, e));
    }
    for (number, error) in [
        (0, None),
        (1, None),
        (256, None),
        (257, Some(WriteError::RevokedFull)),
    ] {
        let list = changed(version_1(), |list| list.revoked = revoked(number));
        error.map_or_else(|| assert_accepted(&list), |e| assert_refused(&list, e));
    }
}

#[test]
fn the_largest_list_has_7_846_bytes() {
    assert_eq!((BUDGET.bytes, BUDGET.fields), (7_846, 340));
    let largest = changed(version_1(), |list| {
        list.devices = devices(16);
        list.revoked = revoked(256);
    });
    assert_eq!(signed(&largest).len(), 7_846);
    assert_accepted(&largest);
}

#[test]
fn ids_that_do_not_rise_strictly_are_refused() {
    for order in [[2, 1], [1, 1]] {
        let list = changed(version_1(), |list| {
            list.devices = order
                .map(|number| Device {
                    id: id(number),
                    ..device(0, 0xA1, 7, Kind::App)
                })
                .to_vec();
        });
        assert_refused(&list, WriteError::NotRising);
        let list = changed(version_1(), |list| list.revoked = order.map(id).to_vec());
        assert_refused(&list, WriteError::NotRising);
    }
}

/// The first byte weighs most.
#[test]
fn ids_are_compared_as_bytes_from_the_first() {
    let mut low = [0xFF; 16];
    low[0] = 0;
    let mut high = [0; 16];
    high[0] = 1;
    assert_accepted(&changed(version_1(), |list| list.revoked = vec![low, high]));
    assert_refused(
        &changed(version_1(), |list| list.revoked = vec![high, low]),
        WriteError::NotRising,
    );
}

#[test]
fn an_id_in_both_lists_is_refused() {
    for number in 0..3 {
        let list = changed(version_1(), |list| {
            list.devices = devices(3);
            list.revoked = vec![id(number), id(1000)];
        });
        assert_refused(&list, WriteError::InBothLists);
    }
}

#[test]
fn a_kind_that_is_not_listed_is_refused() {
    // Beside an app, or the list would be refused for having none.
    let app = lp(&item(&version_1().devices[0]));
    let second = device(0x30, 0xA2, 7, Kind::App);
    for (kind, expected) in [
        (0, Some(ReadError::Malformed)),
        (1, None),
        (4, Some(ReadError::Malformed)),
        (0xFF, Some(ReadError::Malformed)),
    ] {
        let bytes = with_field(2, [&app[..], &lp(&raw_item(&second, &[kind]))].concat());
        assert_eq!(refusal(&bytes), expected, "kind {kind}");
    }
}

#[test]
fn a_list_has_an_app_and_at_most_one_web_device() {
    use Kind::{App, RememberedBrowser, WebDevice};
    let of_kinds = |kinds: &[Kind]| {
        changed(version_1(), |list| {
            list.devices = devices(kinds.len());
            for (device, kind) in list.devices.iter_mut().zip(kinds) {
                device.kind = *kind;
            }
        })
    };
    for kinds in [
        &[App, WebDevice][..],
        &[WebDevice, App, RememberedBrowser, RememberedBrowser],
        &[App, App],
    ] {
        assert_accepted(&of_kinds(kinds));
    }
    for kinds in [
        &[WebDevice][..],
        &[RememberedBrowser],
        &[WebDevice, RememberedBrowser, RememberedBrowser],
    ] {
        assert_refused(&of_kinds(kinds), WriteError::NoApp);
    }
    assert_refused(
        &of_kinds(&[App, WebDevice, WebDevice]),
        WriteError::WebDevices,
    );
}

// Test 4.

#[test]
fn a_key_bundle_of_the_same_aik_and_a_list_under_another_label_are_malformed() {
    assert_eq!(refusal(&key_bundle()), Some(ReadError::Malformed));
    let fields: Vec<u8> = fields(&version_1()).iter().flat_map(|f| lp(f)).collect();
    let part = [KEYBUNDLE.as_bytes(), &fields].concat();
    let signature = sign_bytes(KEYBUNDLE, &test_1(), &part).unwrap();
    assert_eq!(
        refusal(&[&part[..], &signature].concat()),
        Some(ReadError::Malformed)
    );
}

#[test]
fn a_list_that_another_key_signed_or_that_was_changed_is_not_signed() {
    let bytes = signed(&version_1());
    let other = read(&pin_2(), &bytes, &mut BUDGET.clone());
    assert_eq!(other.err(), Some(ReadError::NotSigned));
    for offset in LABEL.len()..bytes.len() {
        let mut bytes = bytes.clone();
        bytes[offset] ^= 1 << (offset % 8);
        assert_eq!(refusal(&bytes), Some(ReadError::NotSigned), "{offset}");
    }
}

// Test 5.

#[test]
fn a_higher_version_that_drops_nothing_follows() {
    assert_eq!(step(&version_1(), &version_2()), Step::Follows);
    // Versions may be left out, and a device may go to the revoked ids.
    let next = changed(version_2(), |list| {
        list.version = 9;
        list.revoked.push(list.devices.remove(0).id);
    });
    assert_eq!(step(&version_2(), &next), Step::Follows);
}

#[test]
fn a_higher_version_that_drops_or_changes_a_device_is_dropped() {
    let changes: [fn(&mut DeviceList); 6] = [
        |list| list.devices.truncate(1),
        |list| list.devices[0].id = count(0x21),
        |list| list.devices[0].public[31] ^= 1,
        |list| list.devices[0].added += 1,
        |list| list.devices[0].kind = Kind::RememberedBrowser,
        |list| list.devices[1].kind = Kind::WebDevice,
    ];
    for (number, change) in changes.into_iter().enumerate() {
        let new = changed(version_2(), |list| {
            list.version = 3;
            change(list);
        });
        assert_eq!(step(&version_2(), &new), Step::Dropped, "change {number}");
    }
}

#[test]
fn a_revoked_id_that_is_gone_or_a_device_again_is_dropped() {
    let gone = changed(version_2(), |list| {
        list.version = 3;
        list.revoked.clear();
    });
    assert_eq!(step(&version_2(), &gone), Step::Dropped);
    let back = changed(gone, |list| {
        list.devices.insert(0, device(0x01, 0xA3, 7, Kind::App));
    });
    assert_eq!(step(&version_2(), &back), Step::Dropped);
}

#[test]
fn a_lower_version_is_older_whatever_it_holds() {
    assert_eq!(step(&version_2(), &version_1()), Step::Older);
    let lower = changed(version_2(), |list| list.version = 1);
    assert_eq!(step(&version_2(), &lower), Step::Older);
}

#[test]
fn the_same_version_is_the_same_list_or_a_fork() {
    assert_eq!(step(&version_2(), &version_2()), Step::Same);
    // It drops nothing, and is a fork all the same.
    let more = changed(version_2(), |list| list.revoked.push(count(0x02)));
    assert_eq!(step(&version_2(), &more), Step::Fork);
    assert_eq!(step(&more, &version_2()), Step::Fork);
}

// Test 6.

fn any_kind() -> impl Strategy<Value = Kind> {
    prop_oneof![Just(Kind::App), Just(Kind::RememberedBrowser)]
}

prop_compose! {
    fn any_list()(
        version in 1..=u64::MAX,
        install in any::<[u8; 16]>(),
        found in btree_map(any::<[u8; 16]>(), (any::<[u8; 32]>(), any::<u64>(), any_kind()), 1..=16),
        revoked in btree_set(any::<[u8; 16]>(), 0..=256),
        web in any::<prop::sample::Index>(),
        app in any::<prop::sample::Index>(),
    ) -> Hidden {
        let mut devices: Vec<_> = found
            .into_iter()
            .map(|(id, (public, added, kind))| Device { id, public, added, kind })
            .collect();
        let number = devices.len();
        devices[web.index(number)].kind = Kind::WebDevice;
        devices[app.index(number)].kind = Kind::App;
        let revoked = revoked
            .into_iter()
            .filter(|id| devices.iter().all(|device| device.id != *id))
            .collect();
        Hidden(DeviceList { version, devices, revoked, install })
    }
}

proptest! {
    #[test]
    fn what_is_written_is_read_back(list in any_list()) {
        let bytes = signed(&list.0);
        prop_assert!(read_1(&bytes).unwrap().list() == &list.0);
        prop_assert!(bytes == by_hand(&list.0));
    }

    /// Alone, behind the label, and there with a good signature, so that they reach the fields.
    #[test]
    fn arbitrary_bytes_are_never_accepted(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        prop_assert!(read_1(&bytes).is_err());
        prop_assert!(read_1(&[LABEL, &bytes[..]].concat()).is_err());
        prop_assert!(read_1(&signed_again(&bytes)).is_err());
    }
}

/// proptest wants `Debug`, which a list has not.
struct Hidden(DeviceList);

impl core::fmt::Debug for Hidden {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "a list of version {}", self.0.version)
    }
}

// Test 8.

#[test]
fn when_256_ids_are_revoked_the_writer_takes_no_more_and_no_part_of_them() {
    let with = |number| changed(version_1(), |list| list.revoked = revoked(number));
    let one_more = |mut list: DeviceList, more: usize| {
        let number = list.revoked.len();
        list.revoked.extend(revoked(number + more).drain(number..));
        sign(&list, &test_1()).map(|bytes| bytes.len())
    };
    assert_eq!(one_more(with(256), 1), Err(WriteError::RevokedFull));
    assert_eq!(one_more(with(255), 1), Ok(247 + 256 * 24));
    assert_eq!(one_more(with(255), 2), Err(WriteError::RevokedFull));
}

#[test]
fn every_error_of_the_writer_has_a_text_of_its_own() {
    let texts = [
        WriteError::VersionZero,
        WriteError::DeviceCount,
        WriteError::RevokedFull,
        WriteError::NotRising,
        WriteError::InBothLists,
        WriteError::NoApp,
        WriteError::WebDevices,
        WriteError::NotSigned,
    ]
    .map(|error| error.to_string());
    for (i, text) in texts.iter().enumerate() {
        assert_ne!(text, "");
        assert!(!texts[..i].contains(text), "{text}");
    }
}
