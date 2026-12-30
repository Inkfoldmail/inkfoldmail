use core::fmt::Write as _;

use ed25519_dalek::{Signer, SigningKey, Verifier};
use proptest::prelude::*;

use super::*;

/// The worked example of SCR-033, which other code than ours has computed.
const TOML: &str = "version = 7\ninstall_id = \"000102030405060708090a0b0c0d0e0f\"\n";
const PUBLIC: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
const SIGNATURE: &str = "8ace6e2e9a7bfc565d62b7da4173116b770bfd462e762a9c8d03aecfabec36d8\
                         415aa291f8601e00bccd5e4995831a2cba8a2f69946b745903fbd61876f63500";
const HASH: &str = "0c66f38481c93da4ed2b8a1a01ce4924b520e5b9a6c890c502ef32bf168df963";

const INSTALL: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// The order of the base point, little-endian (RFC 8032, section 5.1).
const ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn bytes(hex: &str) -> Vec<u8> {
    let digits = hex.as_bytes().chunks(2);
    digits
        .map(|two| u8::from_str_radix(str::from_utf8(two).unwrap(), 16).unwrap())
        .collect()
}

/// The disposable key of the example.
fn owner() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

/// `toml` behind a signature over `message`.
fn signed_over(message: &[u8], toml: &[u8]) -> Vec<u8> {
    [&owner().sign(message).to_bytes()[..], toml].concat()
}

/// A good file. The signed bytes are written out here and not taken from the code.
fn file(toml: impl AsRef<[u8]>) -> Vec<u8> {
    let toml = toml.as_ref();
    let length = (toml.len() as u64).to_be_bytes();
    signed_over(
        &[b"inkfoldmail/v1/sig/config", &length[..], toml].concat(),
        toml,
    )
}

fn text(version: &str, install_id: &str) -> String {
    format!("version = {version}\ninstall_id = {install_id}\n")
}

fn mark(version: u64, hash: &[u8]) -> Vec<u8> {
    [&version.to_be_bytes()[..], hash].concat()
}

/// A mark below every good file.
fn first() -> Vec<u8> {
    mark(1, &[0; 32])
}

/// The new mark, or the refusal.
fn load_with(file: &[u8], key: &[u8], mark: &[u8]) -> Result<Vec<u8>, Error> {
    load(file, key, &INSTALL, mark).map(|verified| verified.mark().to_vec())
}

/// The refusal of `file` with everything else good.
fn refusal(file: &[u8]) -> Option<Error> {
    load_with(file, &bytes(PUBLIC), &first()).err()
}

#[test]
fn inv_8_the_worked_example_is_accepted_and_gives_its_mark() {
    let example = [bytes(SIGNATURE), TOML.into()].concat();
    assert_eq!(example.len(), 124);
    let verified = load(&example, &bytes(PUBLIC), &INSTALL, &first());
    let verified = verified.ok().unwrap();
    assert_eq!(verified.version(), 7);
    assert_eq!(verified.install_id(), &INSTALL);
    assert_eq!(verified.mark()[..], mark(7, &bytes(HASH)));
    // So the other tests sign as the example does.
    assert_eq!(file(TOML), example);
}

#[test]
fn inv_8_a_file_of_another_size_is_refused() {
    let padded = |len: usize| {
        let comment = "#".repeat(len - 64 - TOML.len());
        file(format!("{TOML}{comment}"))
    };
    for file in [vec![], vec![0; 64], padded(65_537)] {
        assert_eq!(refusal(&file), Some(Error::Size), "{}", file.len());
    }
    assert_eq!(refusal(&[0; 65]), Some(Error::Signature));
    assert_eq!(refusal(&file("#")), Some(Error::Shape));
    assert_eq!(refusal(&padded(65_536)), None);
}

#[test]
fn inv_8_a_key_of_another_length_is_refused() {
    let good = bytes(PUBLIC);
    let long = [&good[..], &good].concat();
    for key in [&[][..], &good[..31], &long[..33], &long] {
        let refused = load_with(&file(TOML), key, &first());
        assert_eq!(refused, Err(Error::Key), "{}", key.len());
    }
}

#[test]
fn inv_8_a_key_of_small_order_or_that_is_no_point_accepts_nothing() {
    // The neutral point as the key and as `R`, and 0 as `S`: the equation holds for every message.
    let mut small = [0; 32];
    small[0] = 1;
    let forged = [&small[..], &[0; 32], TOML.as_bytes()].concat();
    let loose = ed25519_dalek::VerifyingKey::from_bytes(&small).unwrap();
    let signature = forged[..64].try_into().unwrap();
    assert!(loose.verify(b"any", &signature).is_ok());
    assert_eq!(load_with(&forged, &small, &first()), Err(Error::Key));

    let no_point = (0..=u8::MAX)
        .map(|byte| [byte; 32])
        .find(|key| ed25519_dalek::VerifyingKey::from_bytes(key).is_err());
    let refused = load_with(&file(TOML), &no_point.unwrap(), &first());
    assert_eq!(refused, Err(Error::Key));
}

#[test]
fn inv_8_a_mark_that_is_no_mark_is_refused() {
    for (version, len) in [(1, 31), (1, 33), (0, 32), (1 << 63, 32), (u64::MAX, 32)] {
        let mark = mark(version, &vec![0; len]);
        let refused = load_with(&file(TOML), &bytes(PUBLIC), &mark);
        assert_eq!(refused, Err(Error::Mark), "{version}, {len}");
    }
    let none = load_with(&file(TOML), &bytes(PUBLIC), &[]);
    assert_eq!(none, Err(Error::Mark));
    // The highest version is a mark, and every file is older.
    let highest = mark((1 << 63) - 1, &[0; 32]);
    let refused = load_with(&file(TOML), &bytes(PUBLIC), &highest);
    assert_eq!(refused, Err(Error::Older));
}

#[test]
fn inv_8_one_changed_bit_anywhere_is_a_bad_signature() {
    let good = file(TOML);
    for bit in 0..good.len() * 8 {
        let mut changed = good.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(refusal(&changed), Some(Error::Signature), "bit {bit}");
    }
    for bit in 0..256 {
        let mut key = bytes(PUBLIC);
        key[bit / 8] ^= 1 << (bit % 8);
        let refused = load_with(&good, &key, &first());
        // About half of all 32 bytes are no point.
        let point = ed25519_dalek::VerifyingKey::from_bytes(&key[..].try_into().unwrap()).is_ok();
        let kind = if point { Error::Signature } else { Error::Key };
        assert_eq!(refused, Err(kind), "bit {bit} of the key");
    }
}

#[test]
fn inv_8_a_byte_less_a_byte_more_or_a_second_signature_is_a_bad_signature() {
    let good = file(TOML);
    let twice = [&good[..64], &good].concat();
    for file in [
        &good[1..],
        &good[..good.len() - 1],
        &[&good[..], b"\n"].concat(),
        &[&[0][..], &good].concat(),
        &twice,
    ] {
        assert_eq!(refusal(file), Some(Error::Signature));
    }
}

/// `S` and `S` plus the order fulfil the same equation.
#[test]
fn inv_8_an_s_that_is_not_reduced_is_a_bad_signature() {
    let mut other = file(TOML);
    let mut carry = 0;
    for (byte, add) in other[32..64].iter_mut().zip(ORDER) {
        let sum = u16::from(*byte) + u16::from(add) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(refusal(&other), Some(Error::Signature));
}

#[test]
fn inv_8_a_signature_over_other_bytes_is_refused() {
    let toml = TOML.as_bytes();
    let big = (toml.len() as u64).to_be_bytes();
    let little = (toml.len() as u64).to_le_bytes();
    let label = labels::CONFIG.as_bytes();
    let mut messages = vec![
        toml.to_vec(),
        [&big[..], toml].concat(),
        [label, toml].concat(),
        [label, &little, toml].concat(),
        [b"inkfoldmail/v2/sig/config", &big[..], toml].concat(),
    ];
    // Another signed object of the same owner's key is no configuration.
    for other in [
        labels::KEYBUNDLE,
        labels::DEVICE_LIST,
        labels::DIRECTORY,
        labels::ENROLMENT_BINDING,
        labels::INSTALL_DESCRIPTOR,
        labels::LINK_APPROVAL,
        labels::LINK_HANDOVER_SIG,
    ] {
        messages.push([other.as_bytes(), &big, toml].concat());
    }
    messages.push([b"inkfoldmail/v1/sig/edge-seal", &big[..], toml].concat());
    for message in messages {
        let refused = refusal(&signed_over(&message, toml));
        assert_eq!(refused, Some(Error::Signature), "{message:?}");
    }
    // And the reverse, for the ones that have their own label in the check.
    let config = file(TOML);
    let message = [label, &big, toml].concat();
    let signature = config.first_chunk().unwrap();
    let key = owner().verifying_key().to_bytes();
    let holds = |label| ed25519::verify(label, &key, &message, signature).is_ok();
    assert!(holds(labels::CONFIG));
    assert!(!holds(labels::DIRECTORY));
}

#[test]
fn inv_8_invalid_toml_with_a_bad_signature_is_a_bad_signature() {
    for toml in ["= = [", "\u{0}", &"a=[".repeat(600)] {
        let mut file = file(toml);
        assert!(refusal(&file).is_some_and(|kind| kind != Error::Signature));
        file[0] ^= 1;
        assert_eq!(refusal(&file), Some(Error::Signature));
    }
}

#[test]
fn inv_8_the_mark_only_goes_up() {
    let hash = |file: &[u8]| Sha256::digest(file).to_vec();
    let seven = file(TOML);
    let load_after = |mark: &[u8]| load_with(&seven, &bytes(PUBLIC), mark);

    assert_eq!(load_after(&mark(8, &[0; 32])), Err(Error::Older));
    // Also with its own hash: the version decides.
    assert_eq!(load_after(&mark(8, &hash(&seven))), Err(Error::Older));

    let same = mark(7, &hash(&seven));
    assert_eq!(load_after(&same), Ok(same.clone()));

    let twin = file(format!("{TOML}# another file of this version\n"));
    assert_eq!(load_after(&mark(7, &hash(&twin))), Err(Error::Replaced));
    assert_eq!(
        load_with(&twin, &bytes(PUBLIC), &same),
        Err(Error::Replaced)
    );

    assert_eq!(load_after(&mark(6, &[0xff; 32])), Ok(same));
}

#[test]
fn inv_8_a_version_or_an_install_id_has_one_form() {
    let id = "\"000102030405060708090a0b0c0d0e0f\"";
    for (version, kind) in [
        ("0", Some(Error::Version)),
        ("-1", Some(Error::Version)),
        ("-9223372036854775808", Some(Error::Version)),
        ("9223372036854775808", Some(Error::Shape)),
        ("1.0", Some(Error::Shape)),
        ("\"1\"", Some(Error::Shape)),
        ("true", Some(Error::Shape)),
        ("1979-05-27", Some(Error::Shape)),
        ("1", Some(Error::Replaced)),
        ("2", None),
        ("9223372036854775807", None),
    ] {
        assert_eq!(refusal(&file(text(version, id))), kind, "{version}");
    }
    for (id, kind) in [
        ("\"000102030405060708090A0B0C0D0E0F\"", Error::Install),
        ("\"000102030405060708090a0b0c0d0e0\"", Error::Install),
        ("\"000102030405060708090a0b0c0d0e0f0\"", Error::Install),
        ("\"\"", Error::Install),
        ("\"100102030405060708090a0b0c0d0e0f\"", Error::Install),
        ("5", Error::Shape),
    ] {
        assert_eq!(refusal(&file(text("7", id))), Some(kind), "{id}");
    }
}

#[test]
fn inv_8_a_text_that_is_not_the_schema_is_refused() {
    let id = "install_id = \"000102030405060708090a0b0c0d0e0f\"\n";
    let not_utf8 = [TOML.as_bytes(), b"# \xff\n"].concat();
    let texts = [
        format!("{TOML}more = 1\n"),
        format!("{TOML}[more]\n"),
        format!("{TOML}[[more]]\n"),
        "version = 7\n".into(),
        id.into(),
        format!("{TOML}version = 7\n"),
        format!("{TOML}{id}"),
        "[7]\n".into(),
    ];
    for toml in texts.iter().map(String::as_bytes).chain([&not_utf8[..]]) {
        assert_eq!(refusal(&file(toml)), Some(Error::Shape), "{toml:?}");
    }
}

/// One fault more than the budget has, in items, behind a good text.
fn over_budget(before: &str) -> String {
    let mut toml = String::from(before);
    for number in 0..1_025 {
        writeln!(toml, "k{number} = 0").unwrap();
    }
    toml
}

/// A file, a key, a mark and the refusal.
type Case<'a> = (&'a [u8], &'a [u8], &'a [u8], Error);

/// Each row and the next one of SCR-033's order together: the earlier kind is the answer.
#[test]
fn inv_8_of_two_refusals_the_earlier_one_is_given() {
    let (key, first, high) = (bytes(PUBLIC), first(), mark(8, &[0; 32]));
    let good = file(TOML);
    let mut bad = good.clone();
    bad[0] ^= 1;
    let not_utf8 = [over_budget(TOML).as_bytes(), b"\xff"].concat();
    let mut not_utf8_and_not_signed = file(&not_utf8);
    not_utf8_and_not_signed[0] ^= 1;
    let other = "\"100102030405060708090a0b0c0d0e0f\"";
    let equal = mark(7, &[0; 32]);

    let cases: [Case; 12] = [
        (&good[..64], &key[1..], &first, Error::Size),
        (&good, &key[1..], &first[1..], Error::Key),
        (&bad, &[0; 32], &first[1..], Error::Key),
        (&bad, &key, &first[1..], Error::Mark),
        (&not_utf8_and_not_signed, &key, &first, Error::Signature),
        (&file(&not_utf8), &key, &first, Error::Shape),
        (&file(over_budget("= = [")), &key, &first, Error::Budget),
        (&file("version = 0\nmore = 1"), &key, &first, Error::Shape),
        (&file(text("0", other)), &key, &first, Error::Version),
        (&file(text("7", other)), &key, &high, Error::Install),
        (&file(text("7", other)), &key, &equal, Error::Install),
        (&good, &key, &equal, Error::Replaced),
    ];
    for (number, (file, key, mark, kind)) in cases.into_iter().enumerate() {
        assert_eq!(load_with(file, key, mark), Err(kind), "case {number}");
    }
}

/// `load` takes the numbers of SCR-033.
#[test]
fn inv_8_a_text_over_the_budget_is_refused_before_the_reader_sees_it() {
    let filled = |items: &str| refusal(&file(format!("{TOML}{items}")));
    assert_eq!(filled("a.b.c.d = 1"), Some(Error::Shape));
    assert_eq!(filled("a.b.c.d.e = 1"), Some(Error::Budget));
    assert_eq!(filled("edge_certificates = []"), Some(Error::Shape));
    assert_eq!(refusal(&file(over_budget(TOML))), Some(Error::Budget));
}

#[test]
fn inv_7_no_output_has_a_byte_of_the_file() {
    let marker = "PLANTED-MARKER";
    for toml in [
        format!("{TOML}{marker} = 1\n"),
        format!("version = \"{marker}\"\n"),
        format!("version = 7\ninstall_id = \"{marker}\"\n"),
        format!("{TOML}{marker}"),
        format!("{TOML}{marker}.a.b.c.d = 1"),
    ] {
        let error = refusal(&file(toml)).unwrap();
        let output = format!("{error:?} {error:#?} {error}");
        assert!(!output.contains(marker), "{output}");
    }
}

#[test]
fn each_kind_has_a_text_of_its_own() {
    let kinds = [
        Error::Files,
        Error::Value,
        Error::MarkWrite,
        Error::Size,
        Error::Key,
        Error::Mark,
        Error::Signature,
        Error::Shape,
        Error::Budget,
        Error::Version,
        Error::Install,
        Error::Older,
        Error::Replaced,
    ];
    let texts: std::collections::BTreeSet<_> = kinds.iter().map(Error::to_string).collect();
    assert!(kinds.iter().all(|kind| kind.line() == kind.to_string()));
    assert_eq!(texts.len(), kinds.len());
    assert!(texts.iter().all(|text| text.contains("configuration")));
}

type Load = fn(&[u8], &[u8], &[u8; 16], &[u8]) -> Result<Verified, Error>;

/// The mark and the key are always given: no `Option`, no default, no other way in.
#[test]
fn inv_8_the_mark_and_the_key_cannot_be_left_out() {
    let _: Load = load;
    let source = include_str!("../load.rs");
    assert_eq!(source.matches("-> Result<Verified, Error>").count(), 1);
    assert_eq!(source.matches("Ok(Verified {").count(), 1);
}

/// The sources of this crate without its tests.
const SOURCES: [&str; 5] = [
    include_str!("../lib.rs"),
    include_str!("../fields.rs"),
    include_str!("../files.rs"),
    include_str!("../load.rs"),
    include_str!("../reader.rs"),
];

#[test]
fn inv_8_this_crate_has_no_signing_key() {
    let modules: usize = SOURCES.iter().map(|s| s.matches("\nmod ").count()).sum();
    // `fields`, `files`, `load`, `reader`, and the `tests` of each and of the root; and `testing`, which is built for tests
    // alone and signs. Another module must join `SOURCES`.
    assert_eq!(modules, 10);
    assert!(SOURCES[0].contains("#[cfg(test)]\nmod testing;"));
    for source in SOURCES {
        for word in ["SigningKey", "ed25519::sign", "ed25519_dalek", "from_seed"] {
            assert!(!source.contains(word), "{word}");
        }
    }
}

/// `check-layers` sees no features. `deny.toml` holds the ones of `toml` and `toml_parser`.
#[test]
fn no_crate_turns_on_the_feature_of_the_fuzz_target() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let crates = std::fs::read_dir(root.join("crates")).unwrap();
    let mut folders: Vec<_> = crates.map(|folder| folder.unwrap().path()).collect();
    assert!(folders.len() > 30);
    folders.extend([root.join("xtask"), root]);
    for folder in folders {
        let manifest = std::fs::read_to_string(folder.join("Cargo.toml")).unwrap();
        let expected = usize::from(folder.ends_with("inkfold-config"));
        let found = manifest.lines().filter(|line| line.contains("fuzzing"));
        assert_eq!(found.count(), expected, "{}", folder.display());
    }
}

#[cfg(feature = "fuzzing")]
#[test]
fn the_step_of_the_fuzz_target_is_the_one_behind_the_signature() {
    assert_eq!(parse_unsigned(TOML.as_bytes()), Ok(()));
    let whole = include_bytes!("../../fuzz/seeds/config_toml/whole");
    assert_eq!(parse_unsigned(whole), Ok(()));
    assert_eq!(parse_unsigned(b"= ="), Err(Error::Shape));
    assert_eq!(
        parse_unsigned(format!("{TOML}accounts = 0").as_bytes()),
        Err(Error::Value)
    );
    let over = over_budget(TOML);
    assert_eq!(parse_unsigned(over.as_bytes()), Err(Error::Budget));
}

proptest! {
    #[test]
    fn inv_8_no_input_stops_the_program(
        file in prop::collection::vec(any::<u8>(), 0..200),
        key in prop::collection::vec(any::<u8>(), 30..34),
        install_id in any::<[u8; 16]>(),
        mark in prop::collection::vec(any::<u8>(), 38..42),
    ) {
        prop_assert!(load(&file, &key, &install_id, &mark).is_err());
    }

    /// Behind a good signature, with what TOML is made of.
    #[test]
    fn inv_8_no_signed_text_stops_the_program(
        toml in "([a-c.='\"\\[\\]{},# \n0-9]|version|install_id|\\PC){1,120}",
        install_id in any::<[u8; 16]>(),
        mark in any::<[u8; 40]>(),
    ) {
        let refused = load(&file(&toml), &bytes(PUBLIC), &install_id, &mark).err();
        prop_assert!(refused.is_some_and(|kind| kind != Error::Signature));
    }
}

/// Scripts tell the kinds apart by these.
#[test]
fn inv_8_each_kind_has_exactly_this_line() {
    for (kind, line) in [
        (
            Error::Files,
            "a file of the configuration is missing or is not as it must be",
        ),
        (Error::Size, "the configuration is too short or too long"),
        (Error::Key, "the key of the configuration is no key"),
        (Error::Mark, "the mark of the configuration is no mark"),
        (Error::Signature, "the configuration has no good signature"),
        (
            Error::Shape,
            "the configuration does not have the expected form",
        ),
        (Error::Budget, "the configuration has too many parts"),
        (
            Error::Version,
            "the version of the configuration is below 1",
        ),
        (Error::Install, "the configuration is for another install"),
        (Error::Older, "the configuration is older than the last one"),
        (
            Error::Replaced,
            "the configuration has the version of another one",
        ),
        (
            Error::Value,
            "the configuration has a wrong value or lacks a table",
        ),
        (
            Error::MarkWrite,
            "the mark of the configuration cannot be raised",
        ),
    ] {
        assert_eq!(kind.line(), line);
    }
}
