//! What a build with the feature `test-install` does with standard input.

use std::time::UNIX_EPOCH;

use inkfold_config::Error;
use proptest::collection::vec;
use proptest::prelude::*;

use super::*;
use crate::dkim::tests::{BODY_HASH, FIELDS, T};
use crate::frames::IpcFrames;
use crate::key::tests::{Kind, client_bytes, signed_bytes};
use crate::serve::tests::settings;
use crate::serve::{Audit, AuditFailed, Daemon, Entry, SettingsRefused};

const TOO_MUCH: &str =
    "refusing to start: too many keys on standard input, or one that is too long";
const CUT: &str = "refusing to start: the keys on standard input are cut off";
const COUNT: &str =
    "refusing to start: not as many keys on standard input as the configuration needs";
const KIND: &str = "refusing to start: a key on standard input is not of the kind for its place";
const OTHER: &str =
    "refusing to start: the key of the link is not that of the configured certificate";

/// Whether `key` is the one that `kind` makes from `seed`, by its signature.
fn is_key(key: &TlsKey, kind: Kind, seed: u8) -> bool {
    let signature = key.sign_tls13(kind.scheme.into(), &[9; 32]).unwrap();
    kind.verifies(seed, &signed_bytes(&[9; 32]), signature.expose_redacted())
}

fn sign(domains: &Domains, name: &str) -> Option<Vec<u8>> {
    let now = UNIX_EPOCH + Duration::from_secs(T);
    let signed = domains.sign(now, name.as_bytes(), &BODY_HASH, FIELDS.as_bytes());
    Some(signed.ok()?.expose_redacted().clone())
}

#[test]
fn each_key_goes_to_its_place() {
    for count in [0, 2, 7] {
        let verified = verified(count.into(), "");
        let dkim = entries(&verified);
        assert_eq!(dkim.len(), usize::from(count));
        // A key of the link that `Kind` can make.
        let mut link = verified.link().ok().unwrap().clone();
        link.edge_certificates[0] = certificate(&[8; 32]);
        let mut items = keys(count);
        items[1] = ED25519.pkcs8(8);

        let keys = unlock(piped(input(&items)), &dkim, &link).ok().unwrap();
        assert!(is_key(&keys.port_25, P256, PORT_25_SEED));
        let signature = keys.link.sign(&[9; 32]).unwrap();
        let signature = signature.expose_redacted();
        assert!(ED25519.verifies(8, &client_bytes(&[9; 32]), signature));
        assert!(!ED25519.verifies(8, &signed_bytes(&[9; 32]), signature));
        for number in 0..count {
            let name = format!("d{number}.example");
            // Both algorithms give the same signature each time.
            let expected = Domain::load(
                name.clone(),
                (format!("e{number}"), ED25519.pkcs8(100 + number)),
                (format!("r{number}"), rsa_key()),
            );
            let expected = Domains::new(vec![expected.unwrap()]).unwrap();
            let signed = sign(&keys.domains, &name);
            assert!(signed.is_some() && signed == sign(&expected, &name));
        }
        assert!(sign(&keys.domains, &format!("d{count}.example")).is_none());
    }
}

/// The configuration takes 8 entries. 7 is the most here: 2 and 14 items are the 16 of the budget.
#[test]
fn inv_5_eight_domains_are_refused() {
    assert_eq!(verified(8, "").dkim().map(<[_]>::len).ok(), Some(8));
    let verified = verified(7, "");
    let mut eight = entries(&verified);
    eight.push(eight[0].clone());
    let link = verified.link().ok().unwrap();
    let refused = |items: &[Vec<u8>]| unlock(piped(input(items)), &eight, link).err();
    assert_eq!(refused(&keys(8)), Some(Locked::OverBudget));
    assert_eq!(refused(&keys(7)), Some(Locked::WrongCount));
}

struct Case {
    name: &'static str,
    bytes: Vec<u8>,
    refused: Locked,
}

/// Bytes for a configuration with two domains, and the refusal that they have to get. Where a line of the order can
/// meet the next one, an input has both faults.
fn refusals() -> Vec<Case> {
    let good = keys(2);
    let whole = input(&good);
    let seeds = |count| input(&vec![LINK_SEED.to_vec(); count]);
    let with = |changes: &[(usize, Vec<u8>)]| {
        let mut items = good.clone();
        for (at, item) in changes {
            items[*at].clone_from(item);
        }
        input(&items)
    };
    let behind = |start: &[u8], length: u32| {
        // The item is shorter than its length says.
        [start, &length.to_be_bytes(), LINK_SEED].concat()
    };
    let of = |refused: Locked, cases: Vec<(&'static str, Vec<u8>)>| {
        cases.into_iter().map(move |(name, bytes)| Case {
            name,
            bytes,
            refused,
        })
    };
    let over = vec![
        ("17 items", seeds(17)),
        ("a cut item behind 16", [seeds(16), vec![0]].concat()),
        ("too long, and cut", behind(&whole, 4097)),
        ("the longest length", behind(&[], u32::MAX)),
    ];
    let cut = vec![
        ("one byte is missing", whole[..whole.len() - 1].to_vec()),
        (
            "a cut length, and too few",
            [input(&good[..4]), vec![0; 3]].concat(),
        ),
        ("a cut item, and too many", behind(&whole, 4096)),
    ];
    let count = vec![
        ("nothing", Vec::new()),
        ("one item, and no key", seeds(1)),
        ("half a domain is missing", input(&good[..5])),
        ("a domain is missing", input(&good[..4])),
        ("half a domain too many, and no key", seeds(7)),
        ("a domain too many", input(&keys(3))),
    ];
    let kind = vec![
        ("an empty item", with(&[(0, Vec::new())])),
        ("the bare seed", with(&[(1, LINK_SEED.to_vec())])),
        // Its loader would take it.
        (
            "a link's key that is not Ed25519",
            with(&[(1, P256.pkcs8_of(LINK_SEED))]),
        ),
        (
            "the keys of a domain in the wrong order",
            with(&[(2, good[3].clone()), (3, good[2].clone())]),
        ),
        (
            "the last key, and the key of another link",
            with(&[(1, ED25519.pkcs8(8)), (5, ED25519.pkcs8_of(LINK_SEED))]),
        ),
    ];
    let other = vec![
        ("the key of another link", with(&[(1, ED25519.pkcs8(8))])),
        (
            "the key of the second certificate",
            with(&[(1, ED25519.pkcs8_of(&NEXT_LINK_SEED))]),
        ),
    ];
    of(Locked::OverBudget, over)
        .chain(of(Locked::Cut, cut))
        .chain(of(Locked::WrongCount, count))
        .chain(of(Locked::KeyRefused, kind))
        .chain(of(Locked::OtherLinkKey, other))
        .collect()
}

#[test]
fn each_refusal_in_its_order() {
    let verified = verified(2, "");
    let (dkim, link) = (entries(&verified), verified.link().ok().unwrap());
    for case in refusals() {
        let refused = unlock(piped(case.bytes), &dkim, link).err();
        assert_eq!(refused, Some(case.refused), "{}", case.name);
    }
    assert!(unlock(piped(input(&keys(2))), &dkim, link).is_ok());
}

#[test]
fn a_certificate_that_cannot_be_read_has_no_key() {
    let verified = verified(0, "");
    let good = verified.link().ok().unwrap();
    let cut = certificate(LINK_SEED)[1..].to_vec();
    for certificates in [vec![vec![0]], vec![cut], Vec::new()] {
        let mut link = good.clone();
        link.edge_certificates = certificates;
        let refused = unlock(piped(input(&keys(0))), &[], &link).err();
        assert_eq!(refused, Some(Locked::OtherLinkKey));
    }
}

/// With real standard input: the marker comes first (SCR-074, rule 4), then the one line of a refusal, and no output has
/// a byte of a key (rule 7).
#[test]
fn inv_7_the_marker_comes_first_and_no_output_has_a_key() {
    let good = ("good", input(&keys(2)), None);
    let refused = refusals().into_iter().map(|case| {
        let line = match case.refused {
            Locked::OverBudget => TOO_MUCH,
            Locked::Cut => CUT,
            Locked::WrongCount => COUNT,
            Locked::KeyRefused => KIND,
            Locked::OtherLinkKey => OTHER,
        };
        (case.name, case.bytes, Some(line))
    });
    let list = format!("{LINK_SEED:?}");
    // The start of the seed, in each form that an output could have.
    let forms = ["T13d1-plant", &hex(&LINK_SEED[..8]), &list[1..30]];
    for (name, bytes, line) in [good].into_iter().chain(refused) {
        let output = start(2, &bytes);
        let code = i32::from(line.is_some());
        assert_eq!(output.status.code(), Some(code), "{name}: {output:?}");
        let expected: Vec<_> = TEST_MARKER.into_iter().chain(line).collect();
        assert_eq!(messages(&output), expected, "{name}");
        let said = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        for form in forms {
            assert!(!said.contains(form), "{name}: {form}");
        }
        assert!(!said.to_lowercase().contains(forms[1]), "{name}");
    }
}

struct NoAudit;

impl Audit for NoAudit {
    fn record(&self, _: Entry) -> impl Future<Output = Result<(), AuditFailed>> + Send {
        std::future::ready(Ok(()))
    }
}

/// **A gap that is open for the CTO:** the seal key has no item on standard input (SCR-074, rule 6), so an install whose
/// configuration has `edge.seal_keys` cannot start.
#[test]
fn a_configuration_with_seal_keys_cannot_start_yet() {
    let public = hex(&SigningKey::from_seed(&[5; 32]).public_half());
    let edge = "[edge]\nhost_name = \"mx.example.org\"\nsmtp_listen = \"127.0.0.1:25\"\nresolver = \"127.0.0.1:53\"\n\
                postmaster = \"postmaster@example.org\"\n";
    let seal_key = format!("[[edge.seal_keys]]\nepoch = 1\nkey = \"{public}\"\n");
    for (more, refused) in [("", None), (&*seal_key, Some(SettingsRefused::NoSealKey))] {
        let verified = verified(0, &format!("{edge}{more}"));
        let link = verified.link().ok().unwrap();
        let keys = unlock(piped(input(&keys(0))), &[], link).ok().unwrap();
        let mut settings = settings(1000);
        settings.seal_keys = verified.edge().ok().unwrap().seal_keys.clone();
        let (key, domains) = (keys.port_25, keys.domains);
        let daemon = Daemon::new(settings, key, keys.link, None, domains, IpcFrames, NoAudit);
        assert_eq!(daemon.err(), refused);
    }
}

#[test]
fn inv_5_the_budget_is_16_items_of_4096_bytes() {
    let largest = input(&vec![vec![7; 4096]; 16]);
    assert_eq!(largest.len(), 65_600);
    // The type is what wipes it: a plain buffer does not compile here.
    let bytes: Zeroizing<Vec<u8>> = read(piped(largest.clone()), BUDGET).unwrap();
    assert!(*bytes == largest);
    assert_eq!(items(&bytes, BUDGET).unwrap().len(), 16);
    // One byte more is seen, and what comes behind it is not taken.
    for more in [1, 100_000] {
        let longer = [&largest[..], &vec![0; more]].concat();
        let bytes = read(&longer[..], BUDGET).unwrap();
        assert_eq!(bytes.len(), 65_601);
        assert_eq!(items(&bytes, BUDGET), Err(Locked::OverBudget));
    }
    let too_long = input(&[vec![7; 4097]]);
    assert_eq!(items(&too_long, BUDGET), Err(Locked::OverBudget));
}

/// Gives one byte at a time, is interrupted before each, and fails at the end.
struct Slow<'a> {
    left: &'a [u8],
    interrupted: bool,
}

impl Read for Slow<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(ErrorKind::Interrupted.into());
        }
        let (byte, left) = self.left.split_first().ok_or(ErrorKind::Other)?;
        (buffer[0], self.left) = (*byte, left);
        Ok(1)
    }
}

#[test]
fn an_input_that_fails_is_cut_off() {
    let bytes = input(&keys(0));
    let slow = || Slow {
        left: &bytes,
        interrupted: false,
    };
    assert_eq!(read(slow(), BUDGET).err(), Some(Locked::Cut));
    let taken = read(slow().take(bytes.len() as u64), BUDGET).unwrap();
    assert!(*taken == bytes);
}

proptest! {
    /// No input makes a panic, and what is taken is the whole input and within the budget.
    #[test]
    fn inv_5_any_bytes_are_items_or_refused(
        pieces in vec((prop_oneof![0_u32..40, 4090_u32..4100, any::<u32>()], 0_usize..50), 0..20),
    ) {
        let piece = |(length, other): &(u32, usize)| {
            // Often as many bytes as the length says.
            let fits = *other > 5 && *length < 5000;
            let count = if fits { usize::try_from(*length).unwrap() } else { *other };
            [&length.to_be_bytes()[..], &vec![0; count]].concat()
        };
        let bytes: Vec<u8> = pieces.iter().flat_map(piece).collect();
        if let Ok(items) = items(&bytes, BUDGET) {
            prop_assert!(items.len() <= 16 && items.iter().all(|item| item.len() <= 4096));
            let again: Vec<_> = items.iter().map(|item| item.to_vec()).collect();
            prop_assert!(input(&again) == bytes);
        }
    }
}
