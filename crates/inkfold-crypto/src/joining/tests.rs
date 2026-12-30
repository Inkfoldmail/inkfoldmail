//! The values under "Example" are copied from SCR-070 and SCR-071, where a script gave them, and never made by this
//! code. The requests give the two ends of the binding's signature and none of the hand-over's: both whole signatures are
//! from the review of this card, whose own script (Python, `cryptography`) made them. Nothing that X-Wing makes has a
//! second source here.

use proptest::prelude::*;

use super::link::{associated_data, seal};
use super::*;
use crate::hpke::{self, KeyPair, Suite, generate_key_pair};
use crate::labels::{
    ENROLMENT_BINDING, INSTALL_DESCRIPTOR, KEYBUNDLE, LINK_APPROVAL, LINK_HANDOVER_SIG,
};

fn unhex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn hex32(hex: &str) -> [u8; 32] {
    unhex(hex).try_into().unwrap()
}

/// 16 bytes that count up from `first`, as the examples have them.
fn count(first: u8) -> [u8; 16] {
    core::array::from_fn(|i| first + u8::try_from(i).unwrap())
}

/// `LP(x)`, written a second time.
fn lp(x: &[u8]) -> Vec<u8> {
    [&(x.len() as u64).to_be_bytes(), x].concat()
}

fn covers(object: &[u8], fields: usize) -> Budget {
    Budget {
        bytes: object.len(),
        fields,
    }
}

fn key_of(seed: &Secret) -> SigningKey {
    SigningKey::from_seed(&seed[..].try_into().unwrap())
}

// Example.

const NOW: u64 = 1_798_502_400;
const MEMBER: Member = Member {
    install_id: [
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    ],
    account_uuid: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
};
const BINDING: EnrolmentBinding = EnrolmentBinding {
    install_id: MEMBER.install_id,
    account_uuid: MEMBER.account_uuid,
    aik_pub: [0xb1; 32],
    recovery_pub: [0xb2; 32],
    created: NOW,
};
const DESCRIPTOR: Descriptor<'static> = Descriptor {
    install_id: MEMBER.install_id,
    name: "Example home",
    base: "https://vault.example.org",
    mode: Mode::Tailnet,
    roster_fingerprint: [0xa2; 32],
    created: NOW,
};
const DESCRIPTOR_SIGNED: &str = "\
    696e6b666f6c646d61696c2f76312f7369672f696e7374616c6c2d64657363726970746f72\
    0000000000000010101112131415161718191a1b1c1d1e1f\
    000000000000000c4578616d706c6520686f6d65\
    000000000000001968747470733a2f2f7661756c742e6578616d706c652e6f7267\
    00000000000000077461696c6e6574\
    0000000000000020a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2\
    0000000000000008000000006b32f800";
const HANDOVER_DIGEST: &str = "b5f0f83a59ba6d1e7882c47c977a5a73d7eaf3d84ac6ee0cf4d9ce418d2dbb66";
const ASSOCIATED_DATA: &str = "0000000000000010101112131415161718191a1b1c1d1e1f\
    0000000000000010000102030405060708090a0b0c0d0e0f\
    0000000000000020b5f0f83a59ba6d1e7882c47c977a5a73d7eaf3d84ac6ee0cf4d9ce418d2dbb66";
const R: [u8; 32] = [0xc1; 32];
const COMMITMENT: &str = "a93e643344090f46395f13957d6489542edbf058ee31be395bb47090463df890";

fn handover() -> Handover {
    Handover {
        member: MEMBER,
        device_id: count(0x30),
        device_pub: [0xa2; 32],
        handover_pub: [0xd1; 1216],
    }
}

fn invite() -> SigningKey {
    key_of(&invite_seed(&count(0x40), &MEMBER.account_uuid).unwrap())
}

fn link() -> SigningKey {
    key_of(&link_seed(&count(0x50), &MEMBER.account_uuid).unwrap())
}

fn aik() -> SigningKey {
    SigningKey::from_seed(&[0xb3; 32])
}

fn identity() -> SigningKey {
    SigningKey::from_seed(&[0xc2; 32])
}

/// The signed part of version 2 of the list in SCR-069.
fn list() -> Vec<u8> {
    let device = |id: u8, key: u8, added: u64| {
        let fields = [
            lp(&count(id)),
            lp(&[key; 32]),
            lp(&added.to_be_bytes()),
            lp(&[1]),
        ];
        lp(&fields.concat())
    };
    let devices = [device(0x20, 0xa1, NOW), device(0x30, 0xa2, NOW + 60)].concat();
    [
        b"inkfoldmail/v1/sig/device-list".to_vec(),
        lp(&2u64.to_be_bytes()),
        lp(&devices),
        lp(&lp(&count(0x01))),
        lp(&MEMBER.install_id),
    ]
    .concat()
}

#[test]
fn kat_the_key_of_an_invite() {
    let seed = invite_seed(&count(0x40), &count(0)).unwrap();
    let expected = "3d4ecffba75fb57bc6272860eee31f84d87de38a3394f7a1f025ab0e11a27b56";
    assert_eq!(seed[..], unhex(expected));
    let public = "8f69cab4d4aca144e9431ba1109c562a83379fcceaf76ed9d562a3c394a8abc7";
    assert_eq!(invite().public_half(), hex32(public));
}

#[test]
fn kat_the_key_of_a_link() {
    let seed = link_seed(&count(0x50), &count(0)).unwrap();
    let expected = "a8b6c00240ff390a71e9943d5eceebf0d33b3efdb44bc050d3c20763c320f8a4";
    assert_eq!(seed[..], unhex(expected));
    let public = "e1b4ecc9f2a26baf225ad52ed2a62a0a91412557a650a0e32a2065b337d764b7";
    assert_eq!(link().public_half(), hex32(public));
}

#[test]
fn kat_the_enrolment_binding() {
    let object = sign_binding(&BINDING, &invite()).unwrap();
    assert_eq!(object.len(), 244);
    let digest = "eb6078a27f5922ab0eee91f5fc710f3c89f527da4df56f9a4a19d3e620496371";
    assert_eq!(sha256(&object[..180]), hex32(digest));
    // The first 8 and the last 5 bytes stand in SCR-070 too.
    let signature = "2e8647f42fd8effc18a9d1f9d876709938b7aeb8ac96c592f9639b0a1dd0d0ff\
        d87eeb9222ee202fd6d8d5a07e00e4504a65d597a5b2d3c81367bf985a4c3603";
    assert_eq!(object[180..], unhex(signature));
    let read = read_binding(&object, &invite().public_half(), &mut covers(&object, 5));
    assert!(read.unwrap() == BINDING);
}

#[test]
fn kat_the_descriptor() {
    let public = "b7282fe472f97641c17097821a537874aaaa532645ad34dbd5987331a4e73f8d";
    assert_eq!(identity().public_half(), hex32(public));
    let object = sign_descriptor(&DESCRIPTOR, &identity()).unwrap();
    assert_eq!(object.len(), 249);
    assert_eq!(object[..185], unhex(DESCRIPTOR_SIGNED));
    let digest = "fc910c6e74c4eda36e990e490cd79c498a21154d6c60bfec0c006b829154e8b0";
    assert_eq!(sha256(&object[..185]), hex32(digest));
    let signature = "38552e5fe023cd74fb95383255d6e2c11cb0ab378a3c9644ea4fd771005726f0\
        9dbe690040dfffdee0ad051369506810cb070348a7a05fcf0fb16be8f86f460b";
    assert_eq!(object[185..], unhex(signature));
    let read = read_descriptor(&object, &hex32(public), &mut covers(&object, 6));
    assert!(read.unwrap() == DESCRIPTOR);
}

#[test]
fn kat_the_hand_over_its_associated_data_and_the_six_digits() {
    let (object, id) = sign_handover(&handover(), &link()).unwrap();
    assert_eq!(object.len(), 1432);
    assert_eq!(sha256(&object[..1368]), hex32(HANDOVER_DIGEST));
    let signature = "fc9f2e8a7882c5a78c2ccf52fba8257a7e690c75af4ded8b80bc60585a637183\
        6908ea819507a4314d7a917d4b01cdd39a261e89753e1c5841c98ecc61a5a803";
    assert_eq!(object[1368..], unhex(signature));
    assert_eq!(id.digest, hex32(HANDOVER_DIGEST));
    assert_eq!(associated_data(&id), unhex(ASSOCIATED_DATA));
    assert_eq!(commitment(&R), hex32(COMMITMENT));
    let code = link_code(&hex32(COMMITMENT), &id, &R).unwrap();
    assert_eq!(code[..], *b"443731");

    let public = link().public_half();
    let read = read_handover(&object, &public, &MEMBER, &mut covers(&object, 5)).unwrap();
    assert!(*read.handover() == handover());
    assert!(*read.id() == id);
}

#[test]
fn kat_the_approval() {
    let public = "5912dac020dcdaba767ceca64243e845176215c485e418e50f80205d81218a91";
    assert_eq!(aik().public_half(), hex32(public));
    let (_, id) = sign_handover(&handover(), &link()).unwrap();
    let approval = Approval {
        handover: &id,
        list: &list(),
        sealed: &[0xe1; 1268],
    };
    let object = sign_approval(&approval, &aik()).unwrap();
    assert_eq!(object.len(), 264);
    let digest = "e42ee81716215cc11227a35751d7e6bf83e55b03fd7e3226d0c0c968353b7d03";
    assert_eq!(sha256(&object[..200]), hex32(digest));
    let signature = "1bdf4c6a3de91e38416641bb222688f4df938d3603671cf0ab2aa240e9c65d1c\
        6f6fb95b98e1b81910154cf5fa1b17dceb055e30fcfb16df4e54875e9ec0380d";
    assert_eq!(object[200..], unhex(signature));
    let checked = check_approval(&object, &hex32(public), &approval, &mut covers(&object, 5));
    assert_eq!(checked, Ok(()));
}

// The four readers, side by side.

/// `Ok(true)` if the reader took the object and found the content of the example.
type Read = fn(&[u8], &[u8; 32], &mut Budget) -> Result<bool, Error>;

/// One of the four signed objects of the example.
struct Case {
    name: &'static str,
    label: Label,
    fields: Vec<Vec<u8>>,
    /// The answer to a value of another width.
    wrong_width: Error,
    read: Read,
}

/// One key signs all four here, so that only the label can tell them apart.
fn key() -> SigningKey {
    SigningKey::from_seed(&[7; 32])
}

fn cases() -> [Case; 4] {
    let now = NOW.to_be_bytes().to_vec();
    let ids = [
        MEMBER.install_id.to_vec(),
        MEMBER.account_uuid.to_vec(),
        count(0x30).to_vec(),
    ];
    let [install, account, device] = ids;
    [
        Case {
            name: "descriptor",
            label: INSTALL_DESCRIPTOR,
            fields: vec![
                install.clone(),
                b"Example home".to_vec(),
                b"https://vault.example.org".to_vec(),
                b"tailnet".to_vec(),
                vec![0xa2; 32],
                now.clone(),
            ],
            wrong_width: Error::Malformed,
            read: |object, key, budget| Ok(read_descriptor(object, key, budget)? == DESCRIPTOR),
        },
        Case {
            name: "binding",
            label: ENROLMENT_BINDING,
            fields: vec![
                install.clone(),
                account.clone(),
                vec![0xb1; 32],
                vec![0xb2; 32],
                now,
            ],
            wrong_width: Error::Malformed,
            read: |object, key, budget| Ok(read_binding(object, key, budget)? == BINDING),
        },
        Case {
            name: "hand-over",
            label: LINK_HANDOVER_SIG,
            fields: vec![
                install.clone(),
                account.clone(),
                device,
                vec![0xa2; 32],
                vec![0xd1; 1216],
            ],
            wrong_width: Error::Malformed,
            read: |object, key, budget| {
                Ok(*read_handover(object, key, &MEMBER, budget)?.handover() == handover())
            },
        },
        Case {
            name: "approval",
            label: LINK_APPROVAL,
            fields: vec![
                install,
                account,
                hex32(HANDOVER_DIGEST).to_vec(),
                sha256(&list()).to_vec(),
                sha256(&[0xe1; 1268]).to_vec(),
            ],
            wrong_width: Error::NotOwn,
            read: |object, key, budget| {
                let (_, id) = sign_handover(&handover(), &link())?;
                let own = Approval {
                    handover: &id,
                    list: &list(),
                    sealed: &[0xe1; 1268],
                };
                check_approval(object, key, &own, budget).map(|()| true)
            },
        },
    ]
}

/// Signs whatever the fields are.
fn signed(label: Label, fields: &[Vec<u8>]) -> Vec<u8> {
    let mut object = label.as_bytes().to_vec();
    object.extend(fields.iter().flat_map(|field| lp(field)));
    let signature = ed25519::sign(label, &key(), &object).unwrap();
    object.extend(signature);
    object
}

impl Case {
    fn object(&self) -> Vec<u8> {
        signed(self.label, &self.fields)
    }

    fn read(&self, object: &[u8]) -> Result<bool, Error> {
        let mut budget = covers(object, self.fields.len());
        (self.read)(object, &key().public_half(), &mut budget)
    }
}

#[test]
fn inv_5_a_budget_that_covers_the_object_is_enough_and_one_less_is_not() {
    for case in cases() {
        let object = case.object();
        let public = key().public_half();
        let exact = covers(&object, case.fields.len());
        let mut left = exact.clone();
        assert_eq!((case.read)(&object, &public, &mut left), Ok(true));
        assert_eq!((left.bytes, left.fields), (0, 0), "{}", case.name);
        for (bytes, fields) in [(1, 0), (0, 1)] {
            let small = Budget {
                bytes: exact.bytes - bytes,
                fields: exact.fields - fields,
            };
            let mut left = small.clone();
            let result = (case.read)(&object, &public, &mut left);
            assert_eq!(result, Err(Error::OverBudget), "{}", case.name);
            assert_eq!(left, small, "{}", case.name);
        }
    }
}

#[test]
fn inv_5_an_object_that_is_refused_later_stays_charged() {
    for case in cases() {
        let object = case.object();
        let mut left = covers(&object, case.fields.len());
        let result = (case.read)(&object, &[9; 32], &mut left);
        assert_eq!(result, Err(Error::NotSigned), "{}", case.name);
        assert_eq!((left.bytes, left.fields), (0, 0), "{}", case.name);
    }
}

#[test]
fn a_changed_byte_at_any_place_is_refused() {
    for case in cases() {
        let mut object = case.object();
        for at in 0..object.len() {
            object[at] ^= 1;
            let expected = if at < case.label.as_bytes().len() {
                Error::Malformed
            } else {
                Error::NotSigned
            };
            assert_eq!(case.read(&object), Err(expected), "{}, {at}", case.name);
            object[at] ^= 1;
        }
    }
}

#[test]
fn an_object_that_is_cut_or_longer_is_refused() {
    for case in cases() {
        let mut object = case.object();
        for len in 0..object.len() {
            assert!(case.read(&object[..len]).is_err(), "{}, {len}", case.name);
        }
        object.push(0);
        assert_eq!(case.read(&object), Err(Error::NotSigned), "{}", case.name);
    }
}

/// Also when the right key signed it: a field that is missing, one too many, and one of another width.
#[test]
fn a_signed_object_of_another_form_is_refused() {
    for case in cases() {
        let mut more = case.fields.clone();
        more.push(Vec::new());
        assert_eq!(
            case.read(&signed(case.label, &more)),
            Err(Error::Malformed),
            "{}",
            case.name
        );
        let less = &case.fields[1..];
        assert_eq!(
            case.read(&signed(case.label, less)),
            Err(Error::Malformed),
            "{}",
            case.name
        );
        for at in 0..case.fields.len() {
            // A longer name or address is another one, not a wrong one: `descriptor_…` below has them.
            if case.name == "descriptor" && [1, 2].contains(&at) {
                continue;
            }
            let mut longer = case.fields.clone();
            longer[at].push(b'0');
            let mut shorter = case.fields.clone();
            shorter[at].pop();
            for fields in [longer, shorter] {
                let result = case.read(&signed(case.label, &fields));
                assert_eq!(result, Err(case.wrong_width), "{}, {at}", case.name);
            }
        }
    }
}

/// Every pair of fields exchanged once, and signed so: refused, or read as another content.
#[test]
fn two_exchanged_fields_never_pass_as_the_original() {
    for case in cases() {
        for a in 0..case.fields.len() {
            for b in a + 1..case.fields.len() {
                let mut fields = case.fields.clone();
                fields.swap(a, b);
                let result = case.read(&signed(case.label, &fields));
                assert_ne!(result, Ok(true), "{}, {a} and {b}", case.name);
            }
        }
    }
}

/// SCR-071, test 7, as far as there are types: the web approval has no signed object here.
#[test]
fn an_object_of_one_kind_is_refused_as_every_other_though_one_key_signed_all() {
    for case in cases() {
        for other in cases() {
            if case.name != other.name {
                let result = case.read(&other.object());
                assert_eq!(
                    result,
                    Err(Error::Malformed),
                    "{} as {}",
                    other.name,
                    case.name
                );
            }
        }
        let bundle = signed(KEYBUNDLE, &case.fields);
        assert_eq!(case.read(&bundle), Err(Error::Malformed), "{}", case.name);
    }
}

/// The point of order 1 as the key and as `R`, and 0 as `S`: the equation holds for every message, so a check that is not
/// strict accepts it (SCR-049, decision 3).
#[test]
fn a_key_of_small_order_signs_nothing() {
    let mut point = [0; 32];
    point[0] = 1;
    for case in cases() {
        let mut object = case.object();
        let signed_part = object.len() - SIGNATURE_LEN;
        object.truncate(signed_part);
        object.extend(point);
        object.extend([0; 32]);
        let result = (case.read)(&object, &point, &mut covers(&object, 6));
        assert_eq!(result, Err(Error::NotSigned), "{}", case.name);
    }
}

// The descriptor's own rules.

fn with(name: &'static str, base: &'static str) -> Descriptor<'static> {
    Descriptor {
        name,
        base,
        ..DESCRIPTOR
    }
}

/// What the reader says to a descriptor that the writer would not have written.
fn read_unchecked(name: &[u8], base: &[u8], mode: &[u8]) -> Result<(), Error> {
    let [mut case, ..] = cases();
    case.fields[1] = name.to_vec();
    case.fields[2] = base.to_vec();
    case.fields[3] = mode.to_vec();
    case.read(&case.object()).map(|_| ())
}

#[test]
fn descriptor_a_name_has_1_to_64_bytes_and_no_control_character() {
    let base = DESCRIPTOR.base;
    let longest = "n".repeat(64);
    for name in ["n", "Zoë's home", &longest] {
        let descriptor = Descriptor { name, ..DESCRIPTOR };
        assert!(sign_descriptor(&descriptor, &identity()).is_ok());
        let read = read_unchecked(name.as_bytes(), base.as_bytes(), b"tailnet");
        assert_eq!(read, Ok(()));
    }
    // The last is 33 characters and 66 bytes.
    let (long, wide) = ("n".repeat(65), "ë".repeat(33));
    for name in ["", "a\nb", "\0", "a\u{7f}", "a\u{85}", &long, &wide] {
        let descriptor = Descriptor { name, ..DESCRIPTOR };
        let written = sign_descriptor(&descriptor, &identity());
        assert_eq!(written, Err(Error::Refused), "{name:?}");
        let read = read_unchecked(name.as_bytes(), base.as_bytes(), b"tailnet");
        assert_eq!(read, Err(Error::Malformed), "{name:?}");
    }
    let read = read_unchecked(b"\xff", base.as_bytes(), b"tailnet");
    assert_eq!(read, Err(Error::Malformed));
}

#[test]
fn a_base_address_has_a_host_that_an_invite_may_have() {
    let longest = "a".repeat(253);
    let too_long = "a".repeat(254);
    let both = |host: &str| {
        let base = format!("https://{host}");
        let descriptor = Descriptor {
            base: &base,
            ..DESCRIPTOR
        };
        let written = sign_descriptor(&descriptor, &identity()).err();
        let read = read_unchecked(b"n", base.as_bytes(), b"tailnet").err();
        (base_address(host, 443).err(), written, read)
    };
    let in_two_parts = format!("{}.{}", "a".repeat(126), "b".repeat(126));
    for host in [
        &longest,
        &in_two_parts,
        "a",
        "xn--a.example",
        "1.a",
        "10.0.0.1a",
    ] {
        assert_eq!(both(host), (None, None, None), "{host:?}");
    }
    let refused = (
        Some(Error::Refused),
        Some(Error::Refused),
        Some(Error::Malformed),
    );
    for host in [
        &too_long, "", ".", ".a", "a.", "a..b", "10.0.0.1", "a.1", "123", "a_b",
    ] {
        assert_eq!(both(host), refused, "{host:?}");
    }
}

#[test]
fn a_base_address_has_one_spelling() {
    let address = |host, port| base_address(host, port).unwrap();
    assert_eq!(address("vault.example.org", 443), DESCRIPTOR.base);
    let other = "https://vault-2.example.org:8443";
    assert_eq!(address("vault-2.example.org", 8443), other);
    assert!(sign_descriptor(&with("n", other), &identity()).is_ok());
    assert_eq!(read_unchecked(b"n", other.as_bytes(), b"public"), Ok(()));
    for (host, port) in [
        ("", 443),
        ("vault.example.org", 0),
        ("Vault.example.org", 443),
        ("vault.example.org/", 443),
        ("vault.example.org:80", 443),
        ("v\u{e4}ult.example.org", 443),
        ("a@b", 443),
    ] {
        assert_eq!(base_address(host, port), Err(Error::Refused), "{host:?}");
    }
    for base in [
        "",
        "https://",
        "vault.example.org",
        "http://vault.example.org",
        "HTTPS://vault.example.org",
        "https://vault.example.org/",
        "https://Vault.example.org",
        "https://vault.example.org:443",
        "https://vault.example.org:",
        "https://vault.example.org:0",
        "https://vault.example.org:08443",
        "https://vault.example.org:+8443",
        "https://vault.example.org:65536",
        "https://vault.example.org:8443:1",
        "https://v\u{e4}ult.example.org",
    ] {
        let written = sign_descriptor(&with("n", base), &identity());
        assert_eq!(written, Err(Error::Refused), "{base:?}");
        let read = read_unchecked(b"n", base.as_bytes(), b"tailnet");
        assert_eq!(read, Err(Error::Malformed), "{base:?}");
    }
    let read = read_unchecked(b"n", b"https://\xff", b"tailnet");
    assert_eq!(read, Err(Error::Malformed));
}

#[test]
fn descriptor_the_mode_is_one_of_two_names() {
    let descriptor = Descriptor {
        mode: Mode::Public,
        ..DESCRIPTOR
    };
    let object = sign_descriptor(&descriptor, &identity()).unwrap();
    let public = identity().public_half();
    let read = read_descriptor(&object, &public, &mut covers(&object, 6));
    assert!(read.unwrap() == descriptor);
    for mode in [&b""[..], b"Tailnet", b"private", b"\xff"] {
        let read = read_unchecked(b"n", DESCRIPTOR.base.as_bytes(), mode);
        assert_eq!(read, Err(Error::Malformed), "{mode:?}");
    }
}

/// The writer has no check of the length: the limits of its fields keep it under the 1,024 bytes of the reader.
#[test]
fn the_largest_descriptor_that_can_be_signed_has_543_bytes_and_is_read() {
    let base = base_address(&"a".repeat(253), u16::MAX).unwrap();
    let name = "n".repeat(64);
    let descriptor = Descriptor {
        name: &name,
        base: &base,
        ..DESCRIPTOR
    };
    let object = sign_descriptor(&descriptor, &identity()).unwrap();
    assert_eq!(object.len(), 543);
    let public = identity().public_half();
    let read = read_descriptor(&object, &public, &mut covers(&object, 6));
    assert!(read.unwrap() == descriptor);
}

/// SCR-049, decision 7: the budget, then the label and the cap, then the signature. None of these is signed, so an object
/// that gets as far as its signature is `NotSigned`.
#[test]
fn inv_5_a_descriptor_is_charged_first_and_then_has_at_most_1024_bytes() {
    let public = key().public_half();
    let of_length = |len| {
        let mut object = INSTALL_DESCRIPTOR.as_bytes().to_vec();
        object.resize(len, 0);
        object
    };
    for (len, expected) in [(1024, Error::NotSigned), (1025, Error::Malformed)] {
        let object = of_length(len);
        let mut left = covers(&object, 6);
        let read = read_descriptor(&object, &public, &mut left);
        assert_eq!(read.err(), Some(expected), "{len}");
        assert_eq!((left.bytes, left.fields), (0, 0), "{len}");
    }
    let mut small = covers(&[0; 1024], 6);
    let object = of_length(1025);
    let read = read_descriptor(&object, &public, &mut small);
    assert_eq!(read.err(), Some(Error::OverBudget));
    assert_eq!(small, covers(&[0; 1024], 6));
}

// The link.

#[test]
fn a_hand_over_for_another_install_or_account_is_not_taken() {
    let (object, _) = sign_handover(&handover(), &link()).unwrap();
    for member in others() {
        let public = link().public_half();
        let read = read_handover(&object, &public, &member, &mut covers(&object, 5));
        assert_eq!(read.err(), Some(Error::NotOwn));
    }
}

/// Another install, and another account.
fn others() -> [Member; 2] {
    let (install_id, account_uuid) = ([1; 16], [2; 16]);
    [
        Member {
            install_id,
            ..MEMBER
        },
        Member {
            account_uuid,
            ..MEMBER
        },
    ]
}

#[test]
fn another_number_than_the_committed_one_gives_no_digits() {
    let (_, id) = sign_handover(&handover(), &link()).unwrap();
    let mut other = R;
    other[31] ^= 1;
    let code = link_code(&hex32(COMMITMENT), &id, &other);
    assert_eq!(code.err(), Some(Error::Commitment));
    // The digits follow the number and the hand-over.
    let of = |id, r| link_code(&commitment(r), id, r).unwrap().to_vec();
    assert_ne!(of(&id, &other), b"443731");
    let handover = Handover {
        handover_pub: [0xd2; 1216],
        ..handover()
    };
    let (_, exchanged) = sign_handover(&handover, &link()).unwrap();
    assert_ne!(of(&exchanged, &R), b"443731");
}

#[test]
fn there_are_always_six_digits_from_the_first_eight_bytes() {
    for (number, digits) in [
        (0, b"000000"),
        (7, b"000007"),
        (999_999, b"999999"),
        (1_000_000, b"000000"),
        (1_020_304, b"020304"),
        // 18,446,744,073,709,551,615.
        (u64::MAX, b"551615"),
    ] {
        let mut digest = [0xee; 32];
        digest[..8].copy_from_slice(&number.to_be_bytes());
        assert_eq!(six_digits(&digest)[..], *digits);
    }
}

const ARK: [u8; 32] = [0xa9; 32];
const TO_HAND_OVER: ArkToHandOver<'static> = ArkToHandOver {
    ark: &ARK,
    ark_version: 0x0102_0304,
    roster_fingerprint: &[0xa8; 32],
    identity_pub: &[0xa7; 32],
};

/// N's key pair, and the hand-over that T took.
fn taken() -> (KeyPair, CheckedHandover) {
    let pair = generate_key_pair(Suite::XWing).unwrap();
    let handover = Handover {
        handover_pub: pair.public_key[..].try_into().unwrap(),
        ..handover()
    };
    let (object, _) = sign_handover(&handover, &link()).unwrap();
    let public = link().public_half();
    let checked = read_handover(&object, &public, &MEMBER, &mut covers(&object, 5));
    (pair, checked.unwrap())
}

/// The associated data by its definition, for a hand-over without an example.
fn written_out(id: &HandoverId) -> Vec<u8> {
    [
        lp(&MEMBER.install_id),
        lp(&MEMBER.account_uuid),
        lp(&id.digest),
    ]
    .concat()
}

fn plaintext(version: u32) -> Vec<u8> {
    [
        lp(&ARK),
        lp(&version.to_be_bytes()),
        lp(&[0xa8; 32]),
        lp(&[0xa7; 32]),
    ]
    .concat()
}

const INFO: &[u8] = b"inkfoldmail/v1/link/handover";

#[test]
fn the_ark_is_sealed_as_scr_071_defines_it() {
    let (pair, checked) = taken();
    let SealedArk(sealed) = seal_ark(&checked, &TO_HAND_OVER).unwrap();
    assert_eq!(sealed.encapsulation.len(), 1120);
    assert_eq!(sealed.ciphertext.len(), 148);
    assert_eq!(SEALED_LEN, 1268);
    let opened = hpke::open(
        Suite::XWing,
        &pair.private_key,
        &sealed.encapsulation,
        INFO,
        &written_out(checked.id()),
        &sealed.ciphertext,
    );
    assert_eq!(opened.unwrap()[..], plaintext(0x0102_0304));
}

#[test]
fn the_new_device_gets_the_ark_and_the_two_pinned_values() {
    let (pair, checked) = taken();
    let sealed = seal_ark(&checked, &TO_HAND_OVER).unwrap();
    let opened = open_ark(&pair.private_key, checked.id(), &sealed).unwrap();
    assert_eq!(opened.ark[..], ARK);
    assert_eq!(opened.ark_version, 0x0102_0304);
    assert_eq!(opened.roster_fingerprint, [0xa8; 32]);
    assert_eq!(opened.identity_pub, [0xa7; 32]);
}

#[test]
fn inv_3_a_sealed_ark_opens_for_one_key_and_one_hand_over_only() {
    let (pair, checked) = taken();
    let mut sealed = seal_ark(&checked, &TO_HAND_OVER).unwrap();
    let id = *checked.id();
    let fails = |key: &Secret, id: &HandoverId, sealed: &SealedArk| {
        assert_eq!(open_ark(key, id, sealed).err(), Some(Error::Open));
    };
    fails(&taken().0.private_key, &id, &sealed);
    for member in others() {
        fails(&pair.private_key, &HandoverId { member, ..id }, &sealed);
    }
    let digest = [0; 32];
    fails(&pair.private_key, &HandoverId { digest, ..id }, &sealed);
    sealed.0.encapsulation[0] ^= 1;
    fails(&pair.private_key, &id, &sealed);
    sealed.0.encapsulation[0] ^= 1;
    sealed.0.ciphertext[0] ^= 1;
    fails(&pair.private_key, &id, &sealed);
    sealed.0.ciphertext[0] ^= 1;
    sealed.0.ciphertext.push(0);
    fails(&pair.private_key, &id, &sealed);
    sealed.0.ciphertext.pop();
    assert!(open_ark(&pair.private_key, &id, &sealed).is_ok());
}

#[test]
fn inv_3_another_info_does_not_open() {
    let (pair, checked) = taken();
    let seal_with = |info| {
        let public = &pair.public_key;
        let aad = written_out(checked.id());
        let sealed = hpke::seal_once(Suite::XWing, public, info, &aad, &plaintext(1)).unwrap();
        open_ark(&pair.private_key, checked.id(), &SealedArk(sealed)).err()
    };
    assert_eq!(seal_with(INFO), None);
    let others: [&[u8]; 3] = [
        b"inkfoldmail/v1/web/keys",
        b"inkfoldmail/v1/sig/link-handover",
        b"",
    ];
    for info in others {
        assert_eq!(seal_with(info), Some(Error::Open));
    }
}

#[test]
fn a_content_of_another_form_does_not_open() {
    let (pair, checked) = taken();
    let open = |content: &[u8]| {
        let sealed = seal(&checked, content).unwrap();
        open_ark(&pair.private_key, checked.id(), &sealed).err()
    };
    let right = plaintext(1);
    assert_eq!(open(&right), None);
    // That of the recovery wrap, which has no version.
    let recovery = [lp(&ARK), lp(&[0xa8; 32]), lp(&[0xa7; 32])].concat();
    let mut longer = right.clone();
    longer.push(0);
    let exchanged = [
        lp(&ARK),
        lp(&[0xa8; 32]),
        lp(&1u32.to_be_bytes()),
        lp(&[0xa7; 32]),
    ];
    let short_ark = [
        lp(&ARK[1..]),
        lp(&1u32.to_be_bytes()),
        lp(&[0xa8; 32]),
        lp(&[0xa7; 32]),
    ];
    for content in [
        &recovery[..],
        &longer,
        &right[..131],
        &exchanged.concat(),
        &short_ark.concat(),
        &plaintext(0),
        b"",
    ] {
        assert_eq!(open(content), Some(Error::Open));
    }
}

#[test]
fn an_ark_of_version_0_and_a_key_that_is_not_valid_are_not_sealed() {
    let (_, checked) = taken();
    let input = ArkToHandOver {
        ark_version: 0,
        ..TO_HAND_OVER
    };
    assert_eq!(seal_ark(&checked, &input).err(), Some(Error::Refused));
    // The key of the example is no X-Wing key: its coefficients are above the modulus.
    let (object, _) = sign_handover(&handover(), &link()).unwrap();
    let public = link().public_half();
    let checked = read_handover(&object, &public, &MEMBER, &mut covers(&object, 5)).unwrap();
    let sealed = seal_ark(&checked, &TO_HAND_OVER);
    assert_eq!(sealed.err(), Some(Error::Failed));
}

/// SCR-071, test 6, as far as it is computation.
#[test]
fn an_approval_of_anything_else_is_not_ones_own() {
    let (_, id) = sign_handover(&handover(), &link()).unwrap();
    let (list, sealed) = (list(), [0xe1; 1268]);
    let own = Approval {
        handover: &id,
        list: &list,
        sealed: &sealed,
    };
    let object = sign_approval(&own, &aik()).unwrap();
    let check = |own: &Approval<'_>, aik: &SigningKey| {
        check_approval(&object, &aik.public_half(), own, &mut covers(&object, 5))
    };
    assert_eq!(check(&own, &aik()), Ok(()));
    assert_eq!(check(&own, &key()), Err(Error::NotSigned));
    let [install, account] = others().map(|member| HandoverId { member, ..id });
    let digest = [0; 32];
    for handover in [&install, &account, &HandoverId { digest, ..id }] {
        let other = Approval { handover, ..own };
        assert_eq!(check(&other, &aik()), Err(Error::NotOwn));
    }
    let list = &list[1..];
    let other = Approval { list, ..own };
    assert_eq!(check(&other, &aik()), Err(Error::NotOwn));
    let sealed = &[0xe2; 1268];
    let other = Approval { sealed, ..own };
    assert_eq!(check(&other, &aik()), Err(Error::NotOwn));
}

#[test]
fn an_approval_is_signed_and_checked_for_1268_sealed_bytes_only() {
    let (_, id) = sign_handover(&handover(), &link()).unwrap();
    for len in [0, 1267, 1269] {
        let approval = Approval {
            handover: &id,
            list: b"",
            sealed: &vec![0; len],
        };
        let signed = sign_approval(&approval, &aik());
        assert_eq!(signed, Err(Error::Refused), "{len}");
        let mut budget = covers(&[0; 264], 5);
        let checked = check_approval(&[0; 264], &aik().public_half(), &approval, &mut budget);
        assert_eq!(checked, Err(Error::Refused), "{len}");
        assert_eq!(budget, covers(&[0; 264], 5));
    }
}

#[test]
fn inv_7_no_debug_text_shows_a_secret() {
    let (pair, checked) = taken();
    let sealed = seal_ark(&checked, &TO_HAND_OVER).unwrap();
    assert_eq!(format!("{sealed:?}"), "SealedArk(..)");
    let opened = open_ark(&pair.private_key, checked.id(), &sealed).unwrap();
    let text = format!("{opened:?}");
    assert!(text.contains("ark: Secret(..)"), "{text}");
    // A byte of the ARK as a list would show it.
    assert!(!text.contains("169,"), "{text}");
    let seed = invite_seed(&count(0x40), &count(0)).unwrap();
    assert_eq!(format!("{seed:?}"), "Secret(..)");
    let code = link_code(&commitment(&R), checked.id(), &R).unwrap();
    assert_eq!(format!("{code:?}"), "Secret(..)");
}

#[test]
fn every_error_has_a_text_of_its_own_without_a_number() {
    let texts = [
        Error::Refused,
        Error::OverBudget,
        Error::Malformed,
        Error::NotSigned,
        Error::NotOwn,
        Error::Commitment,
        Error::Randomness,
        Error::Failed,
        Error::Open,
    ]
    .map(|error| error.to_string());
    for (i, text) in texts.iter().enumerate() {
        assert!(!text.is_empty() && !text.contains(|c: char| c.is_ascii_digit()));
        assert!(!texts[..i].contains(text), "{text}");
    }
}

proptest! {
    #[test]
    fn every_binding_comes_back(
        install_id: [u8; 16],
        account_uuid: [u8; 16],
        aik_pub: [u8; 32],
        recovery_pub: [u8; 32],
        created: u64,
        seed: [u8; 32],
    ) {
        let binding = EnrolmentBinding { install_id, account_uuid, aik_pub, recovery_pub, created };
        let key = SigningKey::from_seed(&seed);
        let object = sign_binding(&binding, &key).unwrap();
        let read = read_binding(&object, &key.public_half(), &mut covers(&object, 5));
        prop_assert!(read.unwrap() == binding);
    }

    #[test]
    fn every_descriptor_comes_back(
        install_id: [u8; 16],
        name in "[ -~äß木]{1,21}",
        host in "([a-z0-9-]{1,20}\\.){0,3}[a-z-][a-z0-9-]{0,20}",
        port in 1u16..,
        tailnet: bool,
        roster_fingerprint: [u8; 32],
        created: u64,
    ) {
        let base = base_address(&host, port).unwrap();
        let mode = if tailnet { Mode::Tailnet } else { Mode::Public };
        let name = &name;
        let descriptor =
            Descriptor { install_id, name, base: &base, mode, roster_fingerprint, created };
        let object = sign_descriptor(&descriptor, &key()).unwrap();
        let read = read_descriptor(&object, &key().public_half(), &mut covers(&object, 6));
        prop_assert!(read.unwrap() == descriptor);
    }

    #[test]
    fn every_hand_over_and_its_approval_come_back(
        install_id: [u8; 16],
        account_uuid: [u8; 16],
        device_id: [u8; 16],
        device_pub: [u8; 32],
        fill: u8,
        list: Vec<u8>,
        r: [u8; 32],
    ) {
        let member = Member { install_id, account_uuid };
        let handover =
            Handover { member, device_id, device_pub, handover_pub: [fill; 1216] };
        let (object, id) = sign_handover(&handover, &key()).unwrap();
        let public = key().public_half();
        let read = read_handover(&object, &public, &member, &mut covers(&object, 5)).unwrap();
        prop_assert!(*read.handover() == handover);
        prop_assert!(*read.id() == id);
        let code = |id| link_code(&commitment(&r), id, &r).unwrap().to_vec();
        prop_assert_eq!(code(&id), code(read.id()));
        let approval = Approval { handover: &id, list: &list, sealed: &[fill; SEALED_LEN] };
        let object = sign_approval(&approval, &key()).unwrap();
        let checked = check_approval(&object, &public, &approval, &mut covers(&object, 5));
        prop_assert_eq!(checked, Ok(()));
    }

    /// Whatever the bytes are, no reader panics or takes them.
    #[test]
    fn no_other_bytes_are_an_object(mut bytes: Vec<u8>, labelled: bool) {
        for case in cases() {
            if labelled {
                bytes = [case.label.as_bytes(), &bytes].concat();
            }
            prop_assert!(case.read(&bytes).is_err());
        }
    }
}
