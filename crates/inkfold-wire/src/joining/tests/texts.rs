//! The two example texts are printed by `scr/069-device-list-bytes.py`, which is not our code.

use core::num::NonZeroU16;

use proptest::prelude::*;

use super::AMPLE;
use crate::{AccountId, Budget, Error, FixedBytes, Host, InviteText, LinkText};

const INVITE: &str = "inkfoldmail://enrol?v=1&h=vault.example.org&port=443&mode=tailnet&spki=LXEWQrcmsEQBYnyp-6wy9chTD7GQPMTbAiWHF5IaSIE&iid=oaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaE&inst=EBESExQVFhcYGRobHB0eHw&acc=AAECAwQFBgcICQoLDA0ODw&ck=oqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqI&s=QEFCQ0RFRkdISUpLTE1OTw";
const LINK: &str = "inkfoldmail://link?v=1&h=vault.example.org&port=443&mode=tailnet&spki=LXEWQrcmsEQBYnyp-6wy9chTD7GQPMTbAiWHF5IaSIE&inst=EBESExQVFhcYGRobHB0eHw&acc=AAECAwQFBgcICQoLDA0ODw&aik=sbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbE&c=qT5kM0QJD0Y5XxOVfWSJVC7b8FjuMb45W7RwkEY9-JA&s=UFFSU1RVVldYWVpbXF1eXw";

/// The SHA-256 of `x`.
const SPKI: [u8; 32] = [
    0x2d, 0x71, 0x16, 0x42, 0xb7, 0x26, 0xb0, 0x44, 0x01, 0x62, 0x7c, 0xa9, 0xfb, 0xac, 0x32, 0xf5,
    0xc8, 0x53, 0x0f, 0xb1, 0x90, 0x3c, 0xc4, 0xdb, 0x02, 0x25, 0x87, 0x17, 0x92, 0x1a, 0x48, 0x81,
];
/// The `c` of SCR-071.
const COMMITMENT: [u8; 32] = [
    0xa9, 0x3e, 0x64, 0x33, 0x44, 0x09, 0x0f, 0x46, 0x39, 0x5f, 0x13, 0x95, 0x7d, 0x64, 0x89, 0x54,
    0x2e, 0xdb, 0xf0, 0x58, 0xee, 0x31, 0xbe, 0x39, 0x5b, 0xb4, 0x70, 0x90, 0x46, 0x3d, 0xf8, 0x90,
];

/// 16 bytes that count up.
fn from(first: u8) -> [u8; 16] {
    let mut next = first;
    [(); 16].map(|()| {
        let byte = next;
        next = next.wrapping_add(1);
        byte
    })
}

fn host(text: &str) -> Host {
    Host::try_from(text.to_owned()).ok().unwrap()
}

fn invite() -> InviteText {
    InviteText {
        host: host("vault.example.org"),
        port: NonZeroU16::new(443).unwrap(),
        spki: FixedBytes(SPKI),
        identity_key: FixedBytes([0xa1; 32]),
        install_id: FixedBytes(from(0x10)),
        account_id: AccountId(from(0)),
        roster_fingerprint: FixedBytes([0xa2; 32]),
    }
}

fn link() -> LinkText {
    LinkText {
        host: host("vault.example.org"),
        port: NonZeroU16::new(443).unwrap(),
        spki: FixedBytes(SPKI),
        install_id: FixedBytes(from(0x10)),
        account_id: AccountId(from(0)),
        aik: FixedBytes([0xb1; 32]),
        commitment: FixedBytes(COMMITMENT),
    }
}

/// The text again after it was read, by whichever of the two readers takes it. No text has two.
fn again(text: &str) -> Result<String, Error> {
    let mut written = String::new();
    let mut secret = [7; 16];
    let invite = InviteText::read(text, &mut secret, &mut AMPLE.clone());
    if let Ok(value) = &invite {
        value.write(&secret, &mut written)?;
    } else {
        assert_eq!(secret, [0; 16], "a refused text leaves nothing: {text}");
    }
    let mut secret = [7; 16];
    match LinkText::read(text, &mut secret, &mut AMPLE.clone()) {
        Ok(value) => {
            assert!(invite.is_err());
            value.write(&secret, &mut written)?;
        }
        Err(error) => {
            assert_eq!(secret, [0; 16], "a refused text leaves nothing: {text}");
            invite.map_err(|_| error)?;
        }
    }
    Ok(written)
}

fn assert_refused(text: &str) {
    assert_eq!(again(text), Err(Error::WrongShape), "{text}");
}

#[test]
fn the_examples_are_read_and_written_byte_for_byte() {
    assert_eq!((INVITE.len(), LINK.len()), (289, 287));
    let mut secret = [0; 16];
    let read = InviteText::read(INVITE, &mut secret, &mut AMPLE.clone());
    assert!(read == Ok(invite()));
    assert_eq!(secret, from(0x40));
    let read = LinkText::read(LINK, &mut secret, &mut AMPLE.clone());
    assert!(read == Ok(link()));
    assert_eq!(secret, from(0x50));

    // What stood in the memory of the caller stays.
    let mut out = "a".to_owned();
    assert_eq!(invite().write(&from(0x40), &mut out), Ok(()));
    assert_eq!(out.strip_prefix('a'), Some(INVITE));
    let mut out = String::new();
    assert_eq!(link().write(&from(0x50), &mut out), Ok(()));
    assert_eq!(out, LINK);
}

#[test]
fn a_text_takes_its_length_out_of_the_budget() {
    let left = |text: &str, bytes| {
        let mut budget = Budget {
            bytes,
            items: 0,
            depth: 0,
        };
        let mut secret = [7; 16];
        let error = InviteText::read(text, &mut secret, &mut budget).err();
        assert_eq!(error.is_some(), secret == [0; 16]);
        (error, budget.bytes)
    };
    assert_eq!(left(INVITE, 290), (None, 1));
    assert_eq!(left(INVITE, 289), (None, 0));
    assert_eq!(left(INVITE, 288), (Some(Error::BytesSpent), 288));
    assert_eq!(left("abc", 5), (Some(Error::WrongShape), 2));
}

#[test]
fn a_member_missing_twice_unknown_or_in_another_place_is_refused() {
    for text in [INVITE, LINK] {
        assert_eq!(again(text).as_deref(), Ok(text));
        let (start, members) = text.split_once('?').unwrap();
        let members: Vec<_> = members.split('&').collect();
        let with = |members: &[&str]| format!("{start}?{}", members.join("&"));
        for at in 0..members.len() {
            let (mut missing, mut twice, mut empty) =
                (members.clone(), members.clone(), members.clone());
            let member = missing.remove(at);
            assert_refused(&with(&missing));
            twice.insert(at, member);
            assert_refused(&with(&twice));
            let mut last = members.clone();
            last.push(member);
            assert_refused(&with(&last));
            let (name, value) = member.split_once('=').unwrap();
            let nothing = format!("{name}=");
            empty[at] = &nothing;
            assert_refused(&with(&empty));
            for other in [
                format!("{}={value}", name.to_uppercase()),
                format!("x{name}={value}"),
                format!("{name}={value}="),
                format!("{name}= {value}"),
                format!("{name}={value}A"),
                format!("{name}%3D{value}"),
                name.to_owned(),
            ] {
                // A host may have one letter more.
                if name != "h" || !other.ends_with('A') || !other.starts_with("h=") {
                    let mut changed = members.clone();
                    changed[at] = &other;
                    assert_refused(&with(&changed));
                }
            }
            for unknown in ["", "x=1", "v=1"] {
                let mut more = members.clone();
                more.insert(at, unknown);
                assert_refused(&with(&more));
            }
            if at > 0 {
                let mut turned = members.clone();
                turned.swap(at - 1, at);
                assert_refused(&with(&turned));
            }
        }
        for end in ["&", "#", "&x=1", " ", "\n", "="] {
            assert_refused(&format!("{text}{end}"));
        }
    }
}

#[test]
fn another_scheme_version_or_mode_is_refused() {
    for text in [INVITE, LINK] {
        for (part, other) in [
            ("inkfoldmail://", "https://"),
            ("inkfoldmail://", "INKFOLDMAIL://"),
            ("inkfoldmail://", " inkfoldmail://"),
            ("inkfoldmail://", "inkfoldmail:"),
            ("?v=1", "/?v=1"),
            ("v=1", "v=2"),
            ("v=1", "v=01"),
            ("mode=tailnet", "mode=public"),
            ("mode=tailnet", "mode=Tailnet"),
        ] {
            assert_refused(&text.replacen(part, other, 1));
        }
    }
    // SCR-070, decision 2: "Never an `https` link."
    assert_refused(&INVITE.replace(
        "inkfoldmail://enrol?",
        "https://vault.example.org/.well-known/inkfoldmail/enrol#",
    ));
    assert_refused(&INVITE.replace("://enrol", "://link"));
    assert_refused(&LINK.replace("://link", "://enrol"));
    assert_refused("");
}

#[test]
fn a_port_has_one_spelling() {
    let with = |port: &str| INVITE.replace("port=443", &format!("port={port}"));
    for port in ["1", "80", "8443", "65535"] {
        let text = with(port);
        assert_eq!(again(&text).as_deref(), Ok(text.as_str()));
    }
    for port in [
        "0", "0443", "+443", "-1", "65536", "443 ", "4_43", "0x1", "４",
    ] {
        assert_refused(&with(port));
    }
}

/// SCR-101, point 3.
#[test]
fn a_host_is_a_name_and_no_address() {
    let long = |count: u8| (0..count).map(|_| 'a').collect::<String>();
    for text in [
        "a",
        "az-09.x",
        "xn--a.example",
        "1.a",
        "a.0x7f",
        "a.1b",
        "a.-",
    ] {
        assert_eq!(host(text).get(), text);
        let text = INVITE.replace("vault.example.org", text);
        assert_eq!(again(&text).as_deref(), Ok(text.as_str()));
    }
    assert_eq!(host(&long(253)).get(), long(253));
    for text in [
        "",
        "A",
        "a_b",
        "[::1]",
        "a:1",
        "a%2e",
        "a b",
        "é",
        "a/",
        "a&b",
        "`",
        "{",
        ".",
        ".a",
        "a.",
        "a..b",
        "100.64.0.1",
        "010.0.0.1",
        "a.1",
        "1",
        "127",
        &long(254),
    ] {
        let error = Host::try_from(text.to_owned()).err();
        assert_eq!(error, Some(Error::WrongShape), "{text}");
        assert_refused(&INVITE.replace("vault.example.org", text));
        assert_refused(&LINK.replace("vault.example.org", text));
    }
}

/// 16 bytes are 22 letters with 4 bits too many, and 32 are 43 with 2 too many.
#[test]
fn a_member_whose_unused_last_bits_are_not_zero_is_refused() {
    for text in [INVITE, LINK] {
        let (address, bytes) = text.split_once("&spki=").unwrap();
        let bytes: Vec<_> = bytes.split('&').collect();
        for (at, member) in bytes.iter().enumerate() {
            let (rest, last) = member.split_at(member.len() - 1);
            // The next letter of the alphabet has the lowest bit set.
            let other = format!("{rest}{}", char::from(last.as_bytes()[0] + 1));
            let mut changed = bytes.clone();
            changed[at] = &other;
            assert_refused(&format!("{address}&spki={}", changed.join("&")));
        }
    }
}

#[test]
fn a_string_without_room_is_given_its_room_once() {
    let mut out = String::new();
    assert_eq!(invite().write(&from(0x40), &mut out), Ok(()));
    // 267 letters stand before the secret: a string that had grown for it would have twice their room.
    assert!((289..534).contains(&out.capacity()));
}

/// The table of SCR-101, point 3.
#[test]
fn a_text_has_at_most_512_bytes() {
    for (text, port, most) in [
        (INVITE, "1", 242_u8),
        (INVITE, "443", 240),
        (INVITE, "65535", 238),
        (LINK, "1", 244),
        (LINK, "443", 242),
        (LINK, "65535", 240),
    ] {
        let with = |count: u8| {
            let host: String = (0..count).map(|_| 'a').collect();
            text.replace(
                "h=vault.example.org&port=443",
                &format!("h={host}&port={port}"),
            )
        };
        assert_eq!(with(most).len(), 512);
        assert_eq!(again(&with(most)), Ok(with(most)));
        assert_refused(&with(most + 1));
    }
    let long = |count: u8| host(&(0..count).map(|_| 'a').collect::<String>());
    let mut out = "a".to_owned();
    let mut invite = invite();
    invite.host = long(241);
    let written = invite.write(&[0; 16], &mut out);
    assert_eq!(written, Err(Error::Unwritable));
    let mut link = link();
    link.host = long(243);
    let written = link.write(&[0; 16], &mut out);
    assert_eq!(written, Err(Error::Unwritable));
    assert_eq!(out, "a");
}

/// 16 bytes are 22 letters, and the last letter has 4 bits too many.
#[test]
fn a_secret_has_one_spelling() {
    let with = |secret: &str| INVITE.replace("QEFCQ0RFRkdISUpLTE1OTw", secret);
    for secret in [
        "AAAAAAAAAAAAAAAAAAAAAA",
        "_____________________w",
        "-_-_-_-_-_-_-_-_-_-_-Q",
        "azAZ09azAZ09azAZ09azAg",
    ] {
        let text = with(secret);
        assert_eq!(again(&text).as_deref(), Ok(text.as_str()));
    }
    for secret in [
        "",
        "QEFCQ0RFRkdISUpLTE1OT",
        "QEFCQ0RFRkdISUpLTE1OTwA",
        "QEFCQ0RFRkdISUpLTE1OTx",
        "QEFCQ0RFRkdISUpLTE1OTw==",
        "QEFCQ0RFRkdISUpLTE1OT/",
        "+EFCQ0RFRkdISUpLTE1OTw",
        "QEFCQ0RFRkdISUpLTE1é",
    ] {
        assert_refused(&with(secret));
    }
}

proptest! {
    #[test]
    fn a_text_written_and_read_again_is_the_same(
        name in r"([a-z0-9-]{1,9}\.){0,5}[a-z-][a-z0-9-]{0,9}",
        port in 1..=u16::MAX,
        (one, two, three) in any::<([u8; 32], [u8; 32], [u8; 32])>(),
        (install, account, secret) in any::<([u8; 16], [u8; 16], [u8; 16])>(),
    ) {
        let port = NonZeroU16::new(port).unwrap();
        let (install_id, account_id) = (FixedBytes(install), AccountId(account));
        let invite = InviteText {
            host: host(&name),
            port,
            spki: FixedBytes(one),
            identity_key: FixedBytes(two),
            install_id: install_id.clone(),
            account_id,
            roster_fingerprint: FixedBytes(three),
        };
        let link = LinkText {
            host: host(&name),
            port,
            spki: FixedBytes(one),
            install_id,
            account_id,
            aik: FixedBytes(two),
            commitment: FixedBytes(three),
        };
        let mut found = [0; 16];
        let mut text = String::new();
        prop_assert_eq!(invite.write(&secret, &mut text), Ok(()));
        // The other way through the type for bytes, which is tested by itself.
        let last = format!("&s={}", FixedBytes(secret).to_text());
        prop_assert!(text.ends_with(&last));
        prop_assert!(InviteText::read(&text, &mut found, &mut AMPLE.clone()) == Ok(invite));
        prop_assert_eq!(found, secret);
        let mut text = String::new();
        prop_assert_eq!(link.write(&secret, &mut text), Ok(()));
        prop_assert!(LinkText::read(&text, &mut found, &mut AMPLE.clone()) == Ok(link));
        prop_assert_eq!(found, secret);
    }

    /// Whatever is read is the text that would be written.
    #[test]
    fn inv_5_a_text_with_other_letters_is_refused_or_has_one_spelling(
        of_invite in any::<bool>(),
        at in 0..289_u16,
        other in "[ -~]",
    ) {
        let text = if of_invite { INVITE } else { LINK };
        let mut place = 0;
        let changed: String = text.chars().map(|letter| {
            place += 1;
            if place == at { other.chars().next().unwrap_or(letter) } else { letter }
        }).collect();
        if let Ok(written) = again(&changed) {
            prop_assert_eq!(written, changed);
        }
    }

    #[test]
    fn inv_5_no_text_makes_a_reader_panic(text in any::<String>()) {
        prop_assert!(again(&text).is_err());
        let text = format!("inkfoldmail://enrol?v=1&{text}");
        prop_assert!(again(&text).is_err());
    }
}
