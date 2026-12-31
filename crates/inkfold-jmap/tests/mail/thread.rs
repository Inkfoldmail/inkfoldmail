//! `Thread/get`.

use crate::mailbox::two;
use crate::vault::{Vault, error, hint_text, id};

#[test]
fn the_example_of_scr_061() {
    let vault = Vault::new();
    two(&vault);
    let older = vault.deliver(1, 1);
    let newer = vault.deliver(1, 2);
    // The hint of the example of SCR-061, section 4.
    let hint = "ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g";
    let bytes = [
        0x89, 0xe3, 0x74, 0x6f, 0x44, 0x25, 0x79, 0x04, 0x2f, 0xd8, 0xd9, 0x33, 0xb6, 0xd2, 0xab,
        0xfe, 0x42, 0xe9, 0x3b, 0x9a, 0x16, 0x69, 0x1d, 0xb4, 0x8c, 0x3c, 0xfd, 0xa0, 0xd3, 0xbb,
        0x83, 0x98,
    ];
    assert_eq!(hint_text(bytes), hint);
    vault.hint(1, &[newer, older], bytes);
    let account = id(1);
    let call = format!(r#"["Thread/get",{{"accountId":"{account}","ids":["{hint}"]}},"c0"]"#);
    let expected = format!(
        r#"["Thread/get",{{"accountId":"{account}","list":[{{"id":"{hint}","emailIds":["e1","e2"]}}],"notFound":[]}},"c0"]"#
    );
    assert_eq!(vault.request(1, &[call]), expected);
}

#[test]
fn each_member_alone_and_ids_once_and_in_order() {
    let vault = Vault::new();
    two(&vault);
    let email = vault.deliver(1, 1);
    let second = vault.deliver(1, 1);
    vault.hint(1, &[email], [200; 32]);
    vault.hint(1, &[second], [1; 32]);
    let (low, high) = (hint_text([1; 32]), hint_text([200; 32]));
    let (no_low, no_high) = (hint_text([0; 32]), hint_text([255; 32]));
    let answer = |more: &str| {
        let answer = vault.answer(1, "Thread/get", more);
        answer.split_once(r#""list":"#).unwrap().1.to_owned()
    };
    let asked = format!(r#","ids":["{no_high}","{high}","{low}","{no_low}","{high}","{no_high}"]"#);
    let not_found = format!(r#""notFound":["{no_low}","{no_high}"]}}"#);
    let both = format!(
        r#"[{{"id":"{low}","emailIds":["e2"]}},{{"id":"{high}","emailIds":["e1"]}}],{not_found}"#
    );
    assert_eq!(answer(&asked), both);
    assert_eq!(answer(&format!(r#"{asked},"properties":null"#)), both);
    let ids_only = format!(r#"[{{"id":"{low}"}},{{"id":"{high}"}}],{not_found}"#);
    for properties in [r#"[]"#, r#"["id","id"]"#] {
        let more = format!(r#"{asked},"properties":{properties}"#);
        assert_eq!(answer(&more), ids_only, "{properties}");
    }
    let more = format!(r#"{asked},"properties":["emailIds"]"#);
    assert_eq!(answer(&more), both);
    assert_eq!(answer(r#","ids":[]"#), r#"[],"notFound":[]}"#);
    assert_eq!(
        vault.call(1, "Thread/get", r#","ids":null"#),
        error("invalidArguments")
    );
}

#[test]
fn threads_are_grouped_by_their_hint() {
    let vault = Vault::new();
    two(&vault);
    // All in one hour but the last: equal hours go by id, and the oldest is the one that is left out.
    let mut emails: Vec<i64> = (0..1_024).map(|_| vault.deliver(1, 5)).collect();
    emails.push(vault.deliver(1, 4));
    vault.hint(1, &emails[..1_024], [3; 32]);
    let asked = format!(r#","ids":["{}"]"#, hint_text([3; 32]));
    let listed = |from: i64, to: i64| {
        let ids: Vec<String> = (from..=to)
            .map(|id| format!(r#""{}""#, email(id)))
            .collect();
        format!(r#""emailIds":[{}]}}],"notFound":[]}}"#, ids.join(","))
    };
    let answer = vault.answer(1, "Thread/get", &asked);
    assert!(answer.ends_with(&listed(1, 1_024)), "{answer}");
    // The 1,025th is older than all, so it is the one that is cut.
    vault.hint(1, &emails[1_024..], [3; 32]);
    let answer = vault.answer(1, "Thread/get", &asked);
    assert!(answer.ends_with(&listed(1, 1_024)), "{answer}");
}

fn email(mut number: i64) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut text = String::new();
    while number > 0 {
        text.insert(0, char::from(DIGITS[usize::try_from(number % 32).unwrap()]));
        number /= 32;
    }
    format!("e{text}")
}
