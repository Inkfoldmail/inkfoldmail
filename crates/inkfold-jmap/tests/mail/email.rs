//! `EncryptedEmail/get` (SCR-061, sections 3 and 3.2).

use std::thread;

use inkfold_store::{Edit, NewMailbox};
use inkfold_wire::{State, write};

use crate::mailbox::two;
use crate::vault::{Fields, Vault, error, hint_text, id};

const GET: &str = "EncryptedEmail/get";
/// SCR-061, 3.2.
const MOST: usize = 8_388_608;
/// Half of the most that `pkesk` and `envelope` may have together (SCR-054). 699,051 characters.
const HALF: usize = 524_288;
const KEYWORDS: [&str; 5] = ["$seen", "$flagged", "$answered", "$forwarded", "$draft"];
/// The `edgeSig` of the example of SCR-061, 3.2, and its `routing`.
const EDGE_SIG: [u8; 64] = [
    0x1a, 0x5b, 0xec, 0xb2, 0x71, 0xa2, 0x68, 0x84, 0x34, 0x68, 0xf3, 0x2b, 0x0e, 0xbe, 0x2e, 0xee,
    0x94, 0xa6, 0xfe, 0xa6, 0xf0, 0xb8, 0x83, 0x2e, 0x1d, 0x03, 0xc7, 0x84, 0x54, 0xe1, 0x17, 0x62,
    0x55, 0xc2, 0x92, 0xce, 0xf6, 0x4b, 0xb2, 0xcc, 0x73, 0x65, 0x8d, 0x0a, 0x1b, 0x77, 0x19, 0x50,
    0x6e, 0x6f, 0x7c, 0x06, 0xfb, 0x1a, 0x02, 0x66, 0x10, 0x13, 0xbc, 0xb2, 0xf9, 0xe5, 0xa9, 0xf4,
];
const ROUTING: [u8; 39] = [
    0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
    0x0f, 0x00, 0x00, 0x07, 0x8a, 0x20, 0x02, 0xe2, 0xfc, 0xb4, 0x99, 0x13, 0xca, 0x02, 0xad, 0x33,
    0x9f, 0xfd, 0x0c, 0xb2, 0x12, 0x9a, 0xe2,
];
const ROUTING_TEXT: &str = "AQABAgMEBQYHCAkKCwwNDg8AAAeKIALi_LSZE8oCrTOf_QyyEpri";
const EDGE_SIG_TEXT: &str =
    "GlvssnGiaIQ0aPMrDr4u7pSm_qbwuIMuHQPHhFThF2JVwpLO9kuyzHNljQobdxlQbm98BvsaAmYQE7yy-eWp9A";

fn large(vault: &Vault, account: u8, pkesk: usize, envelope: usize) -> i64 {
    let fields = Fields {
        pkesk: &vec![1; pkesk],
        envelope: &vec![2; envelope],
        routing: &ROUTING,
        edge_sig: EDGE_SIG,
        hour: 494_112,
        bucket: 2,
        epoch: 1,
    };
    vault.deliver_fields(account, &fields)
}

fn small(vault: &Vault, account: u8) -> i64 {
    large(vault, account, 3, 3)
}

/// An id as it stands on the wire: `e` and the number in base 32.
fn e(mut number: i64) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut text = String::new();
    while number > 0 {
        text.insert(0, char::from(DIGITS[usize::try_from(number % 32).unwrap()]));
        number /= 32;
    }
    format!("e{text}")
}

fn ids(numbers: &[i64]) -> String {
    let ids: Vec<String> = numbers.iter().map(|&n| format!(r#""{}""#, e(n))).collect();
    format!(r#","ids":[{}]"#, ids.join(","))
}

fn not_found_of(answer: &str) -> &str {
    answer.split_once(r#""notFound":"#).unwrap().1
}

fn list_of(answer: &str) -> &str {
    let list = answer.split_once(r#""list":"#).unwrap().1;
    list.rsplit_once(r#","notFound":"#).unwrap().0
}

#[test]
fn the_example_of_scr_061_section_3_2() {
    let vault = Vault::new();
    two(&vault);
    let fields = Fields {
        pkesk: &[0xc1, 0xc1, 0x4c],
        envelope: &[0x56, 0x45, 0x01],
        routing: &ROUTING,
        edge_sig: EDGE_SIG,
        hour: 494_112,
        bucket: 2,
        epoch: 1,
    };
    let email = vault.deliver_fields(1, &fields);
    vault.keyword(1, email, "$seen", true);
    let account = id(1);
    let properties = r#"["blobId","pkesk","envelope","routing","edgeSig","sealEpoch","mailboxIds","keywords","receivedHour","sizeBucket","threadHint"]"#;
    let call = format!(
        r#"["{GET}",{{"accountId":"{account}","ids":["e1","e9"],"properties":{properties}}},"c0"]"#
    );
    let expected = format!(
        r#"["{GET}",{{"accountId":"{account}","state":"s2","list":[{{"id":"e1","blobId":"01000000000000000000000000000000","pkesk":"wcFM","envelope":"VkUB","routing":"{ROUTING_TEXT}","edgeSig":"{EDGE_SIG_TEXT}","sealEpoch":1,"mailboxIds":{{"m1":true}},"keywords":{{"$seen":true}},"receivedHour":494112,"sizeBucket":2,"threadHint":null}}],"notFound":["e9"]}},"c0"]"#
    );
    assert_eq!(vault.request(1, &[call]), expected);
}

#[test]
fn each_member_alone() {
    let vault = Vault::new();
    two(&vault);
    let email = small(&vault, 1);
    let second = small(&vault, 1);
    vault.hint(1, &[second], [7; 32]);
    for keyword in KEYWORDS {
        vault.keyword(1, second, keyword, true);
    }
    let answer = |number: i64, properties: &str| {
        let more = format!(r#"{},"properties":{properties}"#, ids(&[number]));
        let answer = vault.answer(1, GET, &more);
        list_of(&answer).to_owned()
    };
    let hint = hint_text([7; 32]);
    let all_keywords =
        r#"{"$seen":true,"$flagged":true,"$answered":true,"$forwarded":true,"$draft":true}"#;
    let members = [
        ("blobId", r#""02000000000000000000000000000000""#.to_owned()),
        ("pkesk", r#""AQEB""#.to_owned()),
        ("envelope", r#""AgIC""#.to_owned()),
        ("routing", format!(r#""{ROUTING_TEXT}""#)),
        ("edgeSig", format!(r#""{EDGE_SIG_TEXT}""#)),
        ("sealEpoch", "1".to_owned()),
        ("mailboxIds", r#"{"m1":true}"#.to_owned()),
        ("keywords", all_keywords.to_owned()),
        ("receivedHour", "494112".to_owned()),
        ("sizeBucket", "2".to_owned()),
        ("threadHint", format!(r#""{hint}""#)),
    ];
    for (name, value) in &members {
        let expected = format!(r#"[{{"id":"e2","{name}":{value}}}]"#);
        assert_eq!(answer(second, &format!(r#"["{name}"]"#)), expected);
    }
    let all: Vec<String> = members
        .iter()
        .map(|(name, value)| format!(r#""{name}":{value}"#))
        .collect();
    let all = format!(r#"[{{"id":"e2",{}}}]"#, all.join(","));
    assert_eq!(answer(second, "null"), all);
    let absent = vault.answer(1, GET, &ids(&[second]));
    assert_eq!(list_of(&absent), all);
    for properties in ["[]", r#"["id","id"]"#] {
        assert_eq!(answer(second, properties), r#"[{"id":"e2"}]"#);
    }
    // A message that nothing was done to.
    assert_eq!(
        answer(email, r#"["keywords","threadHint","keywords"]"#),
        r#"[{"id":"e1","keywords":{},"threadHint":null}]"#
    );
}

#[test]
fn ids_are_answered_once_and_in_order() {
    let vault = Vault::new();
    two(&vault);
    for _ in 0..32 {
        small(&vault, 1);
    }
    let more = format!(r#"{},"properties":[]"#, ids(&[40, 32, 31, 32, 39, 1, 40]));
    let answer = vault.answer(1, GET, &more);
    assert_eq!(
        list_of(&answer),
        r#"[{"id":"e1"},{"id":"eV"},{"id":"e10"}]"#
    );
    assert_eq!(not_found_of(&answer), r#"["e17","e18"]}"#);
    let answer = vault.answer(1, GET, r#","ids":[]"#);
    assert!(answer.ends_with(r#""list":[],"notFound":[]}"#), "{answer}");
}

#[test]
fn six_of_the_largest_are_too_much_and_five_are_not() {
    let vault = Vault::new();
    two(&vault);
    let six: Vec<i64> = (0..6).map(|_| large(&vault, 1, HALF, HALF)).collect();
    let call = |numbers: &[i64], more: &str| vault.call(1, GET, &format!("{}{more}", ids(numbers)));
    let ran = |entry: String| entry.starts_with(&format!(r#"["{GET}","#));
    assert_eq!(call(&six, ""), error("requestTooLarge"));
    assert!(ran(call(&six[..5], "")));
    assert!(ran(call(&six[..1], "")));
    assert!(ran(call(&six, r#","properties":["routing","keywords"]"#)));
    // One of the two large members is half as much: what is not asked for is not read, nor counted.
    assert!(ran(call(&six, r#","properties":["pkesk"]"#)));
    assert!(ran(call(&six, r#","properties":["envelope"]"#)));
    // The five and one that is not there: the ids that are asked for count, not the messages that are found.
    let mut missing = six[..5].to_vec();
    missing.push(99);
    assert!(ran(call(&missing, "")));
}

#[test]
fn the_whole_answer_counts() {
    let vault = Vault::new();
    two(&vault);
    let five: Vec<i64> = (0..5).map(|_| large(&vault, 1, HALF, HALF)).collect();
    let with = |sixth: i64| {
        let mut numbers = five.clone();
        numbers.push(sixth);
        vault.call(1, GET, &ids(&numbers))
    };
    let written = |entry: &str| {
        let head = format!(r#"["{GET}","#);
        entry.strip_prefix(&head).unwrap().len() - r#","c0"]"#.len()
    };
    // The sixth is made so long that the whole answer has the most bytes that pass. `n` bytes are
    // (4n + 2) / 3 characters. The envelope is given a length to which one more byte adds one character, not two:
    // its characters are 2 or 3 more than a multiple of 4. `pkesk` takes up the rest.
    let probe = large(&vault, 1, 3, 3);
    let base = written(&with(probe));
    let characters = MOST - base + 4;
    let (pkesk, characters) = match characters % 4 {
        0 | 1 => (4, characters - 2),
        _ => (3, characters),
    };
    let envelope = characters * 3 / 4;
    assert_ne!(envelope % 3, 0);
    let exact = large(&vault, 1, pkesk, envelope);
    assert_eq!(written(&with(exact)), MOST);
    let above = large(&vault, 1, pkesk, envelope + 1);
    // One byte more is one character more: 8,388,609.
    assert_eq!(with(above), error("requestTooLarge"));
    // The two large members of those six stay below the most, so the store has let them through.
    let both = 5 * 2 * 699_051 + (4 * pkesk).div_ceil(3) + (4 * (envelope + 1)).div_ceil(3);
    assert!(both <= MOST, "{both}");
}

/// The store is given the most too, so that it says no before a row is read: the keyword without a form is
/// never met.
#[test]
fn the_store_says_no_before_it_reads() {
    let vault = Vault::new();
    two(&vault);
    let six: Vec<i64> = (0..6).map(|_| large(&vault, 1, HALF, HALF)).collect();
    vault.keyword(1, six[0], "$secret", true);
    assert_eq!(vault.call(1, GET, &ids(&six)), error("requestTooLarge"));
}

#[test]
fn a_later_call_is_not_run_after_a_long_answer() {
    let vault = Vault::new();
    two(&vault);
    let five: Vec<i64> = (0..5).map(|_| large(&vault, 1, HALF, HALF)).collect();
    let account = id(1);
    let calls: Vec<String> = (0..3)
        .map(|n| {
            format!(
                r#"["{GET}",{{"accountId":"{account}"{}}},"c{n}"]"#,
                ids(&five)
            )
        })
        .collect();
    // What one call takes from the pool.
    let before = vault.asked();
    vault.request(1, &calls[..1]);
    let one = vault.asked() - before;
    let before = vault.asked();
    let response = vault.request(1, &calls);
    assert!(response.ends_with(r#",["error",{"type":"requestTooLarge"},"c2"]"#));
    assert_eq!(response.matches(r#""list":"#).count(), 2);
    assert_eq!(
        vault.asked() - before,
        2 * one,
        "the third did not reach the store"
    );
}

#[test]
fn the_routing_bytes_come_back_as_stored() {
    let vault = Vault::new();
    two(&vault);
    // Neither the hour nor the bucket in these bytes is that of the columns.
    let routing = [0xff; 39];
    let fields = Fields {
        pkesk: b"p",
        envelope: b"e",
        routing: &routing,
        edge_sig: EDGE_SIG,
        hour: 5,
        bucket: 1,
        epoch: 1,
    };
    let email = vault.deliver_fields(1, &fields);
    let more = format!(
        r#"{},"properties":["routing","receivedHour","sizeBucket"]"#,
        ids(&[email])
    );
    let answer = vault.answer(1, GET, &more);
    let expected = format!(
        r#"[{{"id":"e1","routing":"{}","receivedHour":5,"sizeBucket":1}}]"#,
        "_".repeat(52)
    );
    assert_eq!(list_of(&answer), expected);
}

#[test]
fn the_seal_epoch_comes_back_as_stored() {
    let vault = Vault::new();
    two(&vault);
    let fields = Fields {
        pkesk: b"p",
        envelope: b"e",
        routing: &ROUTING,
        edge_sig: EDGE_SIG,
        hour: 5,
        bucket: 1,
        epoch: u32::MAX,
    };
    let email = vault.deliver_fields(1, &fields);
    let more = format!(r#"{},"properties":["sealEpoch"]"#, ids(&[email]));
    let answer = vault.answer(1, GET, &more);
    assert_eq!(list_of(&answer), r#"[{"id":"e1","sealEpoch":4294967295}]"#);
}

#[test]
fn an_answer_is_from_one_moment() {
    let vault = Vault::new();
    two(&vault);
    let first = small(&vault, 1);
    let text = |n: i64| String::from_utf8(write(&State::try_from(n).unwrap()).unwrap()).unwrap();
    let asked = ids(&(1..=61).collect::<Vec<_>>());
    let more = format!(r#"{asked},"properties":["keywords"]"#);
    thread::scope(|scope| {
        // Three changes in turn: the keyword is set, it is taken away, a message arrives.
        let writer = scope.spawn(|| {
            for _ in 0..20 {
                vault.keyword(1, first, "$seen", true);
                vault.keyword(1, first, "$seen", false);
                small(&vault, 1);
            }
        });
        loop {
            let done = writer.is_finished();
            let answer = vault.answer(1, GET, &more);
            let changes = (0..=60)
                .find(|n| answer.contains(&format!(r#""state":{},"#, text(n + 1))))
                .unwrap();
            let found = usize::try_from(changes / 3 + 1).unwrap();
            assert_eq!(answer.matches(r#"{"id":"#).count(), found, "{answer}");
            assert_eq!(answer.contains("$seen"), changes % 3 == 1, "{answer}");
            if done {
                break;
            }
        }
    });
}

/// A keyword outside the five can be stored. It is our fault only for who asks for it.
#[test]
fn a_stored_value_without_a_form_is_our_fault() {
    let vault = Vault::new();
    two(&vault);
    let email = small(&vault, 1);
    vault.keyword(1, email, "$secret", true);
    assert_eq!(vault.call(1, GET, &ids(&[email])), error("serverFail"));
    let keywords = format!(r#"{},"properties":["keywords"]"#, ids(&[email]));
    assert_eq!(vault.call(1, GET, &keywords), error("serverFail"));
    let others = format!(r#"{},"properties":["mailboxIds"]"#, ids(&[email]));
    let answer = vault.answer(1, GET, &others);
    assert_eq!(
        list_of(&answer),
        r#"[{"id":"e1","mailboxIds":{"m1":true}}]"#
    );
}

#[test]
fn every_mailbox_of_a_message_is_in_mailbox_ids() {
    let vault = Vault::new();
    two(&vault);
    let email = small(&vault, 1);
    let other = vault.create_mailbox(
        1,
        NewMailbox {
            role: None,
            enc_name: b"name",
            parent: None,
            sort: 0,
        },
    );
    let patch = crate::vault::patch(None, Some((other, true)), Edit::Keep);
    vault.patch(1, &[(email, patch)]);
    let more = format!(r#"{},"properties":["mailboxIds"]"#, ids(&[email]));
    let answer = vault.answer(1, GET, &more);
    let expected = format!(r#"[{{"id":"e1","mailboxIds":{{"m1":true,"m{other}":true}}}}]"#);
    assert_eq!(list_of(&answer), expected);
}

#[test]
fn bad_arguments_come_first() {
    let vault = Vault::new();
    vault.account(1);
    let before = vault.asked();
    let reference = r##","#ids":{"resultOf":"c0","name":"EncryptedEmail/query","path":"/ids"}"##;
    let bad = [
        String::new(),
        r#","ids":null"#.to_owned(),
        r#","ids":["m1"]"#.to_owned(),
        r#","ids":[],"unknown":1"#.to_owned(),
        format!(r#","ids":[]{reference}"#),
        r#","ids":[],"properties":["size"]"#.to_owned(),
    ];
    for more in bad {
        assert_eq!(
            vault.call(1, GET, &more),
            error("invalidArguments"),
            "{more}"
        );
    }
    assert_eq!(vault.asked(), before, "the store is not asked");
}

#[test]
fn inv_7_a_failure_shows_nothing() {
    let vault = Vault::new();
    two(&vault);
    let damaged = small(&vault, 1);
    vault.keyword(1, damaged, "$secret", true);
    let large: Vec<i64> = (0..6).map(|_| large(&vault, 1, HALF, HALF)).collect();
    for (more, kind) in [
        (ids(&[damaged]), "serverFail"),
        (ids(&large), "requestTooLarge"),
        (r#","ids":["secret"]"#.to_owned(), "invalidArguments"),
    ] {
        assert_eq!(vault.call(1, GET, &more), error(kind), "{kind}");
    }
}

#[test]
fn inv_11_mail_of_another_account_is_not_there() {
    let vault = Vault::new();
    two(&vault);
    vault.account(2);
    vault.mailbox(2, Some("inbox"), None);
    small(&vault, 1);
    small(&vault, 2);
    let theirs = small(&vault, 2);
    let before = vault.files(2);
    let asked = vault.asked_accounts().len();
    let answer = vault.answer(1, GET, &ids(&[theirs]));
    // The same bytes as for an id that nobody has.
    assert_eq!(
        answer.replace(&e(theirs), "X"),
        vault.answer(1, GET, &ids(&[99])).replace(&e(99), "X")
    );
    assert!(answer.ends_with(&format!(r#""list":[],"notFound":["{}"]}}"#, e(theirs))));
    assert!(vault.asked_accounts()[asked..].iter().all(|&a| a == 1));
    assert_eq!(vault.files(2), before);
}
