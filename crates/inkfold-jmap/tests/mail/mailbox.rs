//! `Mailbox/get`.

use inkfold_store::NewMailbox;

use crate::vault::{Vault, error, id};

fn named(vault: &Vault, role: Option<&str>, enc_name: &[u8], sort: i64) -> i64 {
    let new = NewMailbox {
        role,
        enc_name,
        parent: None,
        sort,
    };
    vault.create_mailbox(1, new)
}

/// The inbox and the junk mailbox of the examples of SCR-061, section 2.
pub(crate) fn two(vault: &Vault) {
    vault.account(1);
    named(vault, Some("inbox"), &[1, 2, 3], 0);
    named(vault, Some("junk"), &[4, 5, 6], 1);
}

#[test]
fn the_example_of_scr_061() {
    let vault = Vault::new();
    two(&vault);
    let account = id(1);
    let call = format!(
        r#"["Mailbox/get",{{"accountId":"{account}","ids":null,"properties":["role","encName","parentId","sort"]}},"c0"]"#
    );
    let expected = format!(
        r#"["Mailbox/get",{{"accountId":"{account}","state":"s2","list":[{{"id":"m1","role":"inbox","encName":"AQID","parentId":null,"sort":0}},{{"id":"m2","role":"junk","encName":"BAUG","parentId":null,"sort":1}}],"notFound":[]}},"c0"]"#
    );
    assert_eq!(vault.request(1, &[call]), expected);
}

#[test]
fn each_member_alone() {
    let vault = Vault::new();
    two(&vault);
    // m3 has no role and a parent; m1 has a role and no parent.
    vault.mailbox(1, None, Some(1));
    let cases = [
        (
            "",
            r#""role":null,"encName":"bmFtZQ","parentId":"m1","sort":0"#,
        ),
        (
            r#","properties":null"#,
            r#""role":null,"encName":"bmFtZQ","parentId":"m1","sort":0"#,
        ),
        (r#","properties":[]"#, ""),
        (r#","properties":["id"]"#, ""),
        (r#","properties":["role","role"]"#, r#""role":null"#),
        (r#","properties":["encName"]"#, r#""encName":"bmFtZQ""#),
        (r#","properties":["parentId"]"#, r#""parentId":"m1""#),
        (r#","properties":["sort"]"#, r#""sort":0"#),
    ];
    for (properties, members) in cases {
        let comma = if members.is_empty() { "" } else { "," };
        let expected = format!(r#""list":[{{"id":"m3"{comma}{members}}}],"notFound":[]}}"#);
        let answer = vault.answer(1, "Mailbox/get", &format!(r#","ids":["m3"]{properties}"#));
        assert!(answer.ends_with(&expected), "{properties}: {answer}");
    }
    let answer = vault.answer(
        1,
        "Mailbox/get",
        r#","ids":["m1"],"properties":["role","parentId"]"#,
    );
    assert!(answer.contains(r#"[{"id":"m1","role":"inbox","parentId":null}]"#));
}

#[test]
fn ids_are_answered_once_and_in_order() {
    let vault = Vault::new();
    vault.account(1);
    for _ in 0..32 {
        vault.mailbox(1, None, None);
    }
    let ids = |ids: &str| {
        let more = format!(r#","ids":{ids},"properties":[]"#);
        let answer = vault.answer(1, "Mailbox/get", &more);
        answer.split_once(r#""list":"#).unwrap().1.to_owned()
    };
    // m10 is the 32nd and mV the 31st: by number, not by the text and not as they were asked for.
    assert_eq!(
        ids(r#"["m20","m10","mV","m1V","m10","m1","m1V"]"#),
        r#"[{"id":"m1"},{"id":"mV"},{"id":"m10"}],"notFound":["m1V","m20"]}"#
    );
    assert_eq!(ids("[]"), r#"[],"notFound":[]}"#);
    let all = ids("null");
    assert!(all.starts_with(r#"[{"id":"m1"},{"id":"m2"},"#), "{all}");
    assert_eq!(all.matches(r#"{"id":"#).count(), 32);
    assert!(all.ends_with(r#"{"id":"m10"}],"notFound":[]}"#));
}

#[test]
fn a_stored_value_without_a_form_is_our_fault() {
    let vault = Vault::new();
    vault.account(1);
    vault.mailbox(1, Some("spam"), None);
    assert_eq!(
        vault.call(1, "Mailbox/get", r#","ids":null"#),
        error("serverFail")
    );
    assert_eq!(
        vault.call(1, "Mailbox/get", r#","ids":["m1"],"properties":["role"]"#),
        error("serverFail")
    );
    // What is not asked for is not turned into its type.
    let answer = vault.answer(1, "Mailbox/get", r#","ids":null,"properties":["sort"]"#);
    assert!(answer.contains(r#"[{"id":"m1","sort":0}]"#), "{answer}");
}
