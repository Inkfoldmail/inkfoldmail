//! `Quota/get` (card T47a). The expected bytes are typed from SCR-061, section 8.

use crate::vault::{self, Vault, error};

/// The answer for this account with these objects and unknown ids, as JSON texts.
fn answer(account: u8, list: &str, not_found: &str) -> String {
    let account = vault::id(account);
    format!(r#"{{"accountId":"{account}","list":[{list}],"notFound":[{not_found}]}}"#)
}

fn get(vault: &Vault, more: &str) -> String {
    vault.answer(1, "Quota/get", more)
}

const WHOLE: &str = r#"{"id":"singleton","used":0,"hardLimit":5368709120}"#;

#[test]
fn the_example_of_scr_061_section_8() {
    let vault = Vault::new();
    vault.account_with_limit(1, 5_368_709_120);
    for more in [r#","ids":null"#, r#","ids":["singleton"]"#] {
        assert_eq!(get(&vault, more), answer(1, WHOLE, ""), "{more}");
    }
}

#[test]
fn each_property_alone() {
    let vault = Vault::new();
    vault.account_with_limit(1, 5_368_709_120);
    for (properties, object) in [
        (r#"["id"]"#, r#"{"id":"singleton"}"#),
        (r#"["used"]"#, r#"{"id":"singleton","used":0}"#),
        (
            r#"["hardLimit","hardLimit"]"#,
            r#"{"id":"singleton","hardLimit":5368709120}"#,
        ),
        ("[]", r#"{"id":"singleton"}"#),
        ("null", WHOLE),
    ] {
        let more = format!(r#","ids":null,"properties":{properties}"#);
        assert_eq!(get(&vault, &more), answer(1, object, ""), "{properties}");
    }
}

#[test]
fn an_id_other_than_singleton_is_not_found() {
    let vault = Vault::new();
    vault.account_with_limit(1, 5_368_709_120);
    for (ids, list, not_found) in [
        (r#"["other"]"#, "", r#""other""#),
        (
            r#"["b","singleton","a","b","singleton"]"#,
            WHOLE,
            r#""a","b""#,
        ),
        ("[]", "", ""),
    ] {
        let more = format!(r#","ids":{ids}"#);
        assert_eq!(get(&vault, &more), answer(1, list, not_found), "{ids}");
    }
}

#[test]
fn after_a_delivery_used_is_the_stored_size() {
    let vault = Vault::new();
    vault.account(1);
    vault.mailbox(1, Some("inbox"), None);
    // A delivery of the test: a body of 4 bytes, `pkesk` of 5, `envelope` of 8 and `routing` of 7.
    for (hour, used) in [(10, 24), (11, 48)] {
        vault.deliver(1, hour);
        let object = format!(r#"{{"id":"singleton","used":{used}}}"#);
        let more = r#","ids":null,"properties":["used"]"#;
        assert_eq!(get(&vault, more), answer(1, &object, ""));
    }
}

#[test]
fn inv_11_each_account_sees_its_own_quota() {
    let vault = Vault::new();
    vault.account_with_limit(1, 5_368_709_120);
    vault.account_with_limit(2, 1_000);
    vault.mailbox(2, Some("inbox"), None);
    vault.deliver(2, 10);
    let other = vault.files(2);
    let asked = vault.asked_accounts().len();

    assert_eq!(get(&vault, r#","ids":null"#), answer(1, WHOLE, ""));
    let opened = vault.asked_accounts().split_off(asked);
    assert!(opened.iter().all(|&account| account == 1), "{opened:?}");
    assert!(vault.files(2) == other, "a file of account 2 changed");
    let theirs = r#"{"id":"singleton","used":24,"hardLimit":1000}"#;
    assert_eq!(
        vault.answer(2, "Quota/get", r#","ids":null"#),
        answer(2, theirs, "")
    );
}

#[test]
fn quota_bad_arguments_come_first() {
    let vault = Vault::new();
    vault.account(1);
    for more in [
        "",
        r#","ids":null,"unknown":1"#,
        r##","#ids":{"resultOf":"c0","name":"Quota/get","path":"/ids"}"##,
        r##","ids":null,"#properties":{"resultOf":"c0","name":"Quota/get","path":"/x"}"##,
        r#","ids":["not an id"]"#,
        r#","ids":null,"properties":["size"]"#,
    ] {
        let before = vault.asked();
        let answer = vault.call(1, "Quota/get", more);
        assert_eq!(answer, error("invalidArguments"), "{more}");
        assert_eq!(vault.asked(), before, "the store was asked: {more}");
    }
}

/// A limit of 2^53 can be stored, and no integer of the wire holds it.
#[test]
fn a_stored_limit_without_a_form_is_our_fault() {
    let vault = Vault::new();
    vault.account_with_limit(1, 1 << 53);
    let whole = vault.call(1, "Quota/get", r#","ids":null"#);
    assert_eq!(whole, error("serverFail"));
    // Who does not ask for it is served.
    let more = r#","ids":null,"properties":["used"]"#;
    let used = r#"{"id":"singleton","used":0}"#;
    assert_eq!(get(&vault, more), answer(1, used, ""));
}
