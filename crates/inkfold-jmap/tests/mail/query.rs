//! `EncryptedEmail/query`.

use inkfold_store::Edit;
use inkfold_wire::{EmailQueryAnswer, read};

use crate::mailbox::two;
use crate::vault::{Vault, budget, error, id, patch};

fn query(vault: &Vault, more: &str) -> EmailQueryAnswer {
    let answer = vault.answer(1, "EncryptedEmail/query", more);
    read(answer.as_bytes(), &mut budget()).unwrap()
}

fn ids(vault: &Vault, more: &str) -> Vec<i64> {
    let answer = query(vault, more);
    answer
        .ids
        .into_iter()
        .map(inkfold_wire::EmailId::get)
        .collect()
}

#[test]
fn the_example_of_scr_061() {
    let vault = Vault::new();
    two(&vault);
    for _ in 0..17 {
        vault.deliver(1, 1);
    }
    let account = id(1);
    let call = format!(
        r#"["EncryptedEmail/query",{{"accountId":"{account}","filter":{{"inMailbox":"m1","notKeyword":"$seen"}},"limit":0,"calculateTotal":true}},"c0"]"#
    );
    let expected = format!(
        r#"["EncryptedEmail/query",{{"accountId":"{account}","queryState":"sH","canCalculateChanges":false,"position":0,"ids":[],"total":17}},"c0"]"#
    );
    assert_eq!(vault.request(1, &[call]), expected);
}

#[test]
fn the_limit_of_a_query() {
    let vault = Vault::new();
    two(&vault);
    for _ in 0..300 {
        vault.deliver(1, 1);
    }
    let cases = [
        ("", 256, Some(256)),
        (r#","limit":null"#, 256, Some(256)),
        (r#","limit":0"#, 0, None),
        (r#","limit":1"#, 1, None),
        (r#","limit":256"#, 256, None),
        (r#","limit":257"#, 256, Some(256)),
    ];
    for (more, how_many, limit) in cases {
        let answer = query(&vault, more);
        assert_eq!(answer.ids.len(), how_many, "{more}");
        assert_eq!(
            answer.limit.map(inkfold_wire::UnsignedInt::get),
            limit,
            "{more}"
        );
        assert!(answer.total.is_none(), "{more}");
    }
}

#[test]
fn the_filters_of_a_query() {
    let vault = Vault::new();
    two(&vault);
    let junk = 2;
    // e1 to e4 at the hours 10, 20, 20 and 30.
    for hour in [10, 20, 20, 30] {
        vault.deliver(1, hour);
    }
    vault.keyword(1, 2, "$seen", true);
    vault.keyword(1, 3, "$flagged", true);
    vault.patch(1, &[(4, patch(None, Some((junk, true)), Edit::Keep))]);
    let filter = |filter: &str| ids(&vault, &format!(r#","filter":{filter}"#));
    assert_eq!(ids(&vault, ""), [4, 3, 2, 1]);
    assert!(query(&vault, "").total.is_none());
    assert_eq!(filter("null"), [4, 3, 2, 1]);
    assert_eq!(filter("{}"), [4, 3, 2, 1]);
    assert_eq!(filter(r#"{"inMailbox":"m2"}"#), [4]);
    assert_eq!(filter(r#"{"inMailbox":"m9"}"#), [0_i64; 0]);
    assert_eq!(filter(r#"{"hasKeyword":"$seen"}"#), [2]);
    assert_eq!(filter(r#"{"notKeyword":"$seen"}"#), [4, 3, 1]);
    assert_eq!(filter(r#"{"afterHour":20}"#), [4, 3, 2]);
    assert_eq!(filter(r#"{"beforeHour":20}"#), [1]);
    assert_eq!(filter(r#"{"afterHour":20,"beforeHour":30}"#), [3, 2]);
    assert_eq!(
        filter(
            r#"{"inMailbox":"m1","hasKeyword":"$flagged","notKeyword":"$seen","afterHour":20,"beforeHour":21}"#
        ),
        [3]
    );
    let sort = |ascending: bool| {
        format!(r#","sort":[{{"property":"receivedHour","isAscending":{ascending}}}]"#)
    };
    assert_eq!(ids(&vault, r#","sort":null"#), [4, 3, 2, 1]);
    assert_eq!(ids(&vault, &sort(false)), [4, 3, 2, 1]);
    assert_eq!(ids(&vault, &sort(true)), [1, 2, 3, 4]);
    assert_eq!(ids(&vault, r#","position":1"#), [3, 2, 1]);
    assert_eq!(ids(&vault, r#","position":4"#), [0_i64; 0]);
    let answer = query(&vault, r#","position":9,"calculateTotal":true"#);
    assert_eq!(
        (
            answer.position.get(),
            answer.total.map(inkfold_wire::UnsignedInt::get)
        ),
        (9, Some(4))
    );
    assert!(query(&vault, r#","calculateTotal":false"#).total.is_none());
    for more in [
        r#","position":-1"#,
        r#","position":null"#,
        r#","sort":[]"#,
        r#","filter":{"operator":"OR"}"#,
    ] {
        assert_eq!(
            vault.call(1, "EncryptedEmail/query", more),
            error("invalidArguments"),
            "{more}"
        );
    }
}

#[test]
fn a_state_that_changed_between_two_pages_shows() {
    let vault = Vault::new();
    two(&vault);
    vault.deliver(1, 1);
    vault.deliver(1, 1);
    let first = query(&vault, r#","limit":1"#);
    vault.deliver(1, 1);
    let second = query(&vault, r#","position":1,"limit":1"#);
    assert_eq!(first.query_state.get(), 2);
    assert_eq!(second.query_state.get(), 3);
}
