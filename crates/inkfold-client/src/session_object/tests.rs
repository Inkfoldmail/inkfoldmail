use super::*;
use crate::calls::tests::blocks;
use crate::testing::BASE;

const SCR_060: &str = include_str!("../../../../scr/060-http-binding.md");

fn example() -> String {
    blocks(SCR_060)
        .into_iter()
        .find(|block| block.starts_with(r#"{"capabilities""#))
        .unwrap()
}

fn check(session: &SessionObject) {
    assert_eq!(session.username, "alice");
    assert!(session.submission && session.crypto && session.admin);
    assert_eq!(session.core.unwrap().max_size_upload.get(), 75_497_472);
    assert_eq!(session.max_delayed_send.unwrap().get(), 604_800);
    assert!(session.websocket.as_ref().unwrap().supports_push);
    assert_eq!(session.api_url, "https://vault.example.org/jmap");
}

#[test]
fn the_session_of_060_is_read() {
    check(&SessionObject::read(example().as_bytes(), BASE).unwrap());
}

/// R14: a member at the start of every object of the Session, and new capabilities.
#[test]
fn members_that_are_not_known_are_passed_over_at_every_level() {
    let extended = example()
        .replace("{}", r#"{"later":1}"#)
        .replace(r#"{""#, r#"{"urn:later":{"a":[1]},""#)
        // The map of accounts has ids as its keys.
        .replace(r#""accounts":{"urn:later":{"a":[1]},"#, r#""accounts":{"#);
    assert_ne!(extended, example());
    check(&SessionObject::read(extended.as_bytes(), BASE).unwrap());
}

#[test]
fn a_server_without_a_capability_is_read() {
    let small = example()
        .replace(r#""urn:ietf:params:jmap:submission":{},"#, "")
        .replace(r#""urn:x-inkfoldmail:admin":{}},"#, "");
    let small = small.replace(
        r#""urn:x-inkfoldmail:crypto":{},"accounts""#,
        r#""urn:x-inkfoldmail:crypto":{}},"accounts""#,
    );
    let session = SessionObject::read(small.as_bytes(), BASE).unwrap();
    assert!(!session.submission && !session.admin && session.crypto);
}

#[test]
fn no_account_or_two_is_a_fault() {
    let two = example().replace(
        r#""accounts":{"#,
        r#""accounts":{"ffffffff-0405-0607-0809-0a0b0c0d0e0f":{"accountCapabilities":{}},"#,
    );
    assert!(SessionObject::read(two.as_bytes(), BASE).is_err());
    let start = example().find(r#""accounts":{"#).unwrap();
    let end = example().find(r#","primaryAccounts""#).unwrap();
    let mut none = example();
    none.replace_range(start..end, r#""accounts":{}"#);
    assert!(SessionObject::read(none.as_bytes(), BASE).is_err());
    assert!(SessionObject::read(b"{}", BASE).is_err());
}

#[test]
fn an_api_url_elsewhere_is_a_fault() {
    let path = "https://vault.example.org/jmap\"";
    for other in [
        "https://evil.example.org/jmap\"",
        "https://vault.example.org/jmap/\"",
        "https://vault.example.org/api\"",
    ] {
        let changed = example().replace(path, other);
        assert_ne!(changed, example());
        assert!(SessionObject::read(changed.as_bytes(), BASE).is_err());
    }
}
