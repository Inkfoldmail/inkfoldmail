//! `Mailbox/changes` and `EncryptedEmail/changes`.

use std::collections::BTreeSet;

use inkfold_wire::{Changes, EmailId, MailboxId, read};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

use crate::mailbox::two;
use crate::vault::{Vault, budget, error, id};

#[test]
fn the_examples_of_scr_061() {
    let vault = Vault::new();
    two(&vault);
    let account = id(1);
    let call = format!(r#"["Mailbox/changes",{{"accountId":"{account}","sinceState":"s0"}},"c1"]"#);
    let expected = format!(
        r#"["Mailbox/changes",{{"accountId":"{account}","oldState":"s0","newState":"s2","hasMoreChanges":false,"created":["m1","m2"],"updated":[],"destroyed":[]}},"c1"]"#
    );
    assert_eq!(vault.request(1, &[call]), expected);

    let email = vault.deliver(1, 1);
    vault.keyword(1, email, "$seen", true);
    let expected = format!(
        r#"{{"accountId":"{account}","oldState":"s1","newState":"s2","hasMoreChanges":false,"created":[],"updated":["e1"],"destroyed":[]}}"#
    );
    let more = r#","sinceState":"s1","maxChanges":100"#;
    assert_eq!(vault.answer(1, "EncryptedEmail/changes", more), expected);
    assert!(
        vault
            .answer(
                1,
                "EncryptedEmail/changes",
                r#","sinceState":"s0","maxChanges":null"#
            )
            .contains(r#""created":["e1"],"updated":[]"#)
    );
}

#[test]
fn an_empty_page_can_have_more() {
    let vault = Vault::new();
    two(&vault);
    let gone = vault.mailbox(1, None, None);
    vault.change_mailboxes(1, &[], &[gone]);
    vault.change_mailboxes(1, &[(1, 5)], &[]);
    // The create and the destroy of m3 fill the page; the update of m1 is left.
    let answer = vault.answer(1, "Mailbox/changes", r#","sinceState":"s2","maxChanges":2"#);
    let expected =
        r#""newState":"s4","hasMoreChanges":true,"created":[],"updated":[],"destroyed":[]}"#;
    assert!(answer.ends_with(expected), "{answer}");
}

#[test]
fn the_bounds_of_changes() {
    let vault = Vault::new();
    vault.account(1);
    let ids: Vec<i64> = (0..256).map(|_| vault.mailbox(1, None, None)).collect();
    let page = |more: &str| {
        let answer = vault.answer(1, "Mailbox/changes", more);
        let answer: Changes<MailboxId> = read(answer.as_bytes(), &mut budget()).unwrap();
        (
            answer.new_state.get(),
            answer.has_more_changes,
            answer.updated.len(),
        )
    };
    // 16 times 256 changes: 4,096 of them after s256.
    for round in 1..=16 {
        let sorts: Vec<_> = ids.iter().map(|&id| (id, round)).collect();
        vault.change_mailboxes(1, &sorts, &[]);
    }
    let since = r#","sinceState":"s80""#;
    let whole = (4_352, false, 256);
    for max in ["", r#","maxChanges":null"#, r#","maxChanges":5000"#] {
        assert_eq!(page(&format!("{since}{max}")), whole, "{max}");
    }
    vault.change_mailboxes(1, &[(1, 99)], &[]);
    let cut = (4_352, true, 256);
    for max in ["", r#","maxChanges":5000"#, r#","maxChanges":4096"#] {
        assert_eq!(page(&format!("{since}{max}")), cut, "{max}");
    }
    assert_eq!(page(&format!(r#"{since},"maxChanges":1"#)), (257, true, 1));
    assert_eq!(
        vault.call(1, "Mailbox/changes", &format!(r#"{since},"maxChanges":0"#)),
        error("invalidArguments")
    );
    // s0 is a valid start, and a state that the vault has not reached is none.
    assert_eq!(page(r#","sinceState":"s0","maxChanges":1"#), (1, true, 0));
    assert_eq!(
        vault.call(1, "Mailbox/changes", r#","sinceState":"s1000000""#),
        error("cannotCalculateChanges")
    );
}

#[derive(Clone, Debug)]
enum Step {
    Deliver,
    Keyword(prop::sample::Index, bool),
    Create,
    Sort(prop::sample::Index),
    Destroy(prop::sample::Index),
    Follow(u8),
}

fn step() -> impl Strategy<Value = Step> {
    use prop::sample::Index;
    prop_oneof![
        Just(Step::Deliver),
        (any::<Index>(), any::<bool>()).prop_map(|(at, set)| Step::Keyword(at, set)),
        Just(Step::Create),
        any::<Index>().prop_map(Step::Sort),
        any::<Index>().prop_map(Step::Destroy),
        (1_u8..=5).prop_map(Step::Follow),
    ]
}

/// What a client holds of one type.
#[derive(Default)]
struct Client {
    state: u64,
    ids: BTreeSet<String>,
}

impl Client {
    /// Applies every page from where it stands, with pages of `max`.
    fn follow(&mut self, vault: &Vault, method: &str, max: u8) {
        loop {
            let since = format!(
                r#","sinceState":"{}","maxChanges":{max}"#,
                state(self.state)
            );
            let answer = vault.answer(1, method, &since);
            let (new_state, more, created, updated, destroyed) = if method == "Mailbox/changes" {
                let page: Changes<MailboxId> = read(answer.as_bytes(), &mut budget()).unwrap();
                let of = |ids: Vec<MailboxId>| {
                    ids.into_iter()
                        .map(|id| format!("m{}", id.get()))
                        .collect::<Vec<_>>()
                };
                (
                    page.new_state,
                    page.has_more_changes,
                    of(page.created),
                    of(page.updated),
                    of(page.destroyed),
                )
            } else {
                let page: Changes<EmailId> = read(answer.as_bytes(), &mut budget()).unwrap();
                let of = |ids: Vec<EmailId>| {
                    ids.into_iter()
                        .map(|id| format!("e{}", id.get()))
                        .collect::<Vec<_>>()
                };
                (
                    page.new_state,
                    page.has_more_changes,
                    of(page.created),
                    of(page.updated),
                    of(page.destroyed),
                )
            };
            for id in created {
                assert!(self.ids.insert(id), "created twice");
            }
            for id in updated {
                assert!(self.ids.contains(&id), "updated before it was there");
            }
            for id in destroyed {
                assert!(self.ids.remove(&id), "destroyed before it was there");
            }
            self.state = u64::try_from(new_state.get()).unwrap();
            if !more {
                return;
            }
        }
    }
}

/// The text of a state. The numbers here stay below 32 × 32.
fn state(number: u64) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let low = char::from(DIGITS[usize::try_from(number % 32).unwrap()]);
    match number / 32 {
        0 => format!("s{low}"),
        high => format!(
            "s{}{low}",
            char::from(DIGITS[usize::try_from(high).unwrap()])
        ),
    }
}

/// The ids of a list, written as decimal numbers so that they compare with what the client holds.
fn listed(answer: &str, method: &str) -> BTreeSet<String> {
    let mut budget = budget();
    if method == "Mailbox/get" {
        let answer: inkfold_wire::MailboxGetAnswer = read(answer.as_bytes(), &mut budget).unwrap();
        let list = answer.list.into_iter();
        list.map(|m| format!("m{}", m.id.get())).collect()
    } else {
        let answer: inkfold_wire::EmailQueryAnswer = read(answer.as_bytes(), &mut budget).unwrap();
        let ids = answer.ids.into_iter();
        ids.map(|id| format!("e{}", id.get())).collect()
    }
}

#[test]
fn a_client_that_follows_the_changes_ends_equal() {
    let config = Config {
        cases: 24,
        failure_persistence: None,
        ..Config::default()
    };
    let steps = prop::collection::vec(step(), 1..24);
    TestRunner::new(config)
        .run(&steps, |steps| {
            let vault = Vault::new();
            two(&vault);
            let mut mailboxes = Client::default();
            let mut mail = Client::default();
            let mut emails = Vec::new();
            let mut plain: Vec<i64> = Vec::new();
            for step in steps {
                match step {
                    Step::Deliver => emails.push(vault.deliver(1, 1)),
                    Step::Keyword(at, set) if !emails.is_empty() => {
                        vault.keyword(1, emails[at.index(emails.len())], "$seen", set);
                    }
                    Step::Create => plain.push(vault.mailbox(1, None, None)),
                    Step::Sort(at) if !plain.is_empty() => {
                        vault.change_mailboxes(1, &[(plain[at.index(plain.len())], 7)], &[]);
                    }
                    Step::Destroy(at) if !plain.is_empty() => {
                        let gone = plain.remove(at.index(plain.len()));
                        vault.change_mailboxes(1, &[], &[gone]);
                    }
                    Step::Follow(max) => {
                        mailboxes.follow(&vault, "Mailbox/changes", max);
                        mail.follow(&vault, "EncryptedEmail/changes", max);
                    }
                    _ => {}
                }
            }
            mailboxes.follow(&vault, "Mailbox/changes", 2);
            mail.follow(&vault, "EncryptedEmail/changes", 2);
            let get = vault.answer(1, "Mailbox/get", r#","ids":null,"properties":[]"#);
            prop_assert_eq!(&mailboxes.ids, &listed(&get, "Mailbox/get"));
            let query = vault.answer(1, "EncryptedEmail/query", "");
            prop_assert_eq!(&mail.ids, &listed(&query, "EncryptedEmail/query"));
            Ok(())
        })
        .unwrap();
}
