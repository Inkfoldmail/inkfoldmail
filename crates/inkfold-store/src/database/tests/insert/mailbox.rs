//! The mailboxes of a user, and how a `/set` runs, on real files and on both sources.

use super::doors::mailboxes;
use super::*;
use MailboxRefused::{
    Circle, HasChild, HasMail, NoSuchParent, NotFound, Protected, RoleTaken, TooMany, WillDestroy,
};

/// The mailboxes of `account`, in the form of `mailboxes`.
const FRESH: &str = "1|inbox|01|0,2|junk|02|0 1|1|1,2|2|1 2";

/// A mailbox without a role.
pub(super) fn named(enc_name: &[u8]) -> NewMailbox<'_> {
    NewMailbox {
        role: None,
        enc_name,
        parent: None,
        sort: 0,
    }
}

fn below(parent: i64) -> NewMailbox<'static> {
    NewMailbox {
        parent: Some(parent),
        ..named(b"x")
    }
}

fn with_role(role: &str) -> NewMailbox<'_> {
    NewMailbox {
        role: Some(role),
        ..named(b"x")
    }
}

const KEEP: MailboxPatch<'_> = MailboxPatch {
    enc_name: None,
    parent: Edit::Keep,
    sort: None,
};

fn sorted(sort: i64) -> MailboxPatch<'static> {
    MailboxPatch {
        sort: Some(sort),
        ..KEEP
    }
}

fn moved(parent: i64) -> MailboxPatch<'static> {
    MailboxPatch {
        parent: Edit::Set(parent),
        ..KEEP
    }
}

/// The states, and what became of each entry.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Done {
    states: [i64; 2],
    created: Vec<Result<i64, MailboxRefused>>,
    updated: Vec<Result<(), MailboxRefused>>,
    destroyed: Vec<Result<(), MailboxRefused>>,
}

fn copy(done: &SetDone<MailboxRefused>) -> Done {
    Done {
        states: [done.old_state, done.new_state],
        created: done.created.clone(),
        updated: done.updated.clone(),
        destroyed: done.destroyed.clone(),
    }
}

fn try_set(store: &AccountStore, set: &MailboxSet<'_>) -> Result<Done, StoreError> {
    let done = store.set_mailboxes(ALICE, set, |done| Some(copy(done)));
    done.map(Option::unwrap)
}

fn set(store: &AccountStore, set: &MailboxSet<'_>) -> Done {
    try_set(store, set).unwrap()
}

fn create(store: &AccountStore, new: NewMailbox<'_>) -> Result<i64, MailboxRefused> {
    let create = &[new];
    set(store, &MailboxSet { create, ..NOTHING }).created[0]
}

fn update(store: &AccountStore, id: i64, patch: MailboxPatch<'_>) -> Result<(), MailboxRefused> {
    let update = &[(id, patch)];
    set(store, &MailboxSet { update, ..NOTHING }).updated[0]
}

fn destroy(store: &AccountStore, id: i64) -> Result<(), MailboxRefused> {
    let destroy = &[id];
    set(store, &MailboxSet { destroy, ..NOTHING }).destroyed[0]
}

/// The log of type 1 above the two first entries. It has no gap, and it ends at the state.
fn log(data: &Data) -> Vec<(i64, i64)> {
    let conn = data.connection();
    let sql = "SELECT change_id, item_id, op FROM changelog WHERE type=1 ORDER BY 1";
    let mut statement = conn.prepare(sql).unwrap();
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))
        .unwrap();
    let rows: Vec<(i64, _)> = rows.map(Result::unwrap).collect();
    let last: i64 = text(&conn, "SELECT last_change FROM state WHERE type=1")
        .parse()
        .unwrap();
    assert!(rows.iter().map(|row| row.0).eq(1..=last), "{rows:?} {last}");
    rows.into_iter().skip(2).map(|row| row.1).collect()
}

#[test]
fn mailboxes_are_read_as_they_were_set() {
    on_both(|data, source| {
        let store = data.on(source);
        let sent = NewMailbox {
            role: Some("sent"),
            enc_name: &[0, 255],
            parent: Some(1),
            sort: 7,
        };
        let create = &[sent, named(b"a"), named(b"b")];
        let done = set(&store, &MailboxSet { create, ..NOTHING });
        assert_eq!(
            (done.states, done.created),
            ([2, 5], vec![Ok(3), Ok(4), Ok(5)])
        );
        let patch = MailboxPatch {
            enc_name: Some(b"new"),
            parent: Edit::Clear,
            sort: Some(9),
        };
        assert_eq!(update(&store, 3, patch), Ok(()));
        assert_eq!(update(&store, 4, moved(3)), Ok(()));
        assert_eq!(update(&store, 5, sorted(i64::from(i32::MAX))), Ok(()));
        let found = store.mailboxes(ALICE).ok().unwrap();
        assert_eq!(found.state, 8);
        let rows: Vec<_> = found
            .list
            .iter()
            .map(|m| (m.id, m.role.as_deref(), &m.enc_name[..], m.parent, m.sort))
            .collect();
        let expected: [(i64, _, &[u8], _, _); 5] = [
            (1, Some("inbox"), &[1], None, 0),
            (2, Some("junk"), &[2], None, 0),
            (3, Some("sent"), b"new", None, 9),
            (4, None, b"a", Some(3), 0),
            (5, None, b"b", None, 2_147_483_647),
        ];
        assert_eq!(rows, expected);
        // Nothing is charged for them.
        assert_eq!(store.usage(ALICE).ok().unwrap().used, 0);
    });
}

/// A change between the two reads would show rows that the state does not know.
#[test]
fn mailboxes_and_their_state_are_read_together() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let other = data.on(source);
        // Settled now: neither could empty the log beside the reader below.
        drop(store.writer(ALICE).unwrap());
        drop(other.writer(ALICE).unwrap());
        meanwhile(&mut store, Step::Ask, move || {
            assert_eq!(create(&other, named(b"x")), Ok(3));
        });
        for (state, count) in [(2, 2), (3, 3)] {
            let found = store.mailboxes(ALICE).ok().unwrap();
            assert_eq!((found.state, found.list.len()), (state, count));
        }
    });
}

#[test]
fn a_create_gets_the_first_refusal_that_holds() {
    on_both(|data, source| {
        let store = data.on(source);
        let wrong = |role, parent| NewMailbox {
            role,
            ..below(parent)
        };
        let (taken, gone) = (Some("inbox"), 77);
        for (new, most, refused) in [
            (named(b"x"), 2, TooMany),
            (wrong(taken, 1), 2, TooMany),
            (wrong(None, gone), 2, TooMany),
            (wrong(taken, gone), 0, TooMany),
            (wrong(taken, 1), 3, RoleTaken),
            (wrong(taken, gone), 3, RoleTaken),
            (wrong(None, gone), 3, NoSuchParent),
        ] {
            let create = &[new];
            let done = set(
                &store,
                &MailboxSet {
                    create,
                    most,
                    ..NOTHING
                },
            );
            assert_eq!((done.states, done.created), ([2, 2], vec![Err(refused)]));
            assert_eq!(mailboxes(data), FRESH);
        }
    });
}

#[test]
fn an_update_gets_the_first_refusal_that_holds() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(create(&store, below(1)), Ok(3));
        let before = mailboxes(data);
        for (id, parent, destroy, refused) in [
            (77, 1, &[][..], NotFound),
            (77, 78, &[77], NotFound),
            (1, 2, &[1], WillDestroy),
            (1, 78, &[1], WillDestroy),
            (1, 3, &[1], WillDestroy),
            (1, 78, &[], NoSuchParent),
            (1, 3, &[], Circle),
        ] {
            let update = &[(id, moved(parent))];
            let set = MailboxSet {
                update,
                destroy,
                ..NOTHING
            };
            let done = super::mailbox::set(&store, &set);
            assert_eq!(done.updated, [Err(refused)]);
            assert_eq!(mailboxes(data), before);
        }
    });
}

#[test]
fn a_destroy_gets_the_first_refusal_that_holds() {
    on_both(|data, source| {
        let store = data.on(source);
        // The inbox has a child and mail, the junk mailbox has nothing. 3 has a child and mail, 4 only mail.
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        for (parent, id) in [(1, 3), (3, 4)] {
            assert_eq!(create(&store, below(parent)), Ok(id));
            data.sql(&format!("INSERT INTO email_mailbox VALUES(1,{id})"));
        }
        let before = mailboxes(data);
        for (id, refused) in [
            (77, NotFound),
            (1, Protected),
            (2, Protected),
            (3, HasChild),
            (4, HasMail),
        ] {
            assert_eq!(destroy(&store, id), Err(refused), "{id}");
            assert_eq!(mailboxes(data), before);
        }
        // A child alone.
        data.sql("DELETE FROM email_mailbox WHERE mailbox_id=3");
        assert_eq!(destroy(&store, 3), Err(HasChild));
        // The other roles are not protected.
        assert_eq!(create(&store, with_role("trash")), Ok(5));
        assert_eq!(destroy(&store, 5), Ok(()));
    });
}

#[test]
fn an_account_has_256_mailboxes() {
    on_both(|data, source| {
        let store = data.on(source);
        let create: Vec<_> = (0..255).map(|_| named(b"x")).collect();
        let create = &create[..];
        let done = set(&store, &MailboxSet { create, ..NOTHING });
        let mut expected: Vec<_> = (3..257).map(Ok).collect();
        expected.push(Err(TooMany));
        assert_eq!(done.created, expected);
        assert_eq!(done.states, [2, 256]);
        assert_eq!(store.mailboxes(ALICE).ok().unwrap().list.len(), 256);
        assert_eq!(super::mailbox::create(&store, named(b"x")), Err(TooMany));
        assert_eq!(destroy(&store, 256), Ok(()));
        assert_eq!(super::mailbox::create(&store, named(b"x")), Ok(258));
    });
}

#[test]
fn no_mailbox_is_above_itself() {
    on_both(|data, source| {
        let store = data.on(source);
        // 3 above 4 above 5, and 6 beside them.
        for new in [named(b"x"), below(3), below(4), named(b"x")] {
            create(&store, new).unwrap();
        }
        for parent in [3, 4, 5] {
            assert_eq!(update(&store, 3, moved(parent)), Err(Circle), "{parent}");
        }
        assert_eq!(update(&store, 4, moved(5)), Err(Circle));
        // Not below itself: these are allowed.
        assert_eq!(update(&store, 5, moved(3)), Ok(()));
        assert_eq!(update(&store, 3, moved(6)), Ok(()));
        // The circle is seen inside a call too.
        let update = &[(6, moved(1)), (1, moved(5))];
        let done = set(&store, &MailboxSet { update, ..NOTHING });
        assert_eq!(done.updated, [Ok(()), Err(Circle)]);

        // One that is in the file already does not hold the store up.
        data.sql(
            "UPDATE mailbox SET parent_id=4 WHERE id=3; UPDATE mailbox SET parent_id=3 WHERE id=4",
        );
        assert_eq!(super::mailbox::update(&store, 2, moved(3)), Ok(()));
    });
}

#[test]
fn a_role_is_given_once_until_it_is_free_again() {
    on_both(|data, source| {
        let store = data.on(source);
        let create = &[
            with_role("sent"),
            with_role("sent"),
            named(b"x"),
            named(b"x"),
        ];
        let done = set(&store, &MailboxSet { create, ..NOTHING });
        assert_eq!(done.created, [Ok(3), Err(RoleTaken), Ok(4), Ok(5)]);
        // Creates come first, so this destroy frees the role for the next call only.
        let set = MailboxSet {
            create: &[with_role("sent")],
            destroy: &[3],
            ..NOTHING
        };
        let done = super::mailbox::set(&store, &set);
        assert_eq!(
            (done.created, done.destroyed),
            (vec![Err(RoleTaken)], vec![Ok(())])
        );
        assert_eq!(super::mailbox::create(&store, with_role("sent")), Ok(7));
    });
}

#[test]
fn a_parent_goes_after_its_child() {
    on_both(|data, source| {
        let store = data.on(source);
        for new in [named(b"x"), below(3), named(b"x"), below(5)] {
            create(&store, new).unwrap();
        }
        let destroy = &[4, 3, 5, 6];
        let done = set(&store, &MailboxSet { destroy, ..NOTHING });
        assert_eq!(done.destroyed, [Ok(()), Ok(()), Err(HasChild), Ok(())]);
        assert_eq!(log(data)[4..], [(4, 3), (3, 3), (6, 3)]);
    });
}

#[test]
fn an_old_state_changes_nothing() {
    on_both(|data, source| {
        let store = data.on(source);
        let before = mailboxes(data);
        let (create, update) = (&[named(b"x")], &[(1, sorted(5))]);
        let at = |state| MailboxSet {
            if_in_state: Some(state),
            create,
            update,
            ..NOTHING
        };
        for state in [0, 1, 3] {
            let refused = store.set_mailboxes(ALICE, &at(state), |_| -> Option<()> {
                panic!("there is nothing to answer")
            });
            assert_eq!(refused, Err(StoreError::StateMismatch));
            assert_eq!(mailboxes(data), before);
            assert!(store.is_settled(ALICE));
        }
        assert_eq!(set(&store, &at(2)).states, [2, 4]);
        // Mail has a state of its own.
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(set(&store, &at(4)).states, [4, 5]);
    });
}

#[test]
fn one_of_two_with_the_same_state_wins() {
    on_both(|data, source| {
        let store = data.on(source);
        drop(store.writer(ALICE).unwrap());
        for state in 2..12 {
            let won = AtomicUsize::new(0);
            thread::scope(|scope| {
                for _ in 0..2 {
                    scope.spawn(|| {
                        let set = MailboxSet {
                            if_in_state: Some(state),
                            create: &[named(b"x")],
                            ..NOTHING
                        };
                        match try_set(&store, &set) {
                            Ok(done) => {
                                assert_eq!(done.states, [state, state + 1]);
                                won.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(error) => assert_eq!(error, StoreError::StateMismatch),
                        }
                    });
                }
            });
            assert_eq!(won.into_inner(), 1);
        }
        assert_eq!(log(data).len(), 10);
    });
}

#[test]
fn an_update_beside_a_destroy_is_not_done() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(create(&store, named(b"x")), Ok(3));
        let set = MailboxSet {
            update: &[(1, sorted(5)), (2, sorted(6)), (3, sorted(7))],
            destroy: &[3, 1],
            ..NOTHING
        };
        let done = super::mailbox::set(&store, &set);
        assert_eq!(done.updated, [Err(WillDestroy), Ok(()), Err(WillDestroy)]);
        assert_eq!(done.destroyed, [Ok(()), Err(Protected)]);
        let after = "1|inbox|01|0,2|junk|02|6 1|1|1,2|2|1,3|3|1,4|2|2,5|3|3 5";
        assert_eq!(mailboxes(data), after);
    });
}

#[test]
fn each_effect_has_one_entry_in_the_log() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(create(&store, named(b"x")), Ok(3));
        let set = MailboxSet {
            create: &[named(b"x"), below(77), named(b"x")],
            update: &[(1, sorted(1)), (77, sorted(1)), (2, sorted(1))],
            destroy: &[3, 77, 4],
            ..NOTHING
        };
        let done = super::mailbox::set(&store, &set);
        assert_eq!(done.states, [3, 9]);
        assert_eq!(done.created, [Ok(4), Err(NoSuchParent), Ok(5)]);
        assert_eq!(done.updated, [Ok(()), Err(NotFound), Ok(())]);
        assert_eq!(done.destroyed, [Ok(()), Err(NotFound), Ok(())]);
        let entries = [(3, 1), (4, 1), (5, 1), (1, 2), (2, 2), (3, 3), (4, 3)];
        assert_eq!(log(data), entries);
        let mail = "SELECT concat((SELECT count(*) FROM changelog WHERE type=2),
                    (SELECT last_change FROM state WHERE type=2))";
        assert_eq!(text(&data.connection(), mail), "00");
    });
}

#[test]
fn an_update_without_effect_succeeds_and_is_not_logged() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(create(&store, below(1)), Ok(3));
        let before = mailboxes(data);
        let same = MailboxPatch {
            enc_name: Some(b"x"),
            parent: Edit::Set(1),
            sort: Some(0),
        };
        let clear = || MailboxPatch {
            parent: Edit::Clear,
            ..KEEP
        };
        let update = &[(3, same), (3, KEEP), (1, clear()), (2, sorted(0))];
        let done = set(&store, &MailboxSet { update, ..NOTHING });
        assert_eq!((done.states, done.updated), ([3, 3], vec![Ok(()); 4]));
        assert_eq!(mailboxes(data), before);
        // Each member alone is an effect.
        let name = MailboxPatch {
            enc_name: Some(b"y"),
            ..KEEP
        };
        let update = &[(3, name), (3, moved(2)), (3, sorted(1)), (3, clear())];
        let done = set(&store, &MailboxSet { update, ..NOTHING });
        assert_eq!(done.states, [3, 7]);
        assert_eq!(log(data)[1..], [(3, 2); 4]);
    });
}

/// A mailbox refuses before it writes. The entry writes here through the hook, as one of another type may.
#[test]
fn a_refused_entry_takes_back_what_it_wrote() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let entries = AtomicUsize::new(0);
        hook(&mut store, move |step, conn| {
            if step == Step::Entry && entries.fetch_add(1, Ordering::Relaxed) == 1 {
                conn.unwrap().execute_batch(
                    "UPDATE state SET last_change=last_change+1 WHERE type=1;
                     UPDATE mailbox SET sort=99;",
                )?;
            }
            Ok(())
        });
        let create = &[named(b"x"), below(77), named(b"x")];
        let done = set(&store, &MailboxSet { create, ..NOTHING });
        assert_eq!(done.created, [Ok(3), Err(NoSuchParent), Ok(4)]);
        assert_eq!(log(data), [(3, 1), (4, 1)]);
        assert_eq!(
            text(&data.connection(), "SELECT max(sort) FROM mailbox"),
            "0"
        );
    });
}

/// One call with an entry of each kind and a refused one, and what it leaves.
const WHOLE: MailboxSet<'_> = MailboxSet {
    create: &[
        NewMailbox {
            role: None,
            enc_name: b"x",
            parent: Some(77),
            sort: 0,
        },
        NewMailbox {
            role: Some("sent"),
            enc_name: b"x",
            parent: Some(1),
            sort: 4,
        },
    ],
    update: &[(
        2,
        MailboxPatch {
            enc_name: Some(b"y"),
            parent: Edit::Keep,
            sort: None,
        },
    )],
    destroy: &[3],
    ..NOTHING
};
const BEFORE: &str = "1|inbox|01|0,2|junk|02|0,3|78|0 1|1|1,2|2|1,3|3|1 3";
const AFTER: &str = "1|inbox|01|0,2|junk|79|0,4|sent|78|1|4 1|1|1,2|2|1,3|3|1,4|4|1,5|2|2,6|3|3 6";
/// Its steps in a settled account.
const SET_STEPS: [Step; 17] = [
    Step::Begin,
    Step::Begun,
    Step::Entry,
    Step::EndEntry,
    Step::Entry,
    Step::State,
    Step::Log,
    Step::EndEntry,
    Step::Entry,
    Step::State,
    Step::Log,
    Step::EndEntry,
    Step::Entry,
    Step::State,
    Step::Log,
    Step::EndEntry,
    Step::Answer,
];

fn with_a_third() -> Data {
    let data = account(1_000);
    assert_eq!(create(&data.on(0), named(b"x")), Ok(3));
    assert_eq!(mailboxes(&data), BEFORE);
    data
}

fn whole() -> Done {
    Done {
        states: [3, 6],
        created: vec![Err(NoSuchParent), Ok(4)],
        updated: vec![Ok(())],
        destroyed: vec![Ok(())],
    }
}

#[test]
fn the_answer_is_written_before_the_commit() {
    on_both(|_, source| {
        let data = with_a_third();
        let mut store = data.on(source);
        drop(store.writer(ALICE).unwrap());
        let seen = hook(&mut store, |_, _| Ok(()));
        // It sees what the caller gets, and nobody else sees it yet.
        let given = store.set_mailboxes(ALICE, &WHOLE, |done| {
            assert_eq!(mailboxes(&data), BEFORE);
            assert_eq!(*seen.lock().unwrap(), SET_STEPS);
            Some(copy(done))
        });
        assert_eq!(given, Ok(Some(whole())));
        let ends = [Step::Commit, Step::Committed];
        assert_eq!(take(&seen)[SET_STEPS.len()..], ends);
        assert_eq!(mailboxes(&data), AFTER);
        assert!(store.is_settled(ALICE));
    });
}

#[test]
fn without_an_answer_nothing_is_done() {
    on_both(|_, source| {
        let data = with_a_third();
        let mut store = data.on(source);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let everything = || {
            let found = data.on(source).mailboxes(ALICE).ok().unwrap();
            let names: Vec<_> = found.list.into_iter().map(|m| m.enc_name).collect();
            (found.state, names, mailboxes(&data), data.check(true))
        };
        let before = everything();
        let none = |store: &AccountStore| {
            store.set_mailboxes(ALICE, &WHOLE, |done| {
                assert_eq!(copy(done), whole());
                None::<()>
            })
        };
        assert_eq!(none(&store), Ok(None));
        assert!(store.is_settled(ALICE));
        assert_eq!(everything(), before);
        // A rollback that fails does not change the answer, but the next call settles.
        fail_at(&mut store, &[Step::RollBack], BROKEN);
        assert_eq!(none(&store), Ok(None));
        assert!(!store.is_settled(ALICE));
        assert_eq!(everything(), before);
        assert_eq!(set(&store, &WHOLE), whole());
        assert_eq!(mailboxes(&data), AFTER);
    });
}

/// Does `act` at one step, counted from 0.
pub(super) fn at_step(
    store: &mut AccountStore,
    number: usize,
    act: impl Fn() -> StoreError + Send + Sync + 'static,
) {
    let passed = AtomicUsize::new(0);
    hook(store, move |_, _| {
        if passed.fetch_add(1, Ordering::Relaxed) == number {
            return Err(act());
        }
        Ok(())
    });
}

/// Stops a process at every step. This shows nothing about a power cut: what the process wrote reaches the
/// disk all the same.
#[test]
fn a_crash_at_every_step_leaves_the_whole_set_or_none() {
    if let Some(([source, last], data)) = given() {
        let mut store = data.on(source);
        at_step(&mut store, last, || std::process::abort());
        assert_eq!(set(&store, &WHOLE), whole());
        return;
    }
    let test = "mailbox::a_crash_at_every_step_leaves_the_whole_set_or_none";
    // The checkpoint comes first, because the process is new, and the two of the commit last.
    let count = SET_STEPS.len() + 3;
    on_both(|_, source| {
        for step in 0..=count {
            let data = with_a_third();
            let ended = child(test, &format!("{source}:{step}:{}", data.0.display()));
            if step == count {
                assert!(ended.status.success(), "a step is not covered: {ended:?}");
                assert!(String::from_utf8_lossy(&ended.stdout).contains("1 passed"));
            } else {
                assert_eq!(ended.status.signal(), Some(SIGABRT), "{ended:?}");
            }
            let stored = step + 1 >= count;
            let left = if stored { AFTER } else { BEFORE };
            assert_eq!(mailboxes(&data), left, "step {step}");
            assert_eq!(data.check(true), 0, "step {step}");
            // A new process goes on from there.
            let store = data.on(source);
            let set = MailboxSet {
                if_in_state: Some(3),
                ..WHOLE
            };
            let again = try_set(&store, &set);
            if stored {
                assert_eq!(again, Err(StoreError::StateMismatch));
            } else {
                assert_eq!(again, Ok(whole()));
            }
            assert_eq!(mailboxes(&data), AFTER, "step {step}");
        }
    });
}

#[test]
fn an_error_at_every_step_leaves_the_whole_set_or_none() {
    on_both(|_, source| {
        // The full disk is one of the failures of a commit that say nothing about its outcome.
        for error in [BROKEN, StoreError::NoSpace] {
            let count = SET_STEPS.len() + 3;
            for step in 0..count {
                let data = with_a_third();
                let mut store = data.on(source);
                at_step(&mut store, step, move || error);
                let sent = step + 2 >= count;
                let expected = if sent {
                    StoreError::CommitFailed
                } else {
                    error
                };
                assert_eq!(try_set(&store, &WHOLE), Err(expected), "step {step}");
                assert_eq!(store.is_settled(ALICE), !sent && step > 0, "step {step}");
                let stored = step + 1 == count;
                let left = if stored { AFTER } else { BEFORE };
                assert_eq!(mailboxes(&data), left, "step {step}");
                let seen = hook(&mut store, |_, _| Ok(()));
                assert_eq!(store.mailboxes(ALICE).ok().unwrap().list.len(), 3);
                let settles = take(&seen)[0] == Step::Checkpoint;
                assert_eq!(settles, sent || step == 0, "step {step}");
                if !stored {
                    assert_eq!(set(&store, &WHOLE), whole(), "step {step}");
                }
                assert_eq!(mailboxes(&data), AFTER, "step {step}");
            }
        }
    });
}

/// `SQLite` refuses this commit itself.
#[test]
fn a_set_whose_commit_is_refused_is_not_done() {
    on_both(|data, source| {
        let mut store = data.on(source);
        hook(&mut store, |step, conn| {
            if step == Step::Commit {
                conn.unwrap().execute_batch(
                    "PRAGMA defer_foreign_keys=ON; INSERT INTO email_mailbox VALUES(77,77)",
                )?;
            }
            Ok(())
        });
        let create = &[named(b"x")];
        let set = MailboxSet { create, ..NOTHING };
        assert_eq!(try_set(&store, &set), Err(StoreError::CommitFailed));
        assert!(!store.is_settled(ALICE));
        assert_eq!(mailboxes(data), FRESH);
        assert_eq!(data.check(true), 0);
    });
}

/// The first failure is the answer, and the account is not settled any more.
#[test]
fn a_rollback_that_fails_hides_no_answer() {
    on_both(|data, source| {
        let mut store = data.on(source);
        fail_at(&mut store, &[Step::Log, Step::RollBack], BROKEN);
        let create = &[named(b"x")];
        let full = MailboxSet { create, ..NOTHING };
        assert_eq!(try_set(&store, &full), Err(BROKEN));
        assert!(!store.is_settled(ALICE));
        fail_at(&mut store, &[Step::RollBack], BROKEN);
        let old = MailboxSet {
            if_in_state: Some(1),
            ..full
        };
        assert_eq!(try_set(&store, &old), Err(StoreError::StateMismatch));
        assert!(!store.is_settled(ALICE));
        assert_eq!(mailboxes(data), FRESH);
    });
}

#[test]
fn the_length_of_every_name_is_checked_before_anything() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let seen = hook(&mut store, |_, _| Ok(()));
        for length in [0, 1_025] {
            let name = vec![7; length];
            let patch = MailboxPatch {
                enc_name: Some(&name),
                ..KEEP
            };
            let create = MailboxSet {
                create: &[named(b"x"), named(&name)],
                ..NOTHING
            };
            // Neither the state nor an id that is not there comes before it.
            let update = MailboxSet {
                if_in_state: Some(77),
                create: &[named(b"x")],
                update: &[(1, sorted(5)), (77, patch)],
                ..NOTHING
            };
            for set in [create, update] {
                assert_eq!(try_set(&store, &set), Err(StoreError::NameLength));
            }
            assert_eq!(take(&seen), []);
            assert_eq!(mailboxes(data), FRESH);
        }
        for length in [1, 1_024] {
            let name = vec![7; length];
            let patch = MailboxPatch {
                enc_name: Some(&name),
                ..KEEP
            };
            let id = create(&store, named(&name)).unwrap();
            assert_eq!(update(&store, 1, patch), Ok(()));
            let list = store.mailboxes(ALICE).ok().unwrap().list;
            for of in [1, id] {
                let found = list.iter().find(|mailbox| mailbox.id == of).unwrap();
                assert!(found.enc_name == name, "{length}");
            }
        }
    });
}

/// So nobody can commit between the look at the state and the entries.
#[test]
fn a_set_holds_the_write_lock_from_its_start() {
    on_both(|_, source| {
        let data = with_a_third();
        let mut store = data.on(source);
        drop(store.writer(ALICE).unwrap());
        let path = data.0.clone();
        let locked = Arc::new(Mutex::new(Vec::new()));
        let found = Arc::clone(&locked);
        hook(&mut store, move |step, _| {
            let other = open(&path, ALICE, Access::Writer).unwrap();
            other.execute_batch("PRAGMA busy_timeout=0").unwrap();
            if other.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err() {
                found.lock().unwrap().push(step);
            }
            Ok(())
        });
        assert_eq!(set(&store, &WHOLE), whole());
        let mut expected = SET_STEPS[1..].to_vec();
        expected.push(Step::Commit);
        assert_eq!(*locked.lock().unwrap(), expected);
    });
}

#[test]
fn deliveries_beside_a_set_are_whole() {
    on_both(|data, source| {
        let store = data.on(source);
        drop(store.writer(ALICE).unwrap());
        thread::scope(|scope| {
            scope.spawn(|| {
                for id in 1..=12 {
                    assert_eq!(
                        send(&store, id, b"body"),
                        Inserted::Committed(PushHandles::default())
                    );
                }
            });
            scope.spawn(|| {
                for _ in 0..12 {
                    let set = MailboxSet {
                        create: &[named(b"x"), below(1)],
                        update: &[(2, KEEP)],
                        ..NOTHING
                    };
                    let done = super::mailbox::set(&store, &set);
                    let [old, new] = done.states;
                    assert_eq!(new, old + 2);
                    assert_eq!(done.created, [Ok(old + 1), Ok(new)]);
                }
            });
        });
        assert_eq!(data.check(true), 12);
        assert_eq!(log(data).len(), 24);
        assert_eq!(store.mailboxes(ALICE).ok().unwrap().list.len(), 26);
    });
}

#[test]
fn one_of_add_mailbox_and_a_set_makes_the_inbox() {
    on_both(|_, source| {
        for _ in 0..10 {
            let data = Data::new();
            data.empty().stores()[0].make_tables(ALICE, LIMIT).unwrap();
            let store = data.on(source);
            drop(store.writer(ALICE).unwrap());
            let (added, made) = thread::scope(|scope| {
                let added = scope.spawn(|| store.add_mailbox(ALICE, Role::Inbox, b"x"));
                let made = scope.spawn(|| create(&store, with_role("inbox")));
                (added.join().unwrap(), made.join().unwrap())
            });
            match added {
                Ok(1) => assert_eq!(made, Err(RoleTaken)),
                other => assert_eq!((other, made), (Err(StoreError::MailboxExists), Ok(1))),
            }
            assert_eq!(mailboxes(&data), "1|inbox|78|0 1|1|1 1");
        }
    });
}
