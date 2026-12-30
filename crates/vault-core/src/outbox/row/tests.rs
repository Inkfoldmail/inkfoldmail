use super::*;

mod walk;

const NOW: u64 = 1_000_000;
const NAME: [u8; 16] = [0xe0; 16];
/// The current store of the tables below.
const STORE: Store = Store {
    seq: 2,
    name: NAME,
    accepted: 300,
    went_back: false,
};
const WENT_BACK: Store = Store {
    went_back: true,
    ..STORE
};

const QUEUED: Row = Row {
    state: State::Queued,
    blob: true,
    store: None,
    created: NOW - 10,
    hold_until: None,
};
const HELD: Row = Row {
    state: State::Held,
    hold_until: Some(NOW + 1),
    ..QUEUED
};
const SENDING: Row = Row {
    state: State::Sending,
    store: Some(2),
    ..QUEUED
};
/// The edge has it.
const CONFIRMED: Row = Row {
    blob: false,
    ..SENDING
};
/// Unresolved by its 21 days only.
const ASKS: Row = Row {
    state: State::Unknown { asks: true },
    ..CONFIRMED
};
const UNKNOWN: Row = Row {
    state: State::Unknown { asks: false },
    ..CONFIRMED
};
const DELIVERED: Row = Row {
    state: State::Delivered,
    ..CONFIRMED
};
const CANCELED: Row = Row {
    state: State::Canceled,
    store: None,
    ..CONFIRMED
};
const UNDELIVERED: Row = failed(Failure::Undelivered);
const REFUSED: Row = failed(Failure::Refused);
const EXPIRED: Row = failed(Failure::KeyExpired);

const IN_TIME: Status = Status::Send { in_time: true };
const LATE: Status = Status::Send { in_time: false };
const STATUSES: [Status; 10] = [
    IN_TIME,
    LATE,
    Status::Later(60),
    Status::NotYet(60),
    Status::Accepted(301),
    Status::Delivered,
    Status::Undelivered,
    Status::KeyExpired,
    Status::Lost,
    Status::Refused,
];

const GATE: Gate<'_> = Gate {
    store: Some(&STORE),
    link: true,
    active: true,
    account_from: 0,
    open: false,
    key_end: Some(NOW + 1),
};

const fn failed(failure: Failure) -> Row {
    Row {
        state: State::Failed(failure),
        ..CONFIRMED
    }
}

/// The row after the status, and nothing else.
fn row(row: Row) -> Heard {
    Heard {
        row: Some(row),
        ..Heard::default()
    }
}

fn reply(after: Row, reply: Reply) -> Heard {
    Heard {
        reply: Some(reply),
        ..row(after)
    }
}

fn wait(after: Row, wait: Wait) -> Heard {
    Heard {
        wait: Some(wait),
        ..row(after)
    }
}

fn contradiction() -> Heard {
    Heard {
        tell: Some(Tell::Contradiction),
        ..row(UNKNOWN)
    }
}

/// What each of [`STATUSES`] does to `before`.
fn table(before: Row, store: &Store, expected: &[Heard; 10]) {
    for (status, expected) in STATUSES.into_iter().zip(expected) {
        let heard = hear(Some(before), status, NOW, store);
        assert_eq!(heard, *expected, "{before:?} {status:?}");
    }
}

#[test]
fn a_sending_row_hears_every_status() {
    table(
        SENDING,
        &STORE,
        &[
            reply(SENDING, Reply::Pieces),
            row(SENDING),
            wait(SENDING, Wait::Account(NOW + 60)),
            wait(SENDING, Wait::Submission(NOW + 60)),
            row(CONFIRMED),
            reply(DELIVERED, Reply::OutDone),
            reply(UNDELIVERED, Reply::OutDone),
            row(EXPIRED),
            reply(UNKNOWN, Reply::OutDone),
            row(REFUSED),
        ],
    );
}

#[test]
fn a_confirmed_row_takes_a_refusal_for_a_contradiction() {
    table(
        CONFIRMED,
        &STORE,
        &[
            reply(CONFIRMED, Reply::SubmitStop),
            row(CONFIRMED),
            wait(CONFIRMED, Wait::Account(NOW + 60)),
            wait(CONFIRMED, Wait::Submission(NOW + 60)),
            row(CONFIRMED),
            reply(DELIVERED, Reply::OutDone),
            reply(UNDELIVERED, Reply::OutDone),
            contradiction(),
            reply(UNKNOWN, Reply::OutDone),
            contradiction(),
        ],
    );
}

#[test]
fn a_row_that_is_unknown_by_its_age_only_hears_every_status_and_sends_no_pieces() {
    table(
        ASKS,
        &STORE,
        &[
            reply(ASKS, Reply::SubmitStop),
            row(ASKS),
            wait(ASKS, Wait::Account(NOW + 60)),
            wait(ASKS, Wait::Submission(NOW + 60)),
            row(UNKNOWN),
            reply(DELIVERED, Reply::OutDone),
            reply(UNDELIVERED, Reply::OutDone),
            row(EXPIRED),
            reply(UNKNOWN, Reply::OutDone),
            row(REFUSED),
        ],
    );
}

/// The table refuses such rows, and the rule does not rest on the table.
#[test]
fn no_row_but_a_sending_one_sends_its_bytes() {
    for row in [ASKS, DELIVERED, UNDELIVERED, REFUSED, EXPIRED] {
        let row = Row { blob: true, ..row };
        let heard = hear(Some(row), IN_TIME, NOW, &STORE);
        assert_eq!(heard, reply(row, Reply::SubmitStop));
    }
}

/// What a row hears that is unresolved for another reason than its age: the two results, and `Lost` is confirmed.
fn only_results(store: Option<u64>) -> [Heard; 10] {
    let of = |row: Row| Row { store, ..row };
    let nothing = row(of(UNKNOWN));
    [
        nothing,
        nothing,
        nothing,
        nothing,
        nothing,
        reply(of(DELIVERED), Reply::OutDone),
        reply(of(UNDELIVERED), Reply::OutDone),
        nothing,
        reply(of(UNKNOWN), Reply::OutDone),
        nothing,
    ]
}

#[test]
fn an_unresolved_row_hears_only_the_results() {
    table(UNKNOWN, &STORE, &only_results(Some(2)));
    // Of another store: also one that is `sending` until this moment, with and without its blob.
    let old = Some(1);
    for before in [SENDING, CONFIRMED, UNKNOWN] {
        let before = Row {
            store: old,
            ..before
        };
        table(before, &STORE, &only_results(old));
    }
    for before in [SENDING, CONFIRMED, UNKNOWN] {
        table(before, &WENT_BACK, &only_results(Some(2)));
    }
    let asked = Row { store: old, ..ASKS };
    let mut expected = only_results(old);
    for (status, expected) in STATUSES.iter().zip(&mut expected) {
        if !matches!(status, Status::Delivered | Status::Undelivered) {
            expected.row = Some(asked);
        }
    }
    table(asked, &STORE, &expected);
}

#[test]
fn a_final_row_keeps_its_first_result() {
    for before in [DELIVERED, UNDELIVERED, REFUSED, EXPIRED] {
        let nothing = row(before);
        let done = reply(before, Reply::OutDone);
        let mut expected = [
            reply(before, Reply::SubmitStop),
            nothing,
            nothing,
            nothing,
            nothing,
            done,
            done,
            nothing,
            done,
            nothing,
        ];
        table(before, &STORE, &expected);
        expected[0] = nothing;
        table(before, &WENT_BACK, &expected);
    }
    // It was never relayed.
    let nothing = row(CANCELED);
    let done = reply(CANCELED, Reply::OutDone);
    table(
        CANCELED,
        &STORE,
        &[
            nothing, nothing, nothing, nothing, nothing, done, done, nothing, done, nothing,
        ],
    );
}

#[test]
fn a_waiting_row_hears_nothing() {
    for before in [HELD, QUEUED] {
        table(before, &STORE, &[row(before); 10]);
    }
}

#[test]
fn a_final_status_without_a_row_is_confirmed_and_told() {
    let nothing = Heard::default();
    let told = Heard {
        tell: Some(Tell::NoSuchRow),
        ..nothing
    };
    let done = Heard {
        reply: Some(Reply::OutDone),
        ..told
    };
    let stop = Heard {
        reply: Some(Reply::SubmitStop),
        ..nothing
    };
    let expected = [
        stop, nothing, nothing, nothing, told, done, done, nothing, done, nothing,
    ];
    for (status, expected) in STATUSES.into_iter().zip(expected) {
        assert_eq!(hear(None, status, NOW, &STORE), expected, "{status:?}");
    }
}

#[test]
fn a_wait_is_five_seconds_at_least_and_a_day_at_most() {
    for (seconds, waited) in [
        (0, 5),
        (4, 5),
        (5, 5),
        (6, 6),
        (86_399, 86_399),
        (86_400, 86_400),
        (86_401, 86_400),
        (u64::MAX, 86_400),
    ] {
        let until = |status| hear(Some(SENDING), status, NOW, &STORE).wait;
        assert_eq!(
            until(Status::Later(seconds)),
            Some(Wait::Account(NOW + waited))
        );
        assert_eq!(
            until(Status::NotYet(seconds)),
            Some(Wait::Submission(NOW + waited))
        );
    }
}

#[test]
fn a_hold_ends_at_its_second() {
    assert_eq!(HELD.at(NOW, Some(&STORE)), HELD);
    let queued = Row {
        state: State::Queued,
        ..HELD
    };
    assert_eq!(HELD.at(NOW + 1, Some(&STORE)), queued);
    assert_eq!(HELD.at(NOW + 1, None), queued);
    // It goes in the same step, and not one second earlier.
    assert_eq!(HELD.begin(NOW, &GATE), (HELD, false));
    let gate = Gate {
        key_end: Some(NOW + 2),
        ..GATE
    };
    assert!(HELD.begin(NOW + 1, &gate).1);
}

#[test]
fn a_sending_row_is_unknown_after_21_days() {
    let last = SENDING.created + 1_814_399;
    assert_eq!(SENDING.at(last, Some(&STORE)), SENDING);
    assert_eq!(SENDING.at(last + 1, Some(&STORE)), ASKS);
    // The edge had confirmed this one, so it reports by itself and is not asked.
    assert_eq!(CONFIRMED.at(last, Some(&STORE)), CONFIRMED);
    assert_eq!(CONFIRMED.at(last + 1, Some(&STORE)), UNKNOWN);
    // A clock that was set back.
    assert_eq!(SENDING.at(0, Some(&STORE)), SENDING);
    // The other states have no such end.
    for row in [QUEUED, ASKS, UNKNOWN, DELIVERED, CANCELED, REFUSED] {
        assert_eq!(row.at(last + 1, Some(&STORE)), row);
    }
}

#[test]
fn a_sending_row_of_another_store_is_unknown_at_once() {
    let of_another = Store { seq: 3, ..STORE };
    for store in [Some(&of_another), Some(&WENT_BACK), None] {
        for row in [SENDING, CONFIRMED] {
            assert_eq!(row.at(NOW, store), UNKNOWN);
            // Also while no link is up, and it does not go.
            for link in [true, false] {
                let gate = Gate {
                    store,
                    link,
                    ..GATE
                };
                assert_eq!(row.begin(NOW, &gate), (UNKNOWN, false));
            }
        }
        // Its age does not let it ask.
        assert_eq!(SENDING.at(SENDING.created + 1_814_400, store), UNKNOWN);
        assert_eq!(QUEUED.at(NOW, store), QUEUED);
    }
}

#[test]
fn a_queued_row_goes_when_nothing_stands_in_its_way() {
    assert_eq!(QUEUED.begin(NOW, &GATE), (SENDING, true));
    let gate = Gate {
        account_from: NOW,
        ..GATE
    };
    assert_eq!(QUEUED.begin(NOW, &gate), (SENDING, true));
}

#[test]
fn a_queued_row_waits_whatever_stands_in_its_way_also_when_its_key_has_ended() {
    let gates = [
        Gate {
            store: None,
            ..GATE
        },
        Gate {
            store: Some(&WENT_BACK),
            ..GATE
        },
        Gate {
            link: false,
            ..GATE
        },
        Gate {
            active: false,
            ..GATE
        },
        Gate {
            account_from: NOW + 1,
            ..GATE
        },
        Gate { open: true, ..GATE },
    ];
    for gate in gates {
        for key_end in [GATE.key_end, None] {
            let gate = Gate { key_end, ..gate };
            assert_eq!(QUEUED.begin(NOW, &gate), (QUEUED, false));
        }
    }
}

#[test]
fn a_queued_row_whose_key_has_ended_fails() {
    let expired = Row {
        store: None,
        ..EXPIRED
    };
    for key_end in [None, Some(0), Some(NOW - 1), Some(NOW)] {
        let gate = Gate { key_end, ..GATE };
        assert_eq!(QUEUED.begin(NOW, &gate), (expired, false), "{key_end:?}");
    }
}

#[test]
fn only_what_the_edge_has_not_confirmed_is_asked_again() {
    // The wait of the account and the end of the key are for what is not `sending` yet.
    let gate = Gate {
        account_from: NOW + 1,
        key_end: None,
        ..GATE
    };
    for gate in [GATE, gate] {
        assert_eq!(SENDING.begin(NOW, &gate), (SENDING, true));
        assert_eq!(ASKS.begin(NOW, &gate), (ASKS, true));
    }
    for row in [
        CONFIRMED,
        UNKNOWN,
        DELIVERED,
        UNDELIVERED,
        REFUSED,
        EXPIRED,
        CANCELED,
    ] {
        assert_eq!(row.begin(NOW, &GATE), (row, false));
    }
    let gates = [
        Gate {
            link: false,
            ..GATE
        },
        Gate {
            active: false,
            ..GATE
        },
        Gate { open: true, ..GATE },
    ];
    for gate in gates {
        assert_eq!(SENDING.begin(NOW, &gate), (SENDING, false));
        assert_eq!(ASKS.begin(NOW, &gate), (ASKS, false));
    }
    // It asked an earlier store.
    let old = Row {
        store: Some(1),
        ..ASKS
    };
    assert_eq!(old.begin(NOW, &GATE), (old, false));
}

/// Test 8 of SCR-005, without the database.
#[test]
fn a_later_holds_one_submission_and_the_next_can_be_canceled() {
    let (first, goes) = QUEUED.begin(NOW, &GATE);
    assert!(goes);
    let heard = hear(Some(first), Status::Later(600), NOW, &STORE);
    assert_eq!(heard, wait(SENDING, Wait::Account(NOW + 600)));
    let gate = Gate {
        account_from: NOW + 600,
        key_end: Some(u64::MAX),
        ..GATE
    };
    let (second, goes) = QUEUED.begin(NOW + 599, &gate);
    assert_eq!((second, goes), (QUEUED, false));
    assert_eq!(second.cancel(), Some(CANCELED));
    assert!(QUEUED.begin(NOW + 600, &gate).1);
}

/// Whichever of the cancel and the step to `sending` is first, the other finds a row that refuses it.
#[test]
fn a_cancel_and_a_begin_exclude_each_other() {
    for before in [HELD, QUEUED, CANCELED] {
        let canceled = before.cancel().unwrap();
        assert_eq!((canceled.state, canceled.blob), (State::Canceled, false));
        assert_eq!(canceled.begin(NOW + 1, &GATE), (canceled, false));
    }
    for sent in [
        SENDING,
        CONFIRMED,
        ASKS,
        UNKNOWN,
        DELIVERED,
        UNDELIVERED,
        REFUSED,
        EXPIRED,
    ] {
        assert_eq!(sent.cancel(), None, "{sent:?}");
    }
}

/// Test 7 of SCR-005, the order of M1.
#[test]
fn an_answer_of_a_new_store_ends_no_row_of_the_old_one() {
    let (sending, _) = QUEUED.begin(NOW, &GATE);
    let (new, named) = Store::named(Some(&STORE), [0xe1; 16], 0);
    assert_eq!(named, Named::Another);
    for status in [Status::KeyExpired, Status::Refused] {
        let heard = hear(Some(sending), status, NOW, &new);
        assert_eq!(heard, row(UNKNOWN));
        // A result that still comes is true.
        let heard = hear(heard.row, Status::Delivered, NOW, &new);
        assert_eq!(heard, reply(DELIVERED, Reply::OutDone));
    }
}

/// The journal of a lost submission leaves the edge after its `OutDone`, and then the edge says `KeyExpired` of it.
#[test]
fn a_lost_row_never_believes_a_later_key_expired() {
    let lost = hear(Some(SENDING), Status::Lost, NOW, &STORE).row.unwrap();
    let day_22 = NOW + 22 * 86_400;
    assert_eq!(lost.begin(day_22, &GATE), (lost, false));
    let heard = hear(Some(lost), Status::KeyExpired, day_22, &STORE);
    assert_eq!(heard, row(lost));
}

/// The parts of a store, because it has no `Debug`.
fn parts((store, named): (Store, Named)) -> (u64, [u8; 16], u64, bool, Named) {
    (
        store.seq,
        store.name,
        store.accepted,
        store.went_back,
        named,
    )
}

#[test]
fn a_store_is_known_by_its_name_and_its_highest_number() {
    let first = Store::named(None, NAME, 7);
    assert_eq!(parts(first), (1, NAME, 7, false, Named::First));
    for (accepted, highest) in [(300, 300), (301, 301)] {
        let same = Store::named(Some(&STORE), NAME, accepted);
        assert_eq!(parts(same), (2, NAME, highest, false, Named::Same));
    }
    let back = Store::named(Some(&STORE), NAME, 299);
    assert_eq!(parts(back), (2, NAME, 300, true, Named::WentBack));
    // Until another store appears, whatever number it names.
    let still = Store::named(Some(&back.0), NAME, 301);
    assert_eq!(parts(still), (2, NAME, 301, true, Named::WentBack));
    let other = [0xe1; 16];
    let another = Store::named(Some(&still.0), other, 0);
    assert_eq!(parts(another), (3, other, 0, false, Named::Another));
    // One that was current before is another store too.
    let again = Store::named(Some(&another.0), NAME, 301);
    assert_eq!(parts(again), (4, NAME, 301, false, Named::Another));
}

/// Test 14 of SCR-005, second sentence.
#[test]
fn an_accepted_raises_the_number_and_a_repeat_does_not_lower_it() {
    let store = STORE.accepted(301).accepted(299);
    assert_eq!(store.accepted, 301);
    assert_eq!(Store::named(Some(&store), NAME, 301).1, Named::Same);
    assert_eq!(Store::named(Some(&store), NAME, 300).1, Named::WentBack);
}

fn due(account: u8, id: u8, created: u64, hold_until: Option<u64>) -> Due {
    Due {
        account: AccountId([account; 16]),
        id: SubmissionId([id; 16]),
        row: Row {
            created,
            hold_until,
            ..QUEUED
        },
    }
}

/// The order in which they go, if each goes once.
fn order(mut waiting: Vec<Due>, mut last: Option<AccountId>) -> Vec<u8> {
    let mut order = Vec::new();
    while let Some(chosen) = next(waiting.iter().copied(), last) {
        waiting.retain(|due| due.id != chosen.id);
        last = Some(chosen.account);
        order.push(chosen.id.0[0]);
    }
    order
}

#[test]
fn the_accounts_take_turns() {
    let waiting = vec![
        due(1, 11, 10, None),
        due(1, 12, 20, None),
        due(1, 13, 30, None),
        due(2, 21, 40, None),
        due(3, 31, 50, None),
        due(3, 32, 60, None),
    ];
    assert_eq!(order(waiting.clone(), None), [11, 21, 31, 12, 32, 13]);
    // Behind the last one, also if that has nothing any more.
    let last = Some(AccountId([2; 16]));
    assert_eq!(order(waiting, last), [31, 11, 21, 32, 12, 13]);
    assert!(next([], last).is_none());
}

#[test]
fn within_an_account_the_oldest_hold_goes_first_and_then_the_oldest() {
    let waiting = vec![
        due(1, 1, 50, None),
        due(1, 2, 10, Some(60)),
        due(1, 3, 20, Some(40)),
        due(1, 4, 15, Some(40)),
        // Over when it was made, so it is no hold.
        due(1, 5, 45, Some(1)),
        due(1, 7, 70, None),
        due(1, 6, 70, None),
    ];
    assert_eq!(order(waiting, None), [4, 3, 5, 1, 2, 6, 7]);
}
