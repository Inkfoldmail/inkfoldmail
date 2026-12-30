use std::sync::Barrier;
use std::thread;

use inkfold_wire::Bytes;
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;

use super::*;

const T: Owner = owner(0xa1, 1);
/// Another device of the same account, and another account.
const STRANGERS: [Owner; 2] = [owner(0xa1, 2), owner(0xb2, 1)];

const R: FixedBytes<32> = FixedBytes([0xc1; 32]);
const OVER: Duration = Duration::from_mins(15);
const LAST: Duration = Duration::from_millis(899_999);

const fn owner(account: u8, device: u8) -> Owner {
    Owner {
        account: AccountId([account; 16]),
        device: DeviceId([device; 16]),
    }
}

fn key(number: u16) -> LinkKey {
    let mut bytes = [0; 32];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    FixedBytes(bytes)
}

fn handover(byte: u8) -> Handover {
    FixedBytes([byte; 1432])
}

fn approval(number: u8) -> LinkApproved {
    LinkApproved {
        sealed: FixedBytes([number; 1268]),
        approval: FixedBytes([number; 264]),
        signed_device_list: SignedDeviceList::try_from(Bytes(vec![number; 247])).unwrap(),
    }
}

/// What somebody does with one link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Do {
    Create,
    Hand,
    /// Hands over other bytes than `Hand`.
    HandOther,
    Pending,
    Reveal,
    ToApprove,
    Approve,
    /// Approves the other bytes than `Approve`.
    ApproveOther,
    Collect,
    End,
}
use Do::*;

const ALL: [Do; 10] = [
    Create,
    Hand,
    HandOther,
    Pending,
    Reveal,
    ToApprove,
    Approve,
    ApproveOther,
    Collect,
    End,
];

/// What came back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    Done,
    Used,
    AccountFull,
    Full,
    NoHandover,
    Handover(u8),
    Waiting,
    R,
    Sealed(u8),
}
use Said::{AccountFull, Done, Full, NoHandover, Used, Waiting};

fn refused(refusal: Refusal) -> Said {
    match refusal {
        Refusal::Used => Used,
        Refusal::AccountFull => AccountFull,
        Refusal::Full => Full,
    }
}

fn done(result: Result<(), Refusal>) -> Said {
    result.map_or_else(refused, |()| Done)
}

fn given(bytes: &Handover) -> Said {
    let byte = bytes.0[0];
    assert_eq!(*bytes, handover(byte));
    Said::Handover(byte)
}

/// Does one thing. `number` is what an approval is made of.
fn act(links: &Links, who: Owner, key: &LinkKey, what: Do, number: u8, now: Instant) -> Said {
    match what {
        Create => done(links.create(who, key.clone(), now)),
        Hand => done(links.hand_over(key, handover(1), now)),
        HandOther => done(links.hand_over(key, handover(2), now)),
        Pending => match links.pending(who, key, now) {
            Err(refusal) => refused(refusal),
            Ok(None) => NoHandover,
            Ok(Some(bytes)) => given(&bytes),
        },
        Reveal => done(links.reveal(who, key, &R, now)),
        ToApprove => match links.to_approve(who, key, now) {
            Err(refusal) => refused(refusal),
            Ok(bytes) => given(&bytes),
        },
        Approve => done(links.approve(who, key, &handover(1), &approval(number), now)),
        ApproveOther => done(links.approve(who, key, &handover(2), &approval(number), now)),
        Collect => match links.collect(key, now) {
            Err(refusal) => refused(refusal),
            Ok(LinkCollected::Waiting { r: None }) => Waiting,
            Ok(LinkCollected::Waiting { r: Some(r) }) => {
                assert_eq!(r, R);
                Said::R
            }
            Ok(LinkCollected::Approved(made)) => {
                let number = made.sealed.0[0];
                assert!(*made == approval(number));
                Said::Sealed(number)
            }
        },
        End => {
            links.end(who, key, now);
            Done
        }
    }
}

const H: Said = Said::Handover(1);
const S: Said = Said::Sealed(7);

/// A state, how to come to it, and what each of `ALL` answers in it.
type Row = (&'static str, &'static [Do], [Said; 10]);

#[rustfmt::skip]
const TABLE: [Row; 7] = [
    //                                                          Create Hand  Other Pending     Reveal ToAppr Approve Other Collect  End
    ("no link", &[],                                            [Done, Used, Used, Used,       Used,  Used,  Used,   Used, Used,    Done]),
    ("made", &[Create],                                         [Used, Done, Done, NoHandover, Used,  Used,  Used,   Used, Waiting, Done]),
    ("handed over", &[Create, Hand],                            [Used, Done, Used, H,          Used,  Used,  Used,   Used, Waiting, Done]),
    ("seen", &[Create, Hand, Pending],                          [Used, Done, Used, H,          Done,  Used,  Used,   Used, Waiting, Done]),
    ("revealed", &[Create, Hand, Pending, Reveal],              [Used, Done, Used, H,          Used,  Used,  Used,   Used, Said::R, Done]),
    ("told", &[Create, Hand, Pending, Reveal, Collect],         [Used, Done, Used, H,          Used,  H,     Done,   Used, Said::R, Done]),
    ("approved", &[Create, Hand, Pending, Reveal, Collect, Approve],
                                                                [Used, Done, Used, Used,       Used,  Used,  Used,   Used, S,       Done]),
];

/// The steps that lead from one state of the table to another. Every other step stays where it is.
const MOVES: [(usize, Do, usize); 12] = [
    (0, Create, 1),
    (1, Hand, 2),
    (2, Pending, 3),
    (3, Reveal, 4),
    (4, Collect, 5),
    (5, Approve, 6),
    (1, End, 0),
    (2, End, 0),
    (3, End, 0),
    (4, End, 0),
    (5, End, 0),
    (6, End, 0),
];

/// Links on which `T` did this with the first one.
fn after(steps: &[Do], now: Instant) -> Links {
    let links = Links::default();
    for step in steps {
        let said = act(&links, T, &key(1), *step, 7, now);
        assert_ne!(said, Used, "{step:?} in {steps:?}");
    }
    links
}

/// What each of `ALL` answers after `steps` and `then`, each on links of its own. No two states have the same answers,
/// so they name the state.
fn row(steps: &[Do], then: impl Fn(&Links), start: Instant, now: Instant) -> [Said; 10] {
    ALL.map(|step| {
        let links = after(steps, start);
        then(&links);
        act(&links, T, &key(1), step, 7, now)
    })
}

#[test]
fn every_step_in_every_state_answers_and_leads_as_the_table_says() {
    let now = Instant::now();
    for (state, (name, steps, answers)) in TABLE.iter().enumerate() {
        assert_eq!(row(steps, |_| (), now, now), *answers, "{name}");
        for step in ALL {
            if (state, step) == (1, HandOther) {
                // It leads to a link with those other bytes: the test of two hand-overs has it.
                continue;
            }
            let to = MOVES
                .iter()
                .find(|(from, by, _)| (*from, *by) == (state, step))
                .map_or(state, |(_, _, to)| *to);
            let then = |links: &Links| {
                act(links, T, &key(1), step, 7, now);
            };
            assert_eq!(row(steps, then, now, now), TABLE[to].2, "{name}, {step:?}");
        }
    }
}

#[test]
fn a_link_is_there_for_the_check_of_a_proof_until_it_is_over() {
    let now = Instant::now();
    for (state, (name, steps, _)) in TABLE.iter().enumerate() {
        let links = after(steps, now);
        assert!(!links.is_there(&key(2), now), "{name}");
        assert_eq!(links.is_there(&key(1), now + LAST), state > 0, "{name}");
        assert!(!links.is_there(&key(1), now + OVER), "{name}");
    }
}

#[test]
fn for_everybody_but_its_owner_a_link_is_not_there_and_does_not_change() {
    let now = Instant::now();
    for (name, steps, answers) in &TABLE[1..] {
        for stranger in STRANGERS {
            for step in [
                Create,
                Pending,
                Reveal,
                ToApprove,
                Approve,
                ApproveOther,
                End,
            ] {
                let links = after(steps, now);
                let expected = if step == End { Done } else { Used };
                let said = act(&links, stranger, &key(1), step, 9, now);
                assert_eq!(said, expected, "{name}, {step:?}");
                let then = |links: &Links| {
                    act(links, stranger, &key(1), step, 9, now);
                };
                assert_eq!(row(steps, then, now, now), *answers, "{name}, {step:?}");
            }
        }
    }
}

#[test]
fn after_fifteen_minutes_a_link_is_over_at_every_step() {
    let now = Instant::now();
    for (name, steps, answers) in &TABLE {
        assert_eq!(row(steps, |_| (), now, now + LAST), *answers, "{name}");
        assert_eq!(row(steps, |_| (), now, now + OVER), TABLE[0].2, "{name}");
        // A caller that read the clock before that does not bring it back.
        let later = |links: &Links| {
            links.is_there(&key(2), now + OVER);
        };
        assert_eq!(row(steps, later, now, now), TABLE[0].2, "{name}");
    }
}

#[test]
fn the_fifteen_minutes_run_from_the_making_and_no_step_adds_to_them() {
    let now = Instant::now();
    let links = Links::default();
    for (step, minutes) in TABLE[6].1.iter().zip([0, 2, 5, 8, 11, 14]) {
        let then = now + Duration::from_secs(minutes * 60);
        assert_ne!(act(&links, T, &key(1), *step, 7, then), Used, "{step:?}");
    }
    assert_eq!(act(&links, T, &key(1), Collect, 7, now + LAST), S);
    assert_eq!(act(&links, T, &key(1), Collect, 7, now + OVER), Used);
}

#[test]
fn of_two_hand_overs_at_once_one_counts_and_that_one_is_shown() {
    let now = Instant::now();
    for _ in 0..200 {
        let links = after(&[Create], now);
        let both = Barrier::new(2);
        let said = thread::scope(|threads| {
            let one = |what| {
                let (links, both) = (&links, &both);
                threads.spawn(move || {
                    both.wait();
                    act(links, T, &key(1), what, 7, now)
                })
            };
            [one(Hand), one(HandOther)].map(|thread| thread.join().unwrap())
        });
        let first = match said {
            [Done, Used] => 1,
            [Used, Done] => 2,
            _ => panic!("{said:?}"),
        };
        let shown = act(&links, T, &key(1), Pending, 7, now);
        assert_eq!(shown, Said::Handover(first));
    }
}

#[test]
fn the_approved_answer_can_be_fetched_twice() {
    let now = Instant::now();
    let links = after(TABLE[6].1, now);
    for _ in 0..2 {
        assert_eq!(act(&links, T, &key(1), Collect, 0, now), S);
    }
}

#[test]
fn an_approval_does_not_reach_a_second_link_with_the_same_key_and_another_hand_over() {
    let now = Instant::now();
    let links = after(TABLE[5].1, now);
    let step = |what| act(&links, T, &key(1), what, 7, now);
    assert_eq!(step(ToApprove), H);
    // While the approval is being written, the owner ends the link and makes it again.
    for again in [End, Create, HandOther, Pending, Reveal, Collect] {
        assert_ne!(step(again), Used, "{again:?}");
    }
    assert_eq!(step(Approve), Used);
    assert_eq!(step(Collect), Said::R);
    assert_eq!(step(ApproveOther), Done);
    assert_eq!(step(Collect), S);
}

#[test]
fn an_account_has_four_links_from_all_its_devices_together() {
    let now = Instant::now();
    let links = Links::default();
    let make = |who, number, now| act(&links, who, &key(number), Create, 0, now);
    for number in 1..=4 {
        let who = if number % 2 == 0 { T } else { STRANGERS[0] };
        let then = now + Duration::from_secs(number.into());
        assert_eq!(make(who, number, then), Done);
    }
    let then = now + Duration::from_secs(5);
    for who in [T, STRANGERS[0]] {
        assert_eq!(make(who, 5, then), AccountFull);
        // The key is looked at first.
        assert_eq!(make(who, 1, then), Used);
    }
    // Another account has its own four.
    assert_eq!(make(STRANGERS[1], 5, then), Done);
    // The first one is over, and only that one.
    let later = now + Duration::from_secs(901);
    assert_eq!(make(T, 6, later), Done);
    assert_eq!(make(T, 7, later), AccountFull);
    // One that was ended gives its place back at once.
    links.end(T, &key(2), later);
    assert_eq!(make(T, 7, later), Done);
}

#[test]
fn a_link_that_has_served_makes_room_and_one_that_was_not_fetched_does_not() {
    let start = Instant::now();
    let now = start + Duration::from_secs(5);
    let links = Links::default();
    let collect = |number| act(&links, T, &key(number), Collect, 0, now);
    let make = |number| act(&links, T, &key(number), Create, 0, now);
    for number in 1..=4 {
        let then = start + Duration::from_secs(number.into());
        for step in TABLE[6].1 {
            assert_ne!(act(&links, T, &key(number), *step, 7, then), Used);
        }
    }
    assert_eq!(make(5), AccountFull);
    assert_eq!(collect(3), S);
    assert_eq!(collect(2), S);
    // The older of the two that were fetched goes, and only then.
    assert_eq!(collect(2), S);
    assert_eq!(make(5), Done);
    assert_eq!([1, 2, 3, 4, 5].map(collect), [S, Used, S, S, Waiting]);
}

#[test]
fn at_the_limit_of_all_links_nobody_gets_another_and_none_is_lost() {
    let now = Instant::now();
    let links = Links::default();
    // Three for each account, so that no account is at its own limit. The last one has one.
    let who = |number: u16| {
        let mut account = [0; 16];
        account[..2].copy_from_slice(&(number / 3).to_be_bytes());
        Owner {
            account: AccountId(account),
            device: DeviceId([1; 16]),
        }
    };
    let make = |who, number| act(&links, who, &key(number), Create, 0, now);
    for number in 0..1_000 {
        assert_eq!(make(who(number), number), Done, "{number}");
    }
    // An account that has three, and one that has none.
    for asking in [who(0), who(3_000)] {
        assert_eq!(make(asking, 1_000), Full);
    }
    assert!((0..1_000).all(|number| links.is_there(&key(number), now)));
    assert!(!links.is_there(&key(1_000), now));

    links.end(who(999), &key(999), now);
    assert_eq!(make(who(3_000), 1_000), Done);
    assert_eq!(make(who(3_000), 1_001), Full);
    // When all are over, there is room again.
    let later = act(&links, who(0), &key(1_001), Create, 0, now + OVER);
    assert_eq!(later, Done);
}

/// Who does what with which link, and how many seconds after the step before.
type Move = (u16, usize, Do, u64);

fn moves() -> impl Strategy<Value = Vec<Move>> {
    let who = prop_oneof![9 => Just(0_usize), 1 => 1_usize..3];
    // `End` and a long wait are rare, or few links live until they are approved.
    let what = prop_oneof![99 => proptest::sample::select(&ALL[..9]), 1 => Just(End)];
    let wait = prop_oneof![180 => Just(0_u64), 19 => 1_u64..60, 1 => 890_u64..910];
    vec((0_u16..2, who, what, wait), 0..200)
}

/// What was seen of a link since it was made.
#[derive(Default)]
struct Past {
    owner: usize,
    steps: Vec<Do>,
    /// `Hand` or `HandOther`.
    handed: Option<Do>,
    approval: Option<u8>,
}

/// Holds that an approval is taken once, from the owner of this very link, for the hand-over that it has, and only after the hand-over, its showing,
/// the reveal and the fetching of `r` in this order; and that `sealed` is what that approval brought. Gives how often
/// `sealed` came.
fn run(moves: &[Move]) -> usize {
    let people = [T, STRANGERS[0], STRANGERS[1]];
    let links = Links::default();
    let mut now = Instant::now();
    let mut pasts: [Past; 2] = Default::default();
    let mut sealed = 0;
    for (number, (link, who, what, wait)) in (0_u8..).zip(moves) {
        now += Duration::from_secs(*wait);
        let past = &mut pasts[usize::from(*link)];
        let said = act(&links, people[*who], &key(*link), *what, number, now);
        match (what, said) {
            (Create, Done) => {
                *past = Past {
                    owner: *who,
                    ..Past::default()
                };
            }
            (Hand | HandOther, Done) => {
                past.steps.push(Hand);
                past.handed = Some(*what);
            }
            (Pending, Said::Handover(_)) | (Reveal, Done) | (Collect, Said::R) => {
                past.steps.push(*what);
            }
            (Approve | ApproveOther, Done) => {
                let of = if *what == Approve { Hand } else { HandOther };
                assert_eq!(past.handed, Some(of));
                let mut steps = past.steps.iter();
                let in_order = [Hand, Pending, Reveal, Collect]
                    .iter()
                    .all(|step| steps.any(|done| done == step));
                assert!(in_order, "{:?}", past.steps);
                assert_eq!(past.owner, *who);
                assert_eq!(past.approval, None);
                past.approval = Some(number);
            }
            (Collect, Said::Sealed(of)) => {
                assert_eq!(past.approval, Some(of));
                sealed += 1;
            }
            _ => {}
        }
    }
    sealed
}

proptest! {
    #[test]
    fn no_order_of_calls_gives_what_is_sealed_without_an_approval(moves in moves()) {
        run(&moves);
    }
}

#[test]
fn the_orders_that_are_tried_do_reach_approvals() {
    let mut runner = TestRunner::deterministic();
    let reached = (0..256)
        .filter(|_| run(&moves().new_tree(&mut runner).unwrap().current()) > 0)
        .count();
    assert!(reached > 25, "{reached} of 256");
}
