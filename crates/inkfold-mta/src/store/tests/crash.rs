//! A power cut and an error at every step (SCR-097, test 4), under both rules for two names.

use std::collections::{BTreeMap, BTreeSet};

use proptest::collection::vec;
use proptest::prelude::*;

use super::*;
use crate::queue::Queue;

#[derive(Clone, Debug)]
enum Call {
    Take(char),
    /// A body that is given up after its checks.
    Refuse(char),
    Append(char, Line),
    /// `remove_old` this long after the acceptance.
    RemoveOld(u64),
}

/// What the program was told of one submission.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Told {
    accepted: Option<u64>,
    /// The number of its lines whose sync was reported.
    lines: usize,
    /// Every line of the journal, and one more if its call failed.
    tried: Vec<String>,
    /// Its removal began.
    may_be_gone: bool,
}

type Book = BTreeMap<char, Told>;

fn texts(lines: &[Line]) -> Vec<String> {
    let text = |line: &Line| match line {
        Line::Fact(fact) => format!("{fact:?}"),
        Line::BeforeDot(places) => format!("dot {places:?}"),
        Line::OutDone => "done".into(),
    };
    lines.iter().map(text).collect()
}

/// A program that uses the store, opens it again when it has stopped, and keeps book of what it was told.
struct Program {
    fs: FakeFs,
    store: Option<Store>,
    book: Book,
}

impl Program {
    fn call(&mut self, call: &Call) {
        if self.fs.crashed() {
            return;
        }
        let Some(store) = &self.store else {
            return;
        };
        match call {
            Call::Take(letter) => {
                if self
                    .book
                    .get(letter)
                    .is_some_and(|told| told.accepted.is_some())
                {
                    return;
                }
                let accepted = take(store, id(*letter)).ok();
                let told = self.book.entry(*letter).or_default();
                told.accepted = accepted;
            }
            Call::Refuse(letter) => {
                let body = store
                    .begin(&submit(id(*letter)))
                    .and_then(|writer| writer.write(PARCEL)?.finish());
                drop(body);
            }
            Call::Append(letter, line) => {
                let told = self.book.entry(*letter).or_default();
                match store.append(&id(*letter), line) {
                    Ok(stored) => {
                        assert_eq!(told.lines, told.tried.len());
                        told.tried.extend(texts(&[stored]));
                        told.lines += 1;
                    }
                    Err(Error::BadLine | Error::NotFound | Error::Stopped) => {}
                    Err(_) => told.tried.extend(texts(std::slice::from_ref(line))),
                }
            }
            Call::RemoveOld(after) => {
                for told in self.book.values_mut() {
                    told.may_be_gone |= told.tried.last().is_some_and(|line| line == "done");
                }
                let _ = store.remove_old(NOW + after).is_ok();
            }
        }
        if !self.fs.crashed()
            && self
                .store
                .as_ref()
                .is_some_and(|store| store.highest().is_err())
        {
            self.open_again();
        }
    }

    /// After a stop, without a power cut. What the store says then counts as told.
    fn open_again(&mut self) {
        self.store = None;
        self.store = open(&self.fs).ok().map(|(store, _)| store);
        let Some(store) = &self.store else {
            return;
        };
        let live = self.fs.live();
        for (letter, told) in &mut self.book {
            match (store.answer(&id(*letter)), lines_on(&live, id(*letter))) {
                (Ok(Answer::Unknown), None) => {
                    assert!(told.accepted.is_none() || told.may_be_gone);
                    *told = Told::default();
                }
                (Ok(_), Some(lines)) => {
                    let number = live.keys().find_map(|(_, text)| {
                        let (name, _) = FileName::parse(text.as_ref())?;
                        (name.id == id(*letter)).then_some(name.number)
                    });
                    told.accepted = number;
                    told.tried = texts(&lines);
                    told.lines = lines.len();
                }
                (Ok(answer), None) => panic!("{answer:?} without a journal"),
                // The sync of this journal failed: nothing was said.
                (Err(_), _) => {}
            }
        }
    }
}

fn run(script: &[Call], faults: &[(usize, Fault)]) -> (FakeFs, Book, usize) {
    let (fs, store) = empty();
    let start = fs.operations();
    for (operation, fault) in faults {
        fs.fail(start + operation, *fault);
    }
    let mut program = Program {
        fs: fs.clone(),
        store: Some(store),
        book: Book::new(),
    };
    for call in script {
        program.call(call);
    }
    // Before the store ends, so that a power cut comes before it can clean up.
    let operations = fs.operations() - start;
    (fs, program.book, operations)
}

type Make = fn(&Disk) -> FakeFs;
const BOTH_RULES: [Make; 2] = [FakeFs::new, FakeFs::with_one_link];

/// Opens the store on what a crash left and checks it against what was told.
fn check_start(fs: &FakeFs, book: &Book) {
    let (store, found) = open(fs).unwrap();
    // `Lost` is never said of any of these, and no line was damaged.
    assert_eq!(
        (found.marked, found.journals_gone, found.marks_replaced),
        (0, 0, 0)
    );
    let live = fs.live();
    // The start itself is on the disk: another crash changes nothing.
    assert_eq!(fs.all_crashes(), BTreeSet::from([live.clone()]));
    assert!(live.keys().all(|(dir, _)| *dir != Dir::Tmp));
    for (letter, told) in book {
        let id = id(*letter);
        let answer = store.answer(&id).unwrap();
        let Some(lines) = lines_on(&live, id) else {
            assert!(
                told.accepted.is_none() || told.may_be_gone,
                "{letter} is lost"
            );
            assert_eq!(answer, Answer::Unknown);
            continue;
        };
        let texts = texts(&lines);
        assert!(texts.len() >= told.lines, "a line of {letter} is lost");
        assert_eq!(texts[..], told.tried[..texts.len()]);
        let waiting = found
            .waiting
            .iter()
            .find(|waiting| waiting.head.name.id == id);
        let end = lines.iter().find_map(|line| match line {
            Line::Fact(Fact::Ended(end)) => Some(*end),
            _ => None,
        });
        if let Some(end) = end {
            assert_eq!(answer, Answer::Final(end));
            assert!(waiting.is_none());
            assert!(matches!(store.parcel(&id), Err(Error::NotFound)));
        } else {
            let waiting = waiting.unwrap();
            assert_eq!(answer, Answer::Accepted(waiting.head.name.number));
            assert_eq!(read_all(store.parcel(&id).unwrap()).unwrap(), PARCEL);
            // A queue built from the facts is the one that ran.
            let build = |facts: &mut dyn Iterator<Item = &Fact>| {
                let mut queue = Queue::new(2, Duration::from_secs(KEY_ENDS - NOW)).unwrap();
                facts.for_each(|fact| queue.apply(fact).unwrap());
                queue
            };
            let mut ran = lines.iter().filter_map(|line| match line {
                Line::Fact(fact) => Some(fact),
                _ => None,
            });
            assert_eq!(build(&mut waiting.facts.iter()), build(&mut ran));
            let open_dot = lines
                .last()
                .is_some_and(|line| matches!(line, Line::BeforeDot(_)));
            assert_eq!(!waiting.before_dot.is_empty(), open_dot);
        }
        assert!(store.highest().unwrap() >= told.accepted.unwrap_or(0));
    }
    // A parcel is there only for a message that waits.
    let parcels = live.keys().filter(|(_, text)| text.ends_with(".vop"));
    assert_eq!(parcels.count(), found.waiting.len());
}

/// Every state that a fault at any operation of a start on this disk can leave.
fn after_every_failed_start(disk: &Disk, make: Make) -> BTreeSet<Disk> {
    let fs = make(disk);
    assert!(open(&fs).is_ok());
    let mut left = BTreeSet::new();
    for operation in 0..fs.operations() {
        for fault in Fault::ALL {
            let fs = make(disk);
            fs.fail(operation, fault);
            assert!(
                open(&fs).is_err(),
                "a start opened after {fault:?} at {operation}"
            );
            left.extend(fs.all_crashes());
        }
    }
    left
}

/// Starts on every one of these disks, and again after a fault at every operation of that start, until no disk is new.
fn walk_every_start(mut left: BTreeSet<(Disk, Book)>, make: Make) -> usize {
    let mut done = BTreeSet::new();
    // What a start leaves does not depend on what was told.
    let mut known = BTreeMap::new();
    while let Some((disk, book)) = left.pop_first() {
        check_start(&make(&disk), &book);
        let next = known
            .entry(disk.clone())
            .or_insert_with(|| after_every_failed_start(&disk, make));
        for disk in &*next {
            let next = (disk.clone(), book.clone());
            if !done.contains(&next) {
                left.insert(next);
            }
        }
        done.insert((disk, book));
    }
    done.len()
}

fn walk_every_fault(script: &[Call], second_faults: bool) {
    let (_, _, operations) = run(script, &[]);
    let mut left = BTreeSet::new();
    let mut add = |faults: &[(usize, Fault)]| {
        let (fs, book, _) = run(script, faults);
        left.extend(
            fs.all_crashes()
                .into_iter()
                .map(|disk| (disk, book.clone())),
        );
    };
    add(&[]);
    for first in 0..operations {
        for fault in Fault::ALL {
            add(&[(first, fault)]);
            if !second_faults || matches!(fault, Fault::CrashBefore | Fault::CrashAfter) {
                continue;
            }
            // The program goes on after an error, into every second fault.
            for second in first + 1..operations + 20 {
                for next in Fault::ALL {
                    add(&[(first, fault), (second, next)]);
                }
            }
        }
    }
    for make in BOTH_RULES {
        assert!(walk_every_start(left.clone(), make) >= left.len());
    }
}

#[test]
fn fr_3_taking_a_message_survives_two_faults_at_every_step() {
    walk_every_fault(&[Call::Refuse('a'), Call::Take('a')], true);
}

#[test]
fn fr_3_a_number_that_was_not_given_out_is_used_again_safely() {
    walk_every_fault(&[Call::Take('a'), Call::Take('b')], true);
}

#[test]
fn fr_3_the_life_of_a_message_survives_a_fault_at_every_step() {
    let mut script = vec![Call::Take('a')];
    script.extend(whole_life().into_iter().map(|line| Call::Append('a', line)));
    script.extend([
        Call::RemoveOld(0),
        Call::Take('b'),
        Call::Append('b', before_dot()),
        Call::RemoveOld(20 * DAY),
    ]);
    walk_every_fault(&script, false);
}

#[test]
fn fr_3_the_lines_of_a_message_survive_two_faults_at_every_step() {
    let script: Vec<Call> = [Call::Take('a')]
        .into_iter()
        .chain(whole_life().into_iter().map(|line| Call::Append('a', line)))
        .collect();
    walk_every_fault(&script, true);
}

fn calls() -> impl Strategy<Value = Call> {
    let letter = prop_oneof![Just('a'), Just('b'), Just('c')];
    (letter, 0..11_u8).prop_map(|(letter, what)| {
        let append = |line| Call::Append(letter, line);
        match what {
            0 | 1 => Call::Take(letter),
            2 => Call::Refuse(letter),
            3 => append(before_dot()),
            4 => append(both_delivered()),
            5 => append(attempted(
                3,
                &[(0, Outcome::Unanswered), (1, Outcome::Failed(None))],
            )),
            6 => append(bounce(7)),
            7 => append(Line::Fact(Fact::Stored([7; 16]))),
            8 => append(ended(End::Delivered)),
            9 => append(Line::OutDone),
            _ => Call::RemoveOld(20 * DAY),
        }
    })
}

proptest! {
    #[test]
    fn fr_3_random_calls_and_crashes_with_any_prefix_lose_nothing(
        calls in vec(calls(), 0..40),
        crash_at in 0_usize..200,
        picks in vec(any::<usize>(), 20),
    ) {
        let (fs, book, _) = run(&calls, &[(crash_at, Fault::CrashBefore)]);
        let mut picks = picks.into_iter().cycle();
        let left = fs.crash(|ways| picks.next().unwrap() % ways);
        for make in BOTH_RULES {
            check_start(&make(&left), &book);
        }
    }
}
