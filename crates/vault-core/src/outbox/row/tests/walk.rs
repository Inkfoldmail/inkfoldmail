//! The walk of SCR-005, chapter "The model", over the real functions of the vault: every order of steps for one submission
//! with one recipient. The edge here is a model of sections 4 and 5, not the code of card T23c.
//!
//! It goes beyond the model of the request: up to three frames under way to the vault and two to the edge, **also across a
//! change of the store**, a store that is lost, one that goes back, and a damaged journal. A product link would drop most of
//! those frames, so this is the harder case.

use std::collections::HashMap;

use super::*;

const KEY_END: u64 = 900_000;
/// The clock before the key's end, after it, and 21 days after the submission was made.
const TIMES: [u64; 3] = [100, 1_000_000, 100 + 1_814_400];

/// A rule that is broken on purpose, to see that the walk finds it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Broken {
    Nothing,
    /// The edge drops a finished journal before its `OutDone`.
    EdgeForgets,
    /// The vault does not notice another store, or one that went back.
    StoreUnnoticed,
    /// The vault asks about an unknown row, and believes the answer.
    AsksUnknown,
    /// The edge refuses the bytes, and takes the same bytes when they come again.
    VerdictChanges,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum ToVault {
    OutStore([u8; 16], u64),
    Status(Status),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum ToEdge {
    Submit,
    /// Numbered only: a `Submit` that the vault has written another behind. Its `Send` carries an older `ask`.
    OlderSubmit,
    Pieces,
    SubmitStop,
    OutDone,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Journal {
    number: u64,
    /// The final status. Without one the edge still tries.
    end: Option<Status>,
    done: bool,
}

#[derive(Clone, PartialEq, Eq, Hash)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one independent fact of the model"
)]
struct World {
    row: Row,
    store: Store,
    /// The vault heard an `OutStore` on this link.
    link: bool,
    /// The vault waits for the answer to its last `Submit`.
    asked: bool,
    vault_has_key: bool,
    to_vault: Vec<ToVault>,
    to_edge: Vec<ToEdge>,
    name: [u8; 16],
    number: u64,
    journal: Option<Journal>,
    /// A `Submit` was answered `Send`.
    body: bool,
    edge_has_key: bool,
    /// Whether the edge takes these bytes, once it has said so.
    verdict: Option<bool>,
    time: usize,
    copies: u8,
    /// The edge stopped between a server's answer and its sync.
    stops: u8,
    /// Lost, put back or damaged.
    faults: u8,
    put_back: bool,
    /// A `Send` names the `Submit` that it answers (SCR-126).
    numbered: bool,
}

impl World {
    fn new() -> Self {
        Self {
            row: Row {
                state: State::Queued,
                blob: true,
                store: None,
                created: TIMES[0],
                hold_until: None,
            },
            // One submission of somebody else was accepted, so a store that goes back can be seen.
            store: Store::named(None, [1; 16], 1).0,
            link: true,
            asked: false,
            vault_has_key: true,
            to_vault: Vec::new(),
            to_edge: Vec::new(),
            name: [1; 16],
            number: 1,
            journal: None,
            body: false,
            edge_has_key: true,
            verdict: None,
            time: 0,
            copies: 0,
            stops: 0,
            faults: 0,
            put_back: false,
            numbered: false,
        }
    }

    fn now(&self) -> u64 {
        TIMES[self.time]
    }

    fn vault_may_write(&self) -> bool {
        self.to_edge.len() < 2
    }

    fn edge_may_write(&self) -> bool {
        self.to_vault.len() < 3
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut next = self.clone();
        change(&mut next);
        next
    }

    fn say(&mut self, status: Status) {
        self.to_vault.push(ToVault::Status(status));
    }

    /// Writes a `Submit`. Numbered, its `ask` is greater than every earlier one, so no `Send` under way is in time.
    fn submit(&mut self) {
        if self.numbered {
            for frame in &mut self.to_vault {
                if *frame == ToVault::Status(IN_TIME) {
                    *frame = ToVault::Status(LATE);
                }
            }
            for frame in &mut self.to_edge {
                if *frame == ToEdge::Submit {
                    *frame = ToEdge::OlderSubmit;
                }
            }
        }
        self.to_edge.push(ToEdge::Submit);
        self.asked = true;
    }

    /// A new link, or a new start of either side. What was under way is gone.
    fn new_link(&mut self) {
        self.to_vault = vec![ToVault::OutStore(self.name, self.number)];
        self.to_edge.clear();
        self.body = false;
        self.asked = false;
        self.link = false;
    }

    /// The edge comes back with another disk, and the frames under way are still there.
    fn new_disk(&mut self) {
        self.number = 0;
        self.journal = None;
        self.body = false;
        self.faults += 1;
        self.to_vault
            .push(ToVault::OutStore(self.name, self.number));
    }

    fn vault_steps(&self, broken: Broken, steps: &mut Vec<Self>) {
        let now = self.now();
        steps.push(self.with(|next| next.asked = false));
        steps.push(self.with(|next| next.row = next.row.at(now, Some(&next.store))));
        if self.row.state == State::Queued {
            steps.push(self.with(|next| next.row = next.row.cancel().unwrap()));
        }
        if !self.vault_may_write() {
            return;
        }
        if broken == Broken::AsksUnknown
            && self.link
            && !self.asked
            && matches!(self.row.state, State::Unknown)
        {
            steps.push(self.with(Self::submit));
        }
        steps.push(self.with(|next| {
            let gate = Gate {
                store: Some(&self.store),
                link: self.link,
                active: true,
                account_from: 0,
                open: self.asked,
                key_end: self.vault_has_key.then_some(KEY_END),
            };
            let (row, submit) = self.row.begin(now, &gate);
            next.row = row;
            if submit {
                next.submit();
            }
        }));
        if !self.to_vault.is_empty() {
            steps.push(self.with(|next| match next.to_vault.remove(0) {
                ToVault::OutStore(name, accepted) => {
                    next.link = true;
                    if broken != Broken::StoreUnnoticed {
                        let (store, named) = Store::named(Some(&next.store), name, accepted);
                        next.store = store;
                        next.vault_has_key &= named != Named::Another;
                    }
                }
                ToVault::Status(status) => next.vault_hears(status, broken),
            }));
        }
    }

    fn vault_hears(&mut self, status: Status, broken: Broken) {
        // Numbered, a `Send` with an older `ask` leaves the vault waiting for the one of its last `Submit`.
        let older = self.numbered && status == LATE;
        let status = match status {
            Status::Send { .. } => Status::Send {
                in_time: self.asked && !older,
            },
            Status::Accepted(number) => {
                self.store = self.store.accepted(number);
                status
            }
            _ => status,
        };
        self.asked &= older;
        let was = self.row.at(self.now(), Some(&self.store)).state;
        let heard = hear(Some(self.row), status, self.now(), &self.store);
        self.row = heard.row.unwrap();
        if broken == Broken::AsksUnknown && matches!(was, State::Unknown) {
            match status {
                Status::KeyExpired => self.row.state = State::Failed(Failure::KeyExpired),
                Status::Refused => self.row.state = State::Failed(Failure::Refused),
                _ => {}
            }
        }
        self.to_edge.extend(heard.reply.map(|reply| match reply {
            Reply::Pieces => ToEdge::Pieces,
            Reply::SubmitStop => ToEdge::SubmitStop,
            Reply::OutDone => ToEdge::OutDone,
        }));
    }

    fn edge_steps(&self, broken: Broken, faults: bool, steps: &mut Vec<Self>) {
        if let Some(journal) = self.journal {
            self.journal_steps(journal, broken, faults, steps);
        }
        if !self.edge_may_write() || self.to_edge.is_empty() {
            return;
        }
        let next = self.with(|next| {
            next.to_edge.remove(0);
        });
        match self.to_edge[0] {
            ToEdge::SubmitStop => steps.push(next.with(|next| next.body = false)),
            ToEdge::OutDone => steps.push(next.with(|next| {
                if let Some(journal) = &mut next.journal {
                    journal.done = journal.end.is_some();
                }
            })),
            ToEdge::Submit | ToEdge::OlderSubmit => {
                // From the journal, before every other line.
                let known = self
                    .journal
                    .map(|journal| journal.end.unwrap_or(Status::Accepted(journal.number)));
                let answer = known.unwrap_or(if self.edge_has_key {
                    IN_TIME
                } else {
                    Status::KeyExpired
                });
                steps.push(next.with(|next| {
                    next.body = answer == IN_TIME;
                    let older = self.to_edge[0] == ToEdge::OlderSubmit && answer == IN_TIME;
                    next.say(if older { LATE } else { answer });
                }));
            }
            ToEdge::Pieces if !self.body => steps.push(next),
            ToEdge::Pieces => {
                let next = next.with(|next| next.body = false);
                let may_say = |verdict: bool| {
                    self.verdict != Some(!verdict) || broken == Broken::VerdictChanges
                };
                if !self.edge_has_key {
                    steps.push(next.with(|next| next.say(Status::Refused)));
                    return;
                }
                if may_say(false) {
                    steps.push(next.with(|next| {
                        next.verdict = Some(false);
                        next.say(Status::Refused);
                    }));
                }
                if may_say(true) {
                    steps.push(next.with(|next| {
                        next.verdict = Some(true);
                        next.number += 1;
                        next.journal = Some(Journal {
                            number: next.number,
                            end: None,
                            done: false,
                        });
                        next.say(Status::Accepted(next.number));
                    }));
                }
            }
        }
    }

    fn journal_steps(&self, journal: Journal, broken: Broken, faults: bool, steps: &mut Vec<Self>) {
        let ends = |end| {
            self.with(|next| {
                next.journal = Some(Journal {
                    end: Some(end),
                    ..journal
                });
            })
        };
        let Some(end) = journal.end else {
            steps.push(ends(Status::Undelivered));
            steps.push(ends(Status::Delivered).with(|next| next.copies += 1));
            if self.stops == 0 {
                steps.push(self.with(|next| {
                    next.copies += 1;
                    next.stops += 1;
                    next.new_link();
                }));
            }
            if faults && self.faults < 2 {
                steps.push(ends(Status::Lost).with(|next| next.faults += 1));
            }
            return;
        };
        if !journal.done && self.edge_may_write() {
            steps.push(self.with(|next| next.say(end)));
        }
        if journal.done && !self.edge_has_key {
            steps.push(self.with(|next| next.journal = None));
        }
        if broken == Broken::EdgeForgets && self.faults < 2 {
            steps.push(self.with(|next| {
                next.journal = None;
                next.faults += 1;
            }));
        }
    }

    fn steps(&self, broken: Broken, faults: bool) -> Vec<Self> {
        let mut steps = Vec::new();
        self.vault_steps(broken, &mut steps);
        self.edge_steps(broken, faults, &mut steps);
        steps.push(self.with(Self::new_link));
        // The queue of the edge ends before the key does (R10).
        let tries = self.journal.is_some_and(|journal| journal.end.is_none());
        if self.time + 1 < TIMES.len() && !tries {
            steps.push(self.with(|next| {
                next.time += 1;
                next.edge_has_key = false;
            }));
        }
        if faults && self.faults < 2 && self.edge_may_write() {
            steps.push(self.with(|next| {
                next.name[0] += 1;
                next.edge_has_key = false;
                next.new_disk();
            }));
            if self.number > 0 {
                steps.push(self.with(|next| {
                    next.put_back = true;
                    next.new_disk();
                }));
            }
        }
        steps
    }

    /// The vault says that sending again is safe, and it is not.
    fn is_false_no(&self) -> bool {
        let says_no = matches!(
            self.row.state,
            State::Failed(Failure::KeyExpired | Failure::Refused)
        );
        let tries = self.journal.is_some_and(|journal| journal.end.is_none());
        says_no && (self.copies > 0 || tries)
    }

    /// More copies than one, and one for each stop in the window. A disk that was put back tries again what it had finished
    /// (row S2).
    fn has_too_many_copies(&self) -> bool {
        self.copies > 1 + self.stops + u8::from(self.put_back)
    }

    /// Unknown when it is next looked at, past its 21 days, with no journal and no copy out.
    fn is_left_open_by_its_age(&self) -> bool {
        let row = self.row.at(self.now(), Some(&self.store));
        matches!(row.state, State::Unknown)
            && self.now() - row.created >= 1_814_400
            && self.journal.is_none()
            && self.copies == 0
    }

    /// The checks of the table `submission` (SCR-005, change 4).
    fn fits_the_table(&self) -> bool {
        let row = &self.row;
        match row.state {
            State::Held | State::Queued => row.blob,
            State::Sending => row.store.is_some(),
            _ => !row.blob,
        }
    }
}

fn is_final(state: State) -> bool {
    matches!(state, State::Delivered | State::Failed(_) | State::Canceled)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Found {
    states: usize,
    false_no: usize,
    too_many_copies: usize,
    /// States from which no order of steps leads to a final row.
    never_final: usize,
    /// Those of them that stay open for another reason than their age.
    open_otherwise: usize,
}

/// Every state that some order of steps reaches.
fn walk(broken: Broken, faults: bool) -> Found {
    walk_from(World::new(), broken, faults)
}

fn walk_from(start: World, broken: Broken, faults: bool) -> Found {
    let mut numbers = HashMap::from([(start.clone(), 0)]);
    let mut worlds = vec![start];
    let mut before: Vec<Vec<usize>> = vec![Vec::new()];
    let mut here = 0;
    while here < worlds.len() {
        assert!(here < 1_000_000, "the model has no end");
        let world = worlds[here].clone();
        for next in world.steps(broken, faults) {
            assert!(next.fits_the_table(), "{:?}", next.row);
            assert!(world.row.blob || !next.row.blob, "the blob came back");
            if is_final(world.row.state) {
                assert_eq!(next.row, world.row, "the first result stays");
            }
            let number = *numbers.entry(next).or_insert_with_key(|next| {
                worlds.push(next.clone());
                before.push(Vec::new());
                worlds.len() - 1
            });
            before[number].push(here);
        }
        here += 1;
    }

    let mut ends: Vec<bool> = worlds
        .iter()
        .map(|world| is_final(world.row.state))
        .collect();
    let mut open: Vec<usize> = (0..worlds.len()).filter(|&number| ends[number]).collect();
    while let Some(number) = open.pop() {
        for &earlier in &before[number] {
            if !ends[earlier] {
                ends[earlier] = true;
                open.push(earlier);
            }
        }
    }
    let count = |is: fn(&World) -> bool| worlds.iter().filter(|world| is(world)).count();
    Found {
        states: worlds.len(),
        false_no: count(World::is_false_no),
        too_many_copies: count(World::has_too_many_copies),
        never_final: ends.iter().filter(|&&ends| !ends).count(),
        open_otherwise: worlds
            .iter()
            .zip(&ends)
            .filter(|&(world, &ends)| !ends && !world.is_left_open_by_its_age())
            .count(),
    }
}

#[test]
fn with_its_store_every_row_ends_and_no_answer_is_false() {
    let found = walk(Broken::Nothing, false);
    // Never final are only those whose 21 days passed before the edge took them.
    let expected = Found {
        states: found.states,
        never_final: found.never_final,
        ..Found::default()
    };
    assert_eq!(found, expected, "{found:?}");
    // Measured: 4,014. Far fewer mean that the walk does not get everywhere any more.
    assert!(found.states >= 4_000, "{found:?}");
}

#[test]
fn no_answer_is_false_when_the_store_is_lost_or_goes_back() {
    let found = walk(Broken::Nothing, true);
    assert_eq!((found.false_no, found.too_many_copies), (0, 0), "{found:?}");
    // Measured: 39,156.
    assert!(found.states >= 39_000, "{found:?}");
    // After a lost store nobody will ever know.
    assert!(found.never_final > 0, "{found:?}");
}

#[test]
fn the_walk_finds_a_broken_rule() {
    let found = walk(Broken::EdgeForgets, false);
    assert!(found.false_no > 0 && found.too_many_copies > 0, "{found:?}");
    let found = walk(Broken::StoreUnnoticed, true);
    assert!(found.false_no > 0, "{found:?}");
    let found = walk(Broken::AsksUnknown, true);
    assert!(found.false_no > 0, "{found:?}");
}

/// **A limit of SCR-005, and not of the row** (`plan/status/T25b1.md`, question 1). A status names its submission and not
/// its `Submit`, so a late `Send` passes for the answer to the repeat. Then two bodies are under way, and the row is
/// final after the refusal of the first. If a rule closes this, the walk above can let the verdict change.
#[test]
fn a_refusal_that_the_edge_takes_back_can_be_false() {
    let found = walk(Broken::VerdictChanges, false);
    assert!(found.false_no > 0, "{found:?}");
    assert_eq!(found.too_many_copies, 0, "{found:?}");
}

/// SCR-126: with the number in `Submit` and `Send` the verdict may change and no answer is false. Without it, the test
/// above still finds one.
#[test]
fn numbered_no_refusal_is_false_also_when_the_verdict_changes() {
    let numbered = World {
        numbered: true,
        ..World::new()
    };
    let found = walk_from(numbered, Broken::VerdictChanges, false);
    assert_eq!((found.false_no, found.too_many_copies), (0, 0), "{found:?}");
    // Measured: 2,834. Fewer than unnumbered, because no second body goes.
    assert!(found.states >= 2_800, "{found:?}");
}

/// The same with stores that are lost, put back and damaged.
#[test]
fn numbered_no_refusal_is_false_when_the_store_is_lost_or_goes_back() {
    let numbered = World {
        numbered: true,
        ..World::new()
    };
    let found = walk_from(numbered, Broken::VerdictChanges, true);
    assert_eq!((found.false_no, found.too_many_copies), (0, 0), "{found:?}");
    // Measured: 21,053.
    assert!(found.states >= 21_000, "{found:?}");
}

/// Numbered, an older `Send` is not the answer that the vault waits for.
#[test]
fn numbered_an_older_send_leaves_the_vault_waiting() {
    let mut world = World {
        numbered: true,
        ..World::new()
    };
    world.row = SENDING;
    world.asked = true;
    world.vault_hears(LATE, Broken::Nothing);
    assert!(world.asked);
    world.vault_hears(IN_TIME, Broken::Nothing);
    assert!(!world.asked);
}
