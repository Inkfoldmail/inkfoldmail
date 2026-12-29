//! An honest client and its vault, with every request and every answer a message of its own that can be slow
//! or lost.
//!
//! The client keeps the rules of SCR-060, decision 5, "The client's half". The vault refuses a proof that is
//! more than 60 s old or ahead by its own clock (the starting values of SCR-045), and that clock may jump.
//! With the vault's clock 60 s behind, a request can be handled 120 s after it was sent.

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;

use super::fixture::*;
use super::*;

type Text = Zeroizing<String>;

#[derive(Clone, Copy, PartialEq)]
enum Call {
    Use,
    Refresh,
}

struct Request {
    id: usize,
    call: Call,
    token: Text,
    signed: u64,
}

struct Answer {
    id: usize,
    call: Call,
    token: Text,
    what: What,
}

enum What {
    Accepted,
    Pair(Pair),
    Invalid,
    TooOften,
    /// The proof was refused. The client tries again.
    Proof,
}

#[derive(Clone, Copy, Debug)]
enum Event {
    Use,
    Refresh,
    GiveUp,
    /// A refresh that the client gives up while its request is under way.
    GivenUp,
    /// A message on its way arrives, the n-th that there is.
    Request(usize),
    Answer(usize),
    LoseRequest(usize),
    LoseAnswer(usize),
    /// A call whose request and answer arrive at once.
    WholeUse,
    WholeRefresh,
    Wait(u64),
    /// How far the vault's clock is ahead of the client's.
    Clock(i64),
    Login,
}

struct World {
    vault: Store,
    now: u64,
    ahead: i64,
    requests: Vec<Request>,
    answers: Vec<Answer>,
    next: usize,

    pair: Pair,
    /// The refresh token before it, until a request with the pair was accepted.
    kept: Option<Text>,
    waiting: Option<usize>,
    access_invalid: bool,
    refresh_invalid: bool,
    /// Breaks the rule that only the answer to the latest refresh counts.
    takes_late: bool,

    /// How often the vault gave the verdict, and how often the password was asked for.
    revoked: usize,
    asked: usize,
}

impl World {
    fn new() -> Self {
        let (vault, pair) = Store::logged_in();
        Self {
            vault,
            now: NOW,
            ahead: 0,
            requests: Vec::new(),
            answers: Vec::new(),
            next: 0,
            pair,
            kept: None,
            waiting: None,
            access_invalid: false,
            refresh_invalid: false,
            takes_late: false,
            revoked: 0,
            asked: 0,
        }
    }

    fn run(&mut self, events: &[Event]) {
        for event in events {
            self.step(*event);
        }
    }

    fn step(&mut self, event: Event) {
        match event {
            Event::Use => self.send(Call::Use, self.pair.access_token.clone()),
            Event::Refresh => self.refresh(),
            Event::GiveUp => self.waiting = None,
            Event::GivenUp => self.run(&[Event::GiveUp, Event::Refresh, Event::GiveUp]),
            Event::Request(at) if !self.requests.is_empty() => {
                let request = self.requests.remove(at % self.requests.len());
                self.handle(request);
            }
            Event::Answer(at) if !self.answers.is_empty() => {
                let answer = self.answers.remove(at % self.answers.len());
                self.receive(answer);
            }
            Event::LoseRequest(at) if !self.requests.is_empty() => {
                self.requests.remove(at % self.requests.len());
            }
            Event::LoseAnswer(at) if !self.answers.is_empty() => {
                self.answers.remove(at % self.answers.len());
            }
            Event::WholeUse => self.whole(Event::Use),
            Event::WholeRefresh => self.whole(Event::Refresh),
            Event::Wait(seconds) => self.now += seconds,
            Event::Clock(ahead) => self.ahead = ahead,
            Event::Login => self.login(),
            _ => {}
        }
        self.vault.now = self.now.checked_add_signed(self.ahead).unwrap();
    }

    fn whole(&mut self, call: Event) {
        let sent = self.requests.len();
        self.step(call);
        if self.requests.len() > sent {
            self.step(Event::Request(sent));
            self.step(Event::Answer(self.answers.len() - 1));
        }
    }

    fn send(&mut self, call: Call, token: Text) {
        self.next += 1;
        self.requests.push(Request {
            id: self.next,
            call,
            token,
            signed: self.now,
        });
    }

    fn refresh(&mut self) {
        // One at a time.
        if self.waiting.is_some() {
            return;
        }
        let token = if !self.refresh_invalid {
            self.pair.refresh_token.clone()
        } else if !self.access_invalid {
            // Both must be invalid before the kept one is sent.
            return self.send(Call::Use, self.pair.access_token.clone());
        } else if let Some(kept) = &self.kept {
            kept.clone()
        } else {
            return self.ask();
        };
        self.send(Call::Refresh, token);
        self.waiting = Some(self.next);
    }

    fn ask(&mut self) {
        self.asked += 1;
        self.login();
    }

    fn login(&mut self) {
        self.waiting = None;
        self.take(None, Store::login);
    }

    fn take(&mut self, kept: Option<Text>, pair: impl FnOnce(&mut Store) -> Pair) {
        self.pair = pair(&mut self.vault);
        self.kept = kept;
        self.access_invalid = false;
        self.refresh_invalid = false;
    }

    /// The vault: a dead token, the proof, then the rules.
    fn handle(&mut self, request: Request) {
        let (token, call) = (request.token, request.call);
        let dead = match call {
            Call::Use => self.vault.origin(&token).is_none(),
            Call::Refresh => self.vault.judge(&token) == Judgment::Unknown,
        };
        let what = if dead {
            What::Invalid
        } else if self.vault.now.abs_diff(request.signed) > 60 {
            What::Proof
        } else if call == Call::Use {
            assert!(self.vault.uses(&token));
            What::Accepted
        } else {
            match self.vault.answer(&token) {
                Refreshed::Pair(pair) => What::Pair(pair),
                Refreshed::InvalidToken => What::Invalid,
                Refreshed::TooOften { .. } => What::TooOften,
                Refreshed::Reused => {
                    self.revoked += 1;
                    What::Invalid
                }
            }
        };
        self.answers.push(Answer {
            id: request.id,
            call,
            token,
            what,
        });
    }

    fn receive(&mut self, answer: Answer) {
        if answer.call == Call::Refresh {
            if self.waiting == Some(answer.id) {
                self.waiting = None;
            } else if !self.takes_late {
                return;
            }
        }
        let of_pair =
            *answer.token == *self.pair.access_token || *answer.token == *self.pair.refresh_token;
        match (answer.what, answer.call) {
            // The token that was sent is the one before the new pair.
            (What::Pair(pair), _) => self.take(Some(answer.token), |_| pair),
            (What::Accepted | What::TooOften, _) if of_pair => self.kept = None,
            (What::Invalid, Call::Use) if of_pair => self.access_invalid = true,
            (What::Invalid, Call::Refresh) if of_pair => self.refresh_invalid = true,
            // The kept one was the last.
            (What::Invalid, Call::Refresh) => self.ask(),
            _ => {}
        }
    }
}

fn event() -> impl Strategy<Value = Event> {
    let at = 0..4_usize;
    prop_oneof![
        2 => Just(Event::Use),
        2 => Just(Event::Refresh),
        2 => Just(Event::GiveUp),
        3 => Just(Event::GivenUp),
        3 => at.clone().prop_map(Event::Request),
        3 => at.clone().prop_map(Event::Answer),
        1 => at.clone().prop_map(Event::LoseRequest),
        1 => at.prop_map(Event::LoseAnswer),
        4 => Just(Event::WholeUse),
        5 => Just(Event::WholeRefresh),
        2 => prop::sample::select(vec![1, 60, 119, 120, 120, 120, 121, 900]).prop_map(Event::Wait),
        1 => prop::sample::select(vec![-3600, -60, -60, -60, -60, 0, 60, 3600]).prop_map(Event::Clock),
        1 => Just(Event::Login),
    ]
}

fn histories() -> impl Strategy<Value = (usize, Vec<Event>)> {
    (prop_oneof![Just(3_usize), Just(32)], vec(event(), 1..60))
}

/// Runs a history and then lets the client come to rest: its calls arrive until one is accepted.
fn outcome(late_seconds: u64, max_access: usize, events: &[Event]) -> World {
    let mut world = World::new();
    world.vault.rules.late_seconds = late_seconds;
    world.vault.rules.max_access = max_access;
    world.run(events);
    world.run(&[Event::Clock(0), Event::GiveUp]);
    for _ in 0..4 {
        world.run(&[Event::WholeUse, Event::WholeRefresh, Event::Wait(900)]);
    }
    world
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// All waits together are far below 30 days, so no password is asked for because of the time.
    #[test]
    fn inv_4_an_honest_device_is_never_revoked_and_never_asked(
        (max_access, events) in histories(),
    ) {
        let world = outcome(120, max_access, &events);
        prop_assert_eq!(world.revoked, 0);
        prop_assert_eq!(world.asked, 0);
    }
}

/// The histories reach the late copy: one second less, and honest devices are revoked.
#[test]
fn with_119_s_the_same_histories_revoke_honest_devices() {
    let mut runner = TestRunner::deterministic();
    let revoked = (0..2000).filter(|_| {
        let (max_access, events) = histories().new_tree(&mut runner).unwrap().current();
        let world = outcome(119, max_access, &events);
        assert_eq!(outcome(120, max_access, &events).revoked, 0);
        world.revoked > 0
    });
    let revoked = revoked.count();
    println!("{revoked} of 2000 honest devices revoked with 119 s");
    assert!(revoked > 0);
}

/// The first copy arrives 120 s after it was sent, and after the pair of the second was used.
#[test]
fn inv_4_a_copy_that_is_120_s_under_way() {
    let events = [
        Event::Clock(-60),
        Event::Refresh,
        Event::GiveUp,
        Event::WholeRefresh,
        Event::WholeUse,
        Event::Wait(120),
        Event::Request(0),
    ];
    for (late_seconds, revoked) in [(119, true), (120, false)] {
        assert_eq!(outcome(late_seconds, 32, &events).revoked > 0, revoked);
    }
}

/// refresh(R1) gives P2, whose answer is slow. The retry gives P3, which is used, or a login comes in between.
/// Then P2 arrives. Only a client that takes it is asked for the password.
#[test]
fn a_late_answer_is_dropped() {
    let retry = [Event::WholeRefresh, Event::WholeUse];
    let login = [Event::Login, Event::WholeUse];
    for between in [retry, login] {
        for takes_late in [false, true] {
            let mut world = World::new();
            world.takes_late = takes_late;
            world.run(&[Event::Refresh, Event::Request(0), Event::GiveUp]);
            world.run(&between);
            world.step(Event::Answer(0));
            world.run(&[Event::WholeUse, Event::WholeRefresh, Event::WholeRefresh]);
            assert_eq!((world.asked, world.revoked), (usize::from(takes_late), 0));
        }
    }
}
