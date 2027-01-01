//! An honest client and its vault, with every request and every answer a message of its own that can be slow
//! or lost.
//!
//! The client keeps the rules of SCR-060, decision 5, "The client's half". The vault refuses a proof that is
//! more than 60 s old or ahead by its own clock (the starting values of SCR-045), and that clock may jump.
//! With the vault's clock 60 s behind, a request can be handled 120 s after it was sent. After a refused proof
//! the client takes the vault's time from `Date` (SCR-060, decision 4).
//!
//! **A known limit.** The vault's clock is behind, and a refresh is slow and given up. The client takes the
//! vault's time, refreshes and uses the new pair. The vault's clock is set right, and the slow copy arrives:
//! its proof is good, and its token is spent for longer than 120 s. The copy was sent before the request that
//! spent its token and is signed with a later time. The model counts these apart, as `overtaken`.
//!
//! One client rule here is the exception in "The client's half" of SCR-060, decision 5: see
//! [`World::pair_expired`]. Another is that of SCR-091 for a logout without an answer: see [`World::lose_logout`].
//!
//! A thief has the device's key and the pair that it held when he came. His calls arrive at once. A revocation that
//! his act has caused is counted apart, as `caught`.

use std::collections::HashMap;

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
    LogOut,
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
    /// The vault's time when it answered.
    date: u64,
}

enum What {
    Accepted,
    Pair(Pair),
    Invalid,
    TooOften,
    /// The proof was refused. The client tries again.
    Proof,
}

/// The rule that the client does not keep.
#[derive(Clone, Copy, PartialEq)]
enum Breaks {
    Nothing,
    /// Only the answer to the latest refresh counts.
    LateAnswers,
    /// [`World::pair_expired`].
    Expiry,
    /// [`World::lose_logout`].
    Logout,
}

/// The thief's calls of SCR-091's table.
#[derive(Clone, Copy, Debug)]
enum Theft {
    /// With his newest refresh token.
    Refresh,
    /// With the one before the one that he stole.
    RefreshBefore,
    Use,
    LogoutStolen,
    /// With his newest access token.
    LogoutNew,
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
    /// The member logs out, or tries it again.
    Logout,
    WholeLogout,
    Thief(Theft),
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "each is a thing that the client remembers"
)]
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
    /// The logout that waits for its answer.
    logging_out: Option<usize>,
    /// A logout's outcome is not known: no older token is kept until the next login.
    forgets: bool,
    /// Logged out, with every token deleted.
    out: bool,
    thief: Option<Thief>,
    access_invalid: bool,
    refresh_invalid: bool,
    /// The `Date` of the answer that brought the pair.
    pair_date: u64,
    /// How far the client signs ahead of its own clock.
    offset: i64,
    breaks: Breaks,

    /// The id and the signed time of the request that made a token spent.
    spenders: HashMap<[u8; 32], (usize, u64)>,
    /// How often the vault gave the verdict: by the known limit, and in any other way.
    overtaken: usize,
    revoked: usize,
    /// How often the password was asked for.
    asked: usize,
    /// How often the vault gave the verdict because of an act of the thief.
    caught: usize,
}

struct Thief {
    /// The access token that he stole.
    stolen: Text,
    before: Option<Text>,
    access: Text,
    refresh: Text,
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
            logging_out: None,
            forgets: false,
            out: false,
            thief: None,
            access_invalid: false,
            refresh_invalid: false,
            pair_date: NOW,
            offset: 0,
            breaks: Breaks::Nothing,
            spenders: HashMap::new(),
            overtaken: 0,
            revoked: 0,
            asked: 0,
            caught: 0,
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
            Event::GiveUp => {
                self.waiting = None;
                self.lose_logout();
            }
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
            Event::Logout => self.log_out(),
            Event::WholeLogout => self.whole(Event::Logout),
            Event::Thief(theft) => self.steals(theft),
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
        if self.out {
            return;
        }
        self.next += 1;
        self.requests.push(Request {
            id: self.next,
            call,
            token,
            signed: self.now.checked_add_signed(self.offset).unwrap(),
        });
    }

    fn refresh(&mut self) {
        // One at a time.
        if self.waiting.is_some() || self.out {
            return;
        }
        // An app that goes on has given the logout up.
        self.lose_logout();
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

    /// With an expired access token the client refreshes first (SCR-060, decision 5).
    fn log_out(&mut self) {
        if self.out {
            return;
        }
        // A try before this one has had no answer.
        self.lose_logout();
        if self.access_invalid {
            self.refresh();
        } else {
            self.send(Call::LogOut, self.pair.access_token.clone());
            self.logging_out = Some(self.next);
        }
    }

    /// A logout has had no answer: the client deletes the kept token, and keeps none until its next login (SCR-091).
    fn lose_logout(&mut self) {
        if self.logging_out.take().is_some() && self.breaks != Breaks::Logout {
            self.forgets = true;
            self.kept = None;
        }
    }

    fn steals(&mut self, theft: Theft) {
        let mut thief = self.thief.take().unwrap_or_else(|| Thief {
            stolen: self.pair.access_token.clone(),
            before: self.kept.clone(),
            access: self.pair.access_token.clone(),
            refresh: self.pair.refresh_token.clone(),
        });
        let spent = self.vault.spent.len();
        let refresh = match theft {
            Theft::Refresh => Some(thief.refresh.clone()),
            Theft::RefreshBefore => thief.before.clone(),
            Theft::Use => {
                self.vault.uses(&thief.access);
                None
            }
            Theft::LogoutStolen => {
                self.vault.logout(&thief.stolen);
                None
            }
            Theft::LogoutNew => {
                self.vault.logout(&thief.access);
                None
            }
        };
        if let Some(token) = refresh
            && let Refreshed::Pair(pair) = self.vault.answer(&token)
        {
            (thief.access, thief.refresh) = (pair.access_token, pair.refresh_token);
        }
        // No request of the device has this id.
        if let Some(new) = self.vault.spent.get(spent) {
            self.spenders.insert(new.sha256.0, (0, 0));
        }
        self.thief = Some(thief);
    }

    fn ask(&mut self) {
        self.asked += 1;
        self.login();
    }

    fn login(&mut self) {
        self.waiting = None;
        self.logging_out = None;
        self.forgets = false;
        self.out = false;
        let pair = self.vault.login();
        self.take(None, pair, self.vault.now);
    }

    fn take(&mut self, kept: Option<Text>, pair: Pair, date: u64) {
        self.pair = pair;
        self.pair_date = date;
        self.kept = if self.forgets { None } else { kept };
        self.access_invalid = false;
        self.refresh_invalid = false;
    }

    /// The pair may have reached its 30 days by the vault's clock. Then the kept token is not sent: it may be
    /// spent, and alive again when that clock is set right.
    fn pair_expired(&self, date: u64) -> bool {
        self.breaks != Breaks::Expiry && date + 120 >= self.pair_date + 30 * DAY
    }

    /// The vault: a dead token, the proof, then the rules.
    fn handle(&mut self, request: Request) {
        let (token, call) = (request.token, request.call);
        let (date, spent) = (self.vault.now, self.vault.spent.len());
        let dead = match call {
            Call::Use | Call::LogOut => self.vault.origin(&token).is_none(),
            Call::Refresh => self.vault.judge(&token) == Judgment::Unknown,
        };
        let what = if dead {
            What::Invalid
        } else if self.vault.now.abs_diff(request.signed) > 60 {
            What::Proof
        } else if call == Call::Use {
            assert!(self.vault.uses(&token));
            What::Accepted
        } else if call == Call::LogOut {
            assert!(self.vault.logout(&token));
            What::Accepted
        } else {
            match self.vault.answer(&token) {
                Refreshed::Pair(pair) => What::Pair(pair),
                Refreshed::InvalidToken => What::Invalid,
                Refreshed::TooOften { .. } => What::TooOften,
                Refreshed::Reused => {
                    let (id, signed) = self.spenders[&TokenHash::of(&token).0];
                    if id == 0 {
                        self.caught += 1;
                    } else if request.id < id && request.signed > signed {
                        self.overtaken += 1;
                    } else {
                        self.revoked += 1;
                    }
                    What::Invalid
                }
            }
        };
        if let Some(new) = self.vault.spent.get(spent) {
            self.spenders
                .insert(new.sha256.0, (request.id, request.signed));
        }
        if matches!(what, What::Accepted | What::Pair(_)) {
            self.vault.prune();
        }
        self.answers.push(Answer {
            id: request.id,
            call,
            token,
            what,
            date,
        });
    }

    fn receive(&mut self, answer: Answer) {
        if self.out {
            return;
        }
        if answer.call == Call::LogOut {
            // Only the answer to the try that it waits for counts.
            if self.logging_out != Some(answer.id) {
                return;
            }
            self.logging_out = None;
            match answer.what {
                What::Accepted => self.out = true,
                // The first try: the kept token is sent as before.
                What::Invalid if *answer.token == *self.pair.access_token => {
                    self.access_invalid = true;
                }
                What::Proof => self.offset = answer.date.cast_signed() - self.now.cast_signed(),
                _ => {}
            }
            return;
        }
        if answer.call == Call::Refresh {
            if self.waiting == Some(answer.id) {
                self.waiting = None;
            } else if self.breaks != Breaks::LateAnswers {
                return;
            }
        }
        let of_pair =
            *answer.token == *self.pair.access_token || *answer.token == *self.pair.refresh_token;
        match (answer.what, answer.call) {
            // The token that was sent is the one before the new pair.
            (What::Pair(pair), _) => self.take(Some(answer.token), pair, answer.date),
            (What::Proof, _) => self.offset = answer.date.cast_signed() - self.now.cast_signed(),
            (What::Accepted | What::TooOften, _) if of_pair => self.kept = None,
            (What::Invalid, Call::Use) if of_pair => self.access_invalid = true,
            (What::Invalid, Call::Refresh) if of_pair && !self.pair_expired(answer.date) => {
                self.refresh_invalid = true;
            }
            // The kept one was the last, or it must not be sent.
            (What::Invalid, Call::Refresh) => self.ask(),
            _ => {}
        }
    }
}

/// Short waits, and a clock that is wrong by an hour at most.
const HOURS: (&[u64], &[i64]) = (
    &[1, 60, 119, 120, 120, 120, 121, 900],
    &[-3600, -60, -60, -60, -60, 0, 60, 3600],
);
/// Waits and jumps around the 30 days.
const WEEKS: (&[u64], &[i64]) = (
    &[1, 120, 121, 900, 30 * DAY - 100, 30 * DAY, 31 * DAY],
    &[-3_024_000, -3600, -200, 0, 0, 0, 200, 3600, 3_024_000],
);

fn event((waits, clocks): (&'static [u64], &'static [i64])) -> impl Strategy<Value = Event> {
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
        2 => prop::sample::select(waits).prop_map(Event::Wait),
        1 => prop::sample::select(clocks).prop_map(Event::Clock),
        1 => Just(Event::Login),
    ]
}

/// A lost answer to a first use, then a wait and a jump of the clock, and then anything.
fn weeks() -> impl Strategy<Value = Vec<Event>> {
    let (waits, clocks) = WEEKS;
    let wait = prop::sample::select(waits).prop_map(Event::Wait);
    let clock = prop::sample::select(clocks).prop_map(Event::Clock);
    let event = prop_oneof![1 => clock.clone(), 3 => event(WEEKS)];
    (wait, clock, vec(event, 1..30))
        .prop_map(|(wait, clock, events)| [&LOST_USE[..], &[wait, clock], &events].concat())
}

fn histories() -> impl Strategy<Value = (usize, Vec<Event>)> {
    (
        prop_oneof![Just(3_usize), Just(32)],
        vec(event(HOURS), 1..60),
    )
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

/// The histories reach the late copy: one second less, and honest devices are revoked. The known limit is
/// printed too.
#[test]
fn with_119_s_the_same_histories_revoke_honest_devices() {
    let mut runner = TestRunner::deterministic();
    let (mut revoked, mut overtaken) = (0, 0);
    for _ in 0..2000 {
        let (max_access, events) = histories().new_tree(&mut runner).unwrap().current();
        let world = outcome(120, max_access, &events);
        assert_eq!(world.revoked, 0);
        overtaken += usize::from(world.overtaken > 0);
        revoked += usize::from(outcome(119, max_access, &events).revoked > 0);
    }
    println!(
        "of 2000 honest devices: {revoked} revoked with 119 s, {overtaken} by the known limit"
    );
    assert!(revoked > 0);
}

/// The known limit, in its shortest order.
#[test]
fn a_slow_copy_from_before_the_client_took_the_vaults_time_still_revokes() {
    let world = outcome(
        120,
        32,
        &[
            Event::Clock(-3600),
            Event::GivenUp,
            Event::WholeUse,
            Event::WholeRefresh,
            Event::WholeUse,
            Event::Clock(0),
            Event::Request(0),
        ],
    );
    assert_eq!((world.overtaken, world.revoked), (1, 0));
}

/// The new pair is used and that answer is lost. Then the vault's clock is ahead for a while and says that
/// the pair has expired: by 35 days, or by 200 s as the 30 days end.
const LOST_USE: [Event; 4] = [
    Event::WholeRefresh,
    Event::Use,
    Event::Request(0),
    Event::LoseAnswer(0),
];

#[test]
fn inv_4_a_pair_that_expired_by_a_wrong_clock_revokes_nobody() {
    for (wait, ahead) in [(121, 35 * 86_400), (30 * DAY - 100, 200)] {
        for breaks in [Breaks::Nothing, Breaks::Expiry] {
            let mut world = World::new();
            world.breaks = breaks;
            world.run(&LOST_USE);
            world.run(&[Event::Wait(wait), Event::Clock(ahead)]);
            world.run(&[Event::WholeUse, Event::WholeRefresh]);
            world.run(&[Event::Clock(0), Event::WholeRefresh]);
            let keeps = breaks == Breaks::Nothing;
            assert_eq!(world.revoked, usize::from(!keeps));
            assert_eq!(world.asked, 1);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// The password may be asked for here, because the 30 days end.
    #[test]
    fn inv_4_weeks_of_sleep_and_of_a_wrong_clock_revoke_nobody(events in weeks()) {
        prop_assert_eq!(outcome(120, 32, &events).revoked, 0);
    }
}

/// Those histories reach the case: without the client's rule honest devices are revoked.
#[test]
fn without_the_rule_on_expired_pairs_weeks_revoke_honest_devices() {
    let mut runner = TestRunner::deterministic();
    let (mut revoked, mut overtaken) = (0, 0);
    for _ in 0..2000 {
        let events = weeks().new_tree(&mut runner).unwrap().current();
        let world = outcome(120, 32, &events);
        assert_eq!(world.revoked, 0);
        overtaken += usize::from(world.overtaken > 0);
        let mut world = World::new();
        world.breaks = Breaks::Expiry;
        world.run(&events);
        revoked += usize::from(world.revoked > 0);
    }
    println!(
        "of 2000 honest devices, weeks: {revoked} revoked without the rule, {overtaken} by the known limit"
    );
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
        for breaks in [Breaks::Nothing, Breaks::LateAnswers] {
            let mut world = World::new();
            world.breaks = breaks;
            world.run(&[Event::Refresh, Event::Request(0), Event::GiveUp]);
            world.run(&between);
            world.step(Event::Answer(0));
            world.run(&[Event::WholeUse, Event::WholeRefresh, Event::WholeRefresh]);
            let asked = usize::from(breaks == Breaks::LateAnswers);
            assert_eq!((world.asked, world.revoked), (asked, 0));
        }
    }
}

/// Logouts among lost and late messages, with the vault's clock right: a clock that jumps revokes honest devices
/// (SCR-091, "What the model shows").
fn logouts() -> impl Strategy<Value = (usize, Vec<Event>)> {
    (
        prop_oneof![Just(3_usize), Just(32)],
        vec(event_with_logouts(), 1..60),
    )
}

/// The same histories with the thief's calls among them.
fn thefts() -> impl Strategy<Value = Vec<Event>> {
    use Theft::{LogoutNew, LogoutStolen, Refresh, RefreshBefore, Use};
    let theft = prop::sample::select(vec![Refresh, RefreshBefore, Use, LogoutStolen, LogoutNew]);
    let event = prop_oneof![4 => event_with_logouts(), 1 => theft.prop_map(Event::Thief)];
    vec(event, 1..60)
}

fn event_with_logouts() -> impl Strategy<Value = Event> {
    let at = 0..4_usize;
    prop_oneof![
        1 => Just(Event::Use),
        2 => Just(Event::Refresh),
        3 => Just(Event::Logout),
        3 => Just(Event::GiveUp),
        3 => at.clone().prop_map(Event::Request),
        2 => at.clone().prop_map(Event::Answer),
        1 => at.clone().prop_map(Event::LoseRequest),
        3 => at.prop_map(Event::LoseAnswer),
        3 => Just(Event::WholeUse),
        4 => Just(Event::WholeRefresh),
        1 => Just(Event::WholeLogout),
        3 => prop::sample::select(HOURS.0).prop_map(Event::Wait),
        1 => Just(Event::Login),
    ]
}

/// A revocation that the thief's act has caused is not counted against the client's rule, and these histories make
/// some. Nothing is claimed of the others here: the claim is for histories without a thief.
#[test]
fn the_histories_with_a_thief_reach_his_detection() {
    let mut runner = TestRunner::deterministic();
    let mut caught = 0;
    for _ in 0..2000 {
        let events = thefts().new_tree(&mut runner).unwrap().current();
        caught += usize::from(outcome(120, 32, &events).caught > 0);
    }
    println!("of 2000 devices with a thief: {caught} revoked by his act");
    assert!(caught > 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn inv_4_an_honest_device_that_logs_out_is_never_revoked((max_access, events) in logouts()) {
        prop_assert_eq!(outcome(120, max_access, &events).revoked, 0);
    }
}

fn without_the_rule_on_logouts(max_access: usize, events: &[Event]) -> World {
    let mut world = World::new();
    world.breaks = Breaks::Logout;
    world.vault.rules.max_access = max_access;
    world.run(events);
    world.run(&[Event::GiveUp]);
    for _ in 0..4 {
        world.run(&[Event::WholeUse, Event::WholeRefresh, Event::Wait(900)]);
    }
    world
}

/// Those histories reach the case: without the client's rule honest devices are revoked.
#[test]
fn without_the_rule_on_lost_logouts_honest_devices_are_revoked() {
    let mut runner = TestRunner::deterministic();
    let mut revoked = 0;
    for _ in 0..2000 {
        let (max_access, events) = logouts().new_tree(&mut runner).unwrap().current();
        revoked += usize::from(without_the_rule_on_logouts(max_access, &events).revoked > 0);
    }
    println!("of 2000 honest devices that log out: {revoked} revoked without the rule");
    assert!(revoked > 0);
}

/// The two halves of the rule, each in its shortest order.
#[test]
fn the_kept_token_goes_with_a_lost_logout_and_none_is_kept_after_it() {
    // The logout happened and its answer was lost: the kept token was spent by it.
    let lost = [
        Event::WholeRefresh,
        Event::Logout,
        Event::Request(0),
        Event::LoseAnswer(0),
        Event::GiveUp,
        Event::Wait(121),
        Event::WholeUse,
        Event::WholeRefresh,
        Event::WholeRefresh,
    ];
    // The app goes on after a logout that is still under way, and uses a new pair without hearing of it. Then the
    // logout arrives.
    let late = [
        Event::WholeRefresh,
        Event::Logout,
        Event::WholeRefresh,
        Event::Use,
        Event::Request(1),
        Event::LoseAnswer(0),
        Event::Request(0),
        Event::Wait(121),
        Event::WholeUse,
        Event::WholeRefresh,
        Event::WholeRefresh,
    ];
    for events in [&lost[..], &late] {
        assert_eq!(outcome(120, 32, events).revoked, 0);
        assert!(without_the_rule_on_logouts(32, events).revoked > 0);
    }
}

/// The device refreshes, uses the new pair and loses the answer, so it keeps the token that its own use has spent. The
/// thief logs out with the stolen access token, and the device comes back 121 s later. The end that the thief's logout
/// causes counts as an honest revocation in the model: no call of his made that token *spent*. This is the cost that
/// SCR-091 accepts for an end from elsewhere, and why "no honest device is revoked" is claimed without a thief only.
#[test]
fn a_thiefs_logout_after_a_lost_use_counts_as_an_honest_revocation() {
    let events = [
        &LOST_USE[..],
        &[Event::Thief(Theft::LogoutStolen), Event::Wait(121)],
        &[Event::WholeUse, Event::WholeRefresh],
    ]
    .concat();
    let world = outcome(120, 32, &events);
    assert_eq!((world.caught, world.revoked), (0, 1));
}

/// A thief's logout hides nothing after the 120 s. One with what he stole, and no pair of his own, asks for the
/// password.
#[test]
fn a_thief_who_logs_out_is_still_noticed() {
    use Theft::{LogoutNew, LogoutStolen, Refresh, RefreshBefore, Use};
    let rows: [(&[Theft], u64, usize); 5] = [
        (&[Refresh, LogoutNew], 120, 0),
        (&[Refresh, LogoutNew], 121, 1),
        (&[Refresh, Use, LogoutStolen], 121, 1),
        (&[LogoutStolen], 121, 0),
        // The device has used no pair yet, so there is none before.
        (&[RefreshBefore, Use, LogoutStolen], 121, 0),
    ];
    for (thefts, wait, caught) in rows {
        let mut events: Vec<Event> = thefts.iter().copied().map(Event::Thief).collect();
        events.extend([Event::Wait(wait), Event::WholeUse, Event::WholeRefresh]);
        let world = outcome(120, 32, &events);
        assert_eq!(
            (world.caught, world.revoked),
            (caught, 0),
            "{thefts:?} {wait}"
        );
    }
}
