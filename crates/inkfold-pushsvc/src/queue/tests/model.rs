//! Any order of calls against a plain model of what each device is owed.

use proptest::prelude::*;

use super::*;

/// Few enough that the queue is often full.
const MOST: usize = 3;

#[derive(Clone, Copy, Debug)]
enum Call {
    Bind(u16, u8),
    News(u16, u8),
    Due(usize),
    /// The answer to one of the pushes under way.
    Answered(usize, Answer, u16),
    Forget(u16),
    Registered,
}

fn call() -> impl Strategy<Value = Call> {
    let device = 0..5_u16;
    let handle = 0..3_u8;
    prop_oneof![
        2 => (device.clone(), handle.clone()).prop_map(|(d, h)| Call::Bind(d, h)),
        6 => (device.clone(), handle).prop_map(|(d, h)| Call::News(d, h)),
        6 => (0..4_usize).prop_map(Call::Due),
        6 => (any::<usize>(), answer(), any::<u16>()).prop_map(|(n, a, s)| Call::Answered(n, a, s)),
        1 => device.prop_map(Call::Forget),
        2 => Just(Call::Registered),
    ]
}

fn answer() -> impl Strategy<Value = Answer> {
    let after = proptest::option::of((0..3_600_u64).prop_map(secs)).boxed();
    prop_oneof![
        4 => Just(Answer::Accepted),
        3 => Just(Answer::Gone),
        1 => after.clone().prop_map(Answer::HandleLimit),
        1 => after.clone().prop_map(Answer::InstallLimit),
        1 => after.prop_map(Answer::Later),
        1 => Just(Answer::NoAnswer),
        1 => Just(Answer::BadRequest),
        1 => Just(Answer::UnknownInstall),
    ]
}

/// Milliseconds before a call: mostly a step forward, sometimes a long one, sometimes a jump back.
fn step() -> impl Strategy<Value = i64> {
    prop_oneof![
        6 => 0..20_000_i64,
        2 => 0..2_000_000_i64,
        1 => 0..90_000_000_i64,
        1 => -90_000_000..0_i64,
    ]
}

/// What the model knows of one device.
#[derive(Clone, Copy)]
struct Known {
    handle: u8,
    marked: Option<Duration>,
    bind: Option<Duration>,
    news: Option<Duration>,
    under_way: Option<usize>,
    pushed: Option<Duration>,
    /// The handle of the last `bind`.
    set: Option<u8>,
}

/// One push that has no answer yet.
struct Flight {
    id: usize,
    device: u16,
    push: Push,
    bind: Option<Duration>,
    news: Option<Duration>,
}

struct Model {
    queue: Queue,
    /// The caller's clock, and the time that has really passed.
    now: Duration,
    time: Duration,
    known: BTreeMap<u16, Known>,
    flights: Vec<Flight>,
    pushes: usize,
    /// Nothing may go out before this.
    hold: Duration,
    /// The pushes before this one were sent before the last registration.
    registered: Option<usize>,
    waits_for_registration: bool,
}

fn older(a: Option<Duration>, b: Option<Duration>) -> Option<Duration> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        _ => a.or(b),
    }
}

impl Model {
    fn new() -> Self {
        Self {
            queue: Queue::with_places(Settings::default(), MOST).unwrap(),
            now: START,
            time: Duration::ZERO,
            known: BTreeMap::new(),
            flights: Vec::new(),
            pushes: 0,
            hold: Duration::ZERO,
            registered: None,
            waits_for_registration: false,
        }
    }

    fn pass(&mut self, step: i64) {
        let length = Duration::from_millis(step.unsigned_abs());
        if step < 0 {
            self.now = self.now.saturating_sub(length);
        } else {
            self.now += length;
            self.time += length;
        }
    }

    fn age(&self, event: Duration) -> Duration {
        self.time.checked_sub(event).unwrap()
    }

    fn live_news(&self, news: Option<Duration>) -> Option<Duration> {
        news.filter(|at| self.age(*at) <= secs(86_399))
    }

    fn live_bind(&self, bind: Option<Duration>) -> Option<Duration> {
        bind.filter(|at| self.age(*at) < DAY)
    }

    fn event(&mut self, n: u16, mut with: u8, is_news: bool) {
        let time = self.time;
        let taken = if is_news {
            self.queue.news(device(n), handle(with), self.now)
        } else {
            self.queue.bind(device(n), handle(with), self.now)
        };
        if taken.is_err() {
            // Only a full queue without a mark drops an event, and never one of a device that it knows.
            assert_eq!(self.queue.places.len(), MOST);
            assert!(self.known.values().all(|known| known.marked.is_none()));
            assert!(!self.queue.places.contains_key(&device(n)));
            return;
        }
        let before = self.known.get(&n).copied();
        if let Some(known) = before
            && is_news
            && known.marked.is_some()
            && known.handle == with
        {
            return;
        }
        let mut known = before.unwrap_or(Known {
            handle: with,
            marked: None,
            bind: None,
            news: None,
            under_way: None,
            pushed: None,
            set: None,
        });
        let under_way = self
            .flights
            .iter()
            .find(|flight| known.under_way == Some(flight.id));
        let bind_under_way = under_way.and_then(|flight| self.live_bind(flight.bind));
        if is_news && self.live_bind(known.bind).or(bind_under_way).is_some() {
            // The handle in the store can be the older one.
            with = known.handle;
        }
        known.marked = None;
        known.bind = self.live_bind(known.bind);
        known.news = self.live_news(known.news);
        if known.handle != with {
            known.handle = with;
            // A bind is for one handle; news is for the device.
            known.bind = None;
            known.under_way = None;
            if let Some(flight) = under_way {
                known.news = older(self.live_news(flight.news), known.news);
            }
        }
        if is_news {
            known.news = known.news.or(Some(time));
        } else {
            known.bind = known.bind.or(Some(time));
            known.set = Some(with);
        }
        self.known.insert(n, known);
        // At most one mark gave way, and it was the oldest.
        let marks = self
            .known
            .iter()
            .filter(|(_, known)| known.marked.is_some());
        let lost: Vec<_> = marks
            .filter(|(n, _)| !self.queue.is_gone(&device(**n)))
            .map(|(n, known)| (known.marked, *n))
            .collect();
        assert!(lost.len() <= 1);
        if let Some((marked, lost)) = lost.first() {
            assert_eq!(self.queue.places.len(), MOST);
            assert!(
                self.known
                    .values()
                    .all(|known| known.marked.is_none_or(|at| Some(at) >= *marked))
            );
            self.known.remove(lost);
        }
    }

    fn due(&mut self, most: usize) {
        let due = self.queue.due(self.now, most);
        assert!(due.pushes.len() <= most);
        if !due.pushes.is_empty() {
            assert!(self.time >= self.hold && !self.waits_for_registration);
        }
        for push in due.pushes {
            let n = u16::from_be_bytes([push.device.1[0], push.device.1[1]]);
            let known = self.known[&n];
            let (bind, news) = (self.live_bind(known.bind), self.live_news(known.news));
            assert!(known.marked.is_none() && known.under_way.is_none());
            assert!(push.handle == handle(known.handle), "a replaced handle");
            assert!(known.pushed.is_none_or(|at| self.age(at) >= GAP));
            match news {
                Some(at) => {
                    assert_eq!(push.ttl, DAY.checked_sub(self.age(at)).unwrap().as_secs());
                    assert!(push.ttl > 0);
                }
                None => {
                    assert!(push.ttl == 0 && bind.is_some());
                    assert_eq!(known.set, Some(known.handle), "a handle from the store");
                }
            }
            self.pushes += 1;
            let id = self.pushes;
            let known = self.known.get_mut(&n).unwrap();
            (known.bind, known.news) = (None, None);
            (known.under_way, known.pushed) = (Some(id), Some(self.time));
            self.flights.push(Flight {
                id,
                device: n,
                push,
                bind,
                news,
            });
        }
    }

    fn answered(&mut self, which: usize, answer: Answer, spread: u16) {
        let flight = self.flights.swap_remove(which % self.flights.len());
        let next = self.queue.answered(flight.push, answer, spread, self.now);
        let old = self.registered.is_some_and(|last| flight.id <= last);
        let register = answer == Answer::UnknownInstall && !old && !self.waits_for_registration;
        self.waits_for_registration |= register;
        assert_eq!(next == Next::Register, register);
        assert_eq!(next == Next::Alert, answer == Answer::BadRequest);
        if let Answer::InstallLimit(after) | Answer::Later(after) = answer {
            self.hold = self
                .hold
                .max(self.time + after.unwrap_or_default().max(secs(5)));
        } else if answer == Answer::NoAnswer {
            self.hold = self.hold.max(self.time + secs(5));
        }

        let (bind, news) = (self.live_bind(flight.bind), self.live_news(flight.news));
        let time = self.time;
        let Some(known) = self.known.get_mut(&flight.device) else {
            return;
        };
        if known.under_way != Some(flight.id) {
            return;
        }
        known.under_way = None;
        match answer {
            Answer::Accepted => known.bind = None,
            Answer::BadRequest => {}
            Answer::Gone => {
                (known.bind, known.news) = (None, None);
                known.marked = Some(time);
            }
            _ => {
                known.bind = older(bind, known.bind);
                known.news = older(news, known.news);
            }
        }
    }

    fn call(&mut self, call: Call, step: i64) {
        if matches!(call, Call::Answered(..)) && self.flights.is_empty() {
            return;
        }
        // These two bring no time.
        if !matches!(call, Call::Forget(_) | Call::Registered) {
            self.pass(step);
        }
        match call {
            Call::Bind(n, with) => self.event(n, with, false),
            Call::News(n, with) => self.event(n, with, true),
            Call::Due(most) => self.due(most),
            Call::Answered(which, answer, spread) => self.answered(which, answer, spread),
            Call::Forget(n) => {
                self.queue.forget(&device(n));
                self.known.remove(&n);
            }
            Call::Registered => {
                self.queue.registered();
                self.registered = Some(self.pushes);
                self.waits_for_registration = false;
            }
        }
        assert!(self.queue.places.len() <= MOST);
        for n in 0..5 {
            let marked = self
                .known
                .get(&n)
                .is_some_and(|known| known.marked.is_some());
            assert_eq!(self.queue.is_gone(&device(n)), marked);
        }
    }

    /// After the longest wait everything that is still owed goes out, and nothing else.
    fn settle(&mut self) {
        self.call(Call::Registered, 0);
        while !self.flights.is_empty() {
            self.call(Call::Answered(0, Answer::Accepted, 0), 0);
        }
        // Every `Retry-After` here is under an hour, and the spread under 4 minutes.
        self.pass(2 * 3_600_000);
        let owed = self.known.values().filter(|known| {
            self.live_bind(known.bind).is_some() || self.live_news(known.news).is_some()
        });
        let owed = owed.count();
        let before = self.pushes;
        self.due(usize::MAX);
        assert_eq!(self.pushes - before, owed);
    }
}

proptest! {
    #[test]
    fn any_order_of_calls_keeps_the_promises(
        calls in proptest::collection::vec((call(), step()), 1..80)
    ) {
        let mut model = Model::new();
        for (call, step) in calls {
            model.call(call, step);
        }
        model.settle();
    }
}
