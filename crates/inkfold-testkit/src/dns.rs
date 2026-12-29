use crate::FakeClock;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// How many aliases one question follows. The number is a choice of this fake, not the spec's.
const MAX_ALIASES: usize = 10;

/// One thing that the zone says of a name. A name can have several.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Txt(Vec<u8>),
    /// Preference and host.
    Mx(u16, String),
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// It belongs at the name that [`reverse`] gives.
    Ptr(String),
    /// An alias (CNAME) for this name.
    Alias(String),
    /// The name exists. Nothing more is known of it.
    Empty,
    /// This error code, for every question about the name, whatever else the zone says of it.
    Code(u16),
    /// No answer, for every type that has no record at the name.
    Silent,
}

/// A question, with the name as the caller wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Question {
    Txt(String),
    Mx(String),
    A(String),
    Aaaa(String),
    Ptr(IpAddr),
}

/// The records of one answer, in the order of the zone and all of the type asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Records {
    Txt(Vec<Vec<u8>>),
    /// Preference and host.
    Mx(Vec<(u16, String)>),
    A(Vec<Ipv4Addr>),
    Aaaa(Vec<Ipv6Addr>),
    Ptr(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Records(Records),
    NoSuchName,
    /// The name exists and has no record of this type.
    NoData,
    /// An error code. What it means is for the connecting code to judge.
    Code(u16),
    /// No answer within the limit.
    NoAnswer,
    /// The question never completes. The connecting code makes a future of it that waits for ever.
    Hangs,
}

/// A table from name to records, the questions asked, and a clock that the answers move.
///
/// Names compare without regard to ASCII case, and a final dot does not matter. The length of a name is not
/// checked. There is no DNSSEC and no TLSA.
#[derive(Clone, Default)]
pub struct FakeDns {
    state: Arc<Mutex<State>>,
    clock: FakeClock,
}

#[derive(Default)]
struct State {
    /// Each name as [`plain`] gives it.
    zone: Vec<(String, Record)>,
    asked: Vec<(Question, Duration)>,
    delay: Duration,
    hangs_at: Option<usize>,
    jump: Option<(usize, Duration)>,
}

impl FakeDns {
    #[must_use]
    pub fn new<N: Into<String>>(zone: impl IntoIterator<Item = (N, Record)>) -> Self {
        let dns = Self::default();
        dns.set_zone(zone);
        dns
    }

    /// Puts this zone in place of the old one. The questions, the clock and the settings stay.
    pub fn set_zone<N: Into<String>>(&self, zone: impl IntoIterator<Item = (N, Record)>) {
        let zone = zone.into_iter();
        let zone = zone.map(|(name, record)| (plain(&name.into()), record));
        // Collected before the lock: the caller's iterator may use this fake.
        let zone = zone.collect();
        self.state().zone = zone;
    }

    /// How long each answer takes from now on. It is zero at first.
    pub fn set_delay(&self, delay: Duration) {
        self.state().delay = delay;
    }

    /// The question with this number, counted from 0, never completes. It moves no clock.
    pub fn hang_at(&self, question: usize) {
        self.state().hangs_at = Some(question);
    }

    /// At the question with this number, counted from 0, the clock moves by this much more, as if something
    /// other than the question took the time: the answer still comes.
    pub fn jump_at(&self, question: usize, by: Duration) {
        self.state().jump = Some((question, by));
    }

    /// The clock that the answers move.
    #[must_use]
    pub fn clock(&self) -> FakeClock {
        self.clock.clone()
    }

    /// Every question so far, in order, with the limit its caller gave.
    #[must_use]
    pub fn asked(&self) -> Vec<(Question, Duration)> {
        self.state().asked.clone()
    }

    /// Empties the list of questions. The next question has number 0 again.
    pub fn forget_asked(&self) {
        self.state().asked.clear();
    }

    /// Asks one question. If the answer takes longer than `limit`, the clock moves by `limit` and there is
    /// no answer.
    #[must_use]
    pub fn ask(&self, question: Question, limit: Duration) -> Answer {
        let mut state = self.state();
        let number = state.asked.len();
        let answer = if state.hangs_at == Some(number) {
            Answer::Hangs
        } else {
            self.clock.advance(state.delay.min(limit));
            if let Some((_, by)) = state.jump.filter(|(at, _)| *at == number) {
                self.clock.advance(by);
            }
            if state.delay > limit {
                Answer::NoAnswer
            } else {
                state.answer(&question)
            }
        };
        state.asked.push((question, limit));
        answer
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What one name says to a question.
enum Step {
    Answer(Answer),
    Alias(String),
}

impl State {
    fn answer(&self, question: &Question) -> Answer {
        let mut name = match question {
            Question::Txt(name) | Question::Mx(name) | Question::A(name) | Question::Aaaa(name) => {
                plain(name)
            }
            Question::Ptr(address) => plain(&reverse(*address)),
        };
        // The name asked for, and one more for each alias.
        for _ in 0..=MAX_ALIASES {
            match self.at(&name, question) {
                Step::Alias(target) => name = target,
                Step::Answer(answer) => return answer,
            }
        }
        Answer::NoAnswer
    }

    fn at(&self, name: &str, question: &Question) -> Step {
        let zone = self.zone.iter();
        let here = zone.filter(|(known, _)| known == name);
        let here: Vec<&Record> = here.map(|(_, record)| record).collect();
        for record in &here {
            if let Record::Code(code) = record {
                return Step::Answer(Answer::Code(*code));
            }
        }
        if let Some(records) = records(question, here.iter().copied()) {
            return Step::Answer(Answer::Records(records));
        }
        for record in &here {
            match record {
                Record::Alias(target) => return Step::Alias(plain(target)),
                Record::Silent => return Step::Answer(Answer::NoAnswer),
                _ => {}
            }
        }
        // RFC 9989, 3.2.13: a name that does not exist has nothing below it.
        let exists = self.zone.iter().any(|(known, _)| {
            let above = known.strip_suffix(name);
            above.is_some_and(|above| above.is_empty() || name.is_empty() || above.ends_with('.'))
        });
        Step::Answer(if exists {
            Answer::NoData
        } else {
            Answer::NoSuchName
        })
    }
}

/// The records of the type asked for, if there are any.
fn records<'a>(question: &Question, here: impl Iterator<Item = &'a Record>) -> Option<Records> {
    let (mut txt, mut mx, mut a, mut aaaa, mut ptr) = (vec![], vec![], vec![], vec![], vec![]);
    for record in here {
        match record {
            Record::Txt(bytes) => txt.push(bytes.clone()),
            Record::Mx(preference, host) => mx.push((*preference, host.clone())),
            Record::A(address) => a.push(*address),
            Record::Aaaa(address) => aaaa.push(*address),
            Record::Ptr(host) => ptr.push(host.clone()),
            Record::Alias(_) | Record::Empty | Record::Code(_) | Record::Silent => {}
        }
    }
    match question {
        Question::Txt(_) => (!txt.is_empty()).then_some(Records::Txt(txt)),
        Question::Mx(_) => (!mx.is_empty()).then_some(Records::Mx(mx)),
        Question::A(_) => (!a.is_empty()).then_some(Records::A(a)),
        Question::Aaaa(_) => (!aaaa.is_empty()).then_some(Records::Aaaa(aaaa)),
        Question::Ptr(_) => (!ptr.is_empty()).then_some(Records::Ptr(ptr)),
    }
}

/// The form in which names compare: lower case, without the final dot.
fn plain(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// The name at which a PTR question looks for this address, with its final dot.
#[must_use]
pub fn reverse(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => {
            let [a, b, c, d] = address.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(address) => {
            let digits = format!("{:032x}", u128::from(address));
            let digits = digits.chars().rev();
            digits.flat_map(|digit| [digit, '.']).collect::<String>() + "ip6.arpa."
        }
    }
}
