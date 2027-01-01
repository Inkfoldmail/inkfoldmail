//! The MTA-STS policies held in memory, and the marks of failed fetches (SCR-109, sections 1, 2 and 6; card T23b4a).
//! Pure: no clock, no socket, no file, no log line. `now` is the time since the start of the process, from a clock
//! that never goes back.

use core::fmt;
use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use crate::sts::{Mode, Policy, PolicyId};

/// The policies held (SCR-109, section 6).
pub const POLICIES: usize = 1_000;
/// The failure marks held, in a list of their own (section 1).
pub const MARKS: usize = 1_000;
/// The longest life of a cached policy: 30 days.
pub const LONGEST_LIFE: Duration = Duration::from_hours(30 * 24);
/// A cached policy of this age is fetched again at its next use.
pub const REFRESH_AT: Duration = Duration::from_hours(24);
/// No new fetch for the same domain and `id` for this long after a failed one (RFC 8461, 3.3).
pub const AFTER_A_FAILURE: Duration = Duration::from_secs(300);

/// What one attempt knows about the policy of a domain. Its `Debug` shows the case alone (INV-7).
pub enum State {
    /// An `enforce` policy applies. The policy is what [`crate::hosts::walk`] takes.
    Enforce(Arc<Policy>),
    /// No policy, a policy in `testing` or in `none`.
    NoEnforce,
    /// A policy should be there and could not be had, and none is cached.
    NotFetched,
}

impl State {
    /// The first argument of [`crate::tls_requirement`].
    #[must_use]
    #[expect(
        clippy::match_same_arms,
        reason = "SCR-109, section 2: the third state is a decision that a reader sees"
    )]
    pub const fn enforce(&self) -> bool {
        match self {
            Self::Enforce(_) => true,
            Self::NoEnforce => false,
            Self::NotFetched => false,
        }
    }

    /// `Some` under [`State::Enforce`] only.
    #[must_use]
    pub fn policy(&self) -> Option<&Policy> {
        match self {
            Self::Enforce(policy) => Some(policy),
            Self::NoEnforce | Self::NotFetched => None,
        }
    }

    fn by(policy: &Arc<Policy>) -> Self {
        match policy.mode() {
            Mode::Enforce => Self::Enforce(Arc::clone(policy)),
            Mode::Testing | Mode::None => Self::NoEnforce,
        }
    }
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Enforce(_) => "Enforce(..)",
            Self::NoEnforce => "NoEnforce",
            Self::NotFetched => "NotFetched",
        })
    }
}

/// What the TXT lookup at `_mta-sts` said.
#[derive(Clone, Copy, Debug)]
pub enum Record<'a> {
    Id(&'a PolicyId),
    NoRecord,
    LookupError,
}

/// The answer of [`Cache::look`].
#[derive(Debug)]
pub enum Look {
    Settled(State),
    /// Fetch the policy, and give the outcome to [`Cache::fetched`].
    Fetch,
}

/// What the caller counts. No field names a domain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counted {
    pub not_fetched: bool,
    pub refresh_failed: bool,
    pub enforce_pushed_out: usize,
}

struct Entry {
    id: PolicyId,
    policy: Arc<Policy>,
    fetched: Duration,
    used: Duration,
}

impl Entry {
    fn expired(&self, now: Duration) -> bool {
        let life = Duration::from_secs(self.policy.max_age().into()).min(LONGEST_LIFE);
        now.saturating_sub(self.fetched) >= life
    }

    /// The lower goes first: expired, then `none`, then `testing`, then `enforce`.
    fn rank(&self, now: Duration) -> u8 {
        if self.expired(now) {
            return 0;
        }
        match self.policy.mode() {
            Mode::None => 1,
            Mode::Testing => 2,
            Mode::Enforce => 3,
        }
    }
}

struct Mark {
    domain: String,
    id: PolicyId,
    at: Duration,
}

/// One for the process. It dies with it: nothing is kept on disk. Its `Debug` shows the two counts (INV-7).
#[derive(Default)]
pub struct Cache {
    policies: BTreeMap<String, Entry>,
    /// The oldest in front.
    marks: VecDeque<Mark>,
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache")
            .field("policies", &self.policies.len())
            .field("marks", &self.marks.len())
            .finish()
    }
}

/// ASCII letters lowered and one final dot dropped.
fn key(domain: &str) -> String {
    domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase()
}

impl Cache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Before an attempt: the state, or that a fetch is due.
    pub fn look(&mut self, domain: &str, record: &Record<'_>, now: Duration) -> Look {
        let domain = key(domain);
        if self.policies.get(&domain).is_some_and(|e| e.expired(now)) {
            self.policies.remove(&domain);
        }
        // Whether a fetch is due: never without an id, and not while a mark for this domain and id stands.
        let due = match (record, self.policies.get(&domain)) {
            (Record::Id(id), Some(entry)) => {
                (**id != entry.id || now.saturating_sub(entry.fetched) >= REFRESH_AT)
                    && !self.marked(&domain, id, now)
            }
            (Record::Id(id), None) => !self.marked(&domain, id, now),
            (Record::NoRecord | Record::LookupError, _) => false,
        };
        if due {
            return Look::Fetch;
        }
        Look::Settled(match (self.policies.get_mut(&domain), record) {
            (Some(entry), _) => {
                entry.used = now;
                State::by(&entry.policy)
            }
            (None, Record::NoRecord) => State::NoEnforce,
            (None, Record::Id(_) | Record::LookupError) => State::NotFetched,
        })
    }

    /// After [`Look::Fetch`]. `policy` is `None` when the fetch failed or the body was no policy.
    pub fn fetched(
        &mut self,
        domain: &str,
        id: &PolicyId,
        policy: Option<Policy>,
        now: Duration,
    ) -> (State, Counted) {
        let domain = key(domain);
        let mut counted = Counted::default();
        if let Some(policy) = policy {
            let policy = Arc::new(policy);
            let state = State::by(&policy);
            if let Some(at) = self.find(&domain, id) {
                self.marks.remove(at);
            }
            if policy.max_age() == 0 {
                self.policies.remove(&domain);
            } else {
                if !self.policies.contains_key(&domain) && self.policies.len() >= POLICIES {
                    counted.enforce_pushed_out = self.push_one_out(now);
                }
                let entry = Entry {
                    id: id.clone(),
                    policy,
                    fetched: now,
                    used: now,
                };
                self.policies.insert(domain, entry);
            }
            return (state, counted);
        }
        self.mark(&domain, id, now);
        let state = match self.policies.get_mut(&domain) {
            Some(entry) if !entry.expired(now) => {
                entry.used = now;
                counted.refresh_failed = entry.policy.mode() != Mode::None;
                State::by(&entry.policy)
            }
            _ => {
                self.policies.remove(&domain);
                counted.not_fetched = true;
                State::NotFetched
            }
        };
        (state, counted)
    }

    /// Whether a mark for this domain and id stands. One that has run out is dropped here.
    fn marked(&mut self, domain: &str, id: &PolicyId, now: Duration) -> bool {
        let Some(at) = self.find(domain, id) else {
            return false;
        };
        let stands = self
            .marks
            .get(at)
            .is_some_and(|m| now.saturating_sub(m.at) < AFTER_A_FAILURE);
        if !stands {
            self.marks.remove(at);
        }
        stands
    }

    fn find(&self, domain: &str, id: &PolicyId) -> Option<usize> {
        self.marks
            .iter()
            .position(|m| m.domain == domain && m.id == *id)
    }

    fn mark(&mut self, domain: &str, id: &PolicyId, now: Duration) {
        if let Some(at) = self.find(domain, id) {
            self.marks.remove(at);
        } else if self.marks.len() >= MARKS {
            self.marks.pop_front();
        }
        self.marks.push_back(Mark {
            domain: domain.to_owned(),
            id: id.clone(),
            at: now,
        });
    }

    /// Removes one policy, by [`Entry::rank`] and then the longest unused. Gives the number of `enforce` policies
    /// that still applied and went.
    fn push_one_out(&mut self, now: Duration) -> usize {
        let out = self
            .policies
            .iter()
            .min_by_key(|(_, e)| (e.rank(now), e.used))
            .map(|(domain, _)| domain.clone());
        let gone = out.and_then(|domain| self.policies.remove(&domain));
        usize::from(gone.is_some_and(|e| e.rank(now) == 3))
    }
}

#[cfg(test)]
mod tests;
