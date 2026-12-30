//! The queue of one accepted message (SCR-005, sections 1 and 5; card T23c), without clock, disk or network.
//!
//! A [`Queue`] is what the journal's [`Fact`]s add up to. The caller asks [`Queue::step`] what to do, does it,
//! appends the one fact that comes of it to the journal, syncs it, gives it to [`Queue::apply`], and asks again.
//! After a restart it applies the facts of the journal to a new queue. A fact is synced before the next step begins.
//!
//! Every time is an age: the time since the message was accepted. A recipient is its place, from 0, in the signed
//! list. Nothing here can hold an address, a domain or the text of a reply.

use core::fmt;
use core::time::Duration;

use crate::schedule::{DelayNotice, Item, Step, next_step};

/// The most recipients of one message.
pub const MAX_RECIPIENTS: u8 = 100;

/// The queue ends this long before the submission key does, to leave time for the bounce.
const TIME_FOR_THE_BOUNCE: Duration = Duration::from_hours(1);

/// What an attempt brought for one recipient, with the server's three-digit code where there was one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The server took the message. This recipient is never tried again.
    Delivered(u16),
    /// Failed for good. This recipient is never tried again, and a bounce names it.
    Failed(Option<u16>),
    /// Failed for now, also when every host was skipped.
    Deferred(Option<u16>),
    /// No answer after the final dot: the server may have the message. Tried again by the schedule.
    Unanswered,
}

/// A message to the sender, which goes into the inbound spool under a delivery id chosen before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Report {
    /// The message is late for the recipients in [`Queue::pending`] at the time the notice is made. A notice that
    /// is made again after a crash can name fewer.
    Delay(DelayNotice),
    /// No server is known to have taken the message for these recipients. The list is fixed with the id: the
    /// vault keeps one of two copies with one id, so a recipient added later would be lost.
    /// [`Queue::last_outcome`] has the reason for each, and [`Queue::went_unanswered`] says who may have it.
    Bounce(Vec<u8>),
}

/// The final code for the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// A server took the message for every recipient.
    Delivered,
    /// For at least one recipient no server is known to have taken it, and every such recipient is in a stored
    /// bounce. One that [`Queue::went_unanswered`] names may have it all the same: that is "unknown", not failed.
    Undelivered,
    /// The edge can no longer say what happened: the key ended before the message did, or the caller found the
    /// parcel or the journal damaged.
    Lost,
}

/// One entry of the journal: appended whole and synced before the next step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact {
    /// A transaction ended at this age. It needs a result for every recipient that was tried: one left out is due
    /// again at once.
    Attempted {
        ended: Duration,
        results: Vec<(u8, Outcome)>,
    },
    /// The clock was set back to this age.
    ClockSetBack(Duration),
    /// This delivery id, 16 new random bytes, is for this report. Nothing was made yet.
    Reserved { id: [u8; 16], report: Report },
    /// The report with this id is safe in the inbound spool.
    Stored([u8; 16]),
    /// The message has this end.
    Ended(End),
}

/// What is to be done next.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub enum QueueStep {
    /// These recipients are due, the one that waited longest first. Open the message, try those that
    /// [`of_one_domain`] picks in one transaction, and record [`Fact::Attempted`].
    Attempt(Vec<u8>),
    /// Record [`Fact::Reserved`] with this report and a new id.
    Reserve(Report),
    /// Make this report, store it in the inbound spool under this id, and record [`Fact::Stored`]. After a crash
    /// it is asked for again with the same id.
    Report { id: [u8; 16], report: Report },
    /// Record this fact as it is.
    Record(Fact),
    /// Nothing is due before this age.
    WaitUntil(Duration),
    /// The message has ended. Nothing is left to do but to tell the vault.
    Ended(End),
}

/// Why the queue refused a number of recipients or a fact. A journal with such a fact is damaged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueError {
    /// Not 1 to [`MAX_RECIPIENTS`] recipients.
    Recipients,
    /// The fact names nobody, a place that does not exist, a place twice, or one that has its outcome already.
    Place,
    /// The id is in use, or is not reserved, or the report is reserved or stored already.
    Report,
    /// The message has ended already, or this is not its end.
    End,
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Recipients => "the number of recipients is out of range",
            Self::Place => "the fact does not fit the recipients",
            Self::Report => "the fact does not fit the reports",
            Self::End => "the fact does not fit the end of the message",
        })
    }
}

impl core::error::Error for QueueError {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Recipient {
    attempts: u32,
    last_ended: Duration,
    last_outcome: Option<Outcome>,
    went_unanswered: bool,
    bounced: bool,
}

impl Recipient {
    fn is_pending(&self) -> bool {
        !self.bounced
            && match self.last_outcome {
                Some(Outcome::Delivered(_) | Outcome::Failed(_)) => false,
                Some(Outcome::Deferred(_) | Outcome::Unanswered) | None => true,
            }
    }

    /// Failed for good, and in no bounce yet.
    fn is_owed_a_bounce(&self) -> bool {
        !self.bounced && matches!(self.last_outcome, Some(Outcome::Failed(_)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReservedReport {
    id: [u8; 16],
    report: Report,
    stored: bool,
}

/// One accepted message: what is known about each recipient, each report and the end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queue {
    key_ends: Duration,
    recipients: Vec<Recipient>,
    reports: Vec<ReservedReport>,
    ended: Option<End>,
}

impl Queue {
    /// A message at the moment of its acceptance, with the age at which its key ends.
    ///
    /// # Errors
    ///
    /// [`QueueError::Recipients`] unless there are 1 to [`MAX_RECIPIENTS`] recipients.
    pub fn new(recipients: u8, key_ends: Duration) -> Result<Self, QueueError> {
        if recipients == 0 || recipients > MAX_RECIPIENTS {
            return Err(QueueError::Recipients);
        }
        Ok(Self {
            key_ends,
            recipients: vec![Recipient::default(); usize::from(recipients)],
            reports: Vec::new(),
            ended: None,
        })
    }

    /// The recipients without a final outcome, by their places.
    #[must_use]
    pub fn pending(&self) -> Vec<u8> {
        self.places()
            .filter(|(_, recipient)| recipient.is_pending())
            .map(|(place, _)| place)
            .collect()
    }

    /// What the last attempt for this recipient brought.
    #[must_use]
    pub fn last_outcome(&self, place: u8) -> Option<Outcome> {
        self.recipients.get(usize::from(place))?.last_outcome
    }

    /// Whether any attempt for this recipient had no answer after the final dot. No later outcome clears it.
    /// Unless the message was delivered to it later, this recipient's outcome is unknown and never "failed".
    #[must_use]
    pub fn went_unanswered(&self, place: u8) -> bool {
        self.recipients
            .get(usize::from(place))
            .is_some_and(|recipient| recipient.went_unanswered)
    }

    /// Says what to do at this age. Do not ask while a step is under way.
    ///
    /// Attempts go before reports, so that a spool that takes no report stops no mail. The caller waits a while
    /// before it repeats a step that it could not do.
    pub fn step(&self, age: Duration) -> QueueStep {
        if let Some(end) = self.ended {
            return QueueStep::Ended(end);
        }
        if let Some(end) = self.known_end() {
            return QueueStep::Record(Fact::Ended(end));
        }
        // Nobody can open the message any more, for an attempt or for a bounce.
        if age >= self.key_ends {
            return QueueStep::Record(Fact::Ended(End::Lost));
        }
        // Ruling 7 of card T23: `next_step` would count the wait anew at each call.
        if self
            .recipients
            .iter()
            .any(|recipient| recipient.is_pending() && recipient.last_ended > age)
        {
            return QueueStep::Record(Fact::ClockSetBack(age));
        }

        let end = self.key_ends.saturating_sub(TIME_FOR_THE_BOUNCE);
        let last_notice = self.last_notice();
        let mut due = Vec::new();
        let mut undelivered = Vec::new();
        let mut late = None;
        let mut wait = end;
        for (place, recipient) in self.places() {
            if recipient.is_owed_a_bounce() {
                undelivered.push(place);
            }
            if !recipient.is_pending() {
                continue;
            }
            if age >= end {
                undelivered.push(place);
                continue;
            }
            match next_step(&Item {
                age,
                attempts: recipient.attempts,
                last_attempt_ended: recipient.last_ended,
                last_notice,
            }) {
                Step::Attempt => due.push((recipient.attempts > 0, recipient.last_ended, place)),
                Step::Notice(notice) => late = Some(notice),
                Step::Expire => undelivered.push(place),
                Step::WaitUntil(until) => wait = wait.min(until),
            }
        }

        if !due.is_empty() {
            due.sort_unstable();
            return QueueStep::Attempt(due.into_iter().map(|(_, _, place)| place).collect());
        }
        if let Some(bounce) = self
            .reports
            .iter()
            .find(|reserved| !reserved.stored && matches!(reserved.report, Report::Bounce(_)))
        {
            return bounce.again();
        }
        if !undelivered.is_empty() {
            return QueueStep::Reserve(Report::Bounce(undelivered));
        }
        if let Some(notice) = late {
            let report = Report::Delay(notice);
            return match self.reports.iter().find(|known| known.report == report) {
                Some(reserved) => reserved.again(),
                None => QueueStep::Reserve(report),
            };
        }
        QueueStep::WaitUntil(wait)
    }

    /// Adds a fact that is synced in the journal. A fact that is refused changes nothing.
    ///
    /// # Errors
    ///
    /// The [`QueueError`] that says what the fact contradicts.
    pub fn apply(&mut self, fact: &Fact) -> Result<(), QueueError> {
        if self.ended.is_some() {
            return Err(QueueError::End);
        }
        match fact {
            Fact::Attempted { ended, results } => {
                let places: Vec<u8> = results.iter().map(|(place, _)| *place).collect();
                self.check_places(&places, Recipient::is_pending)?;
                for (place, outcome) in results {
                    if let Some(recipient) = self.recipients.get_mut(usize::from(*place)) {
                        recipient.attempts = recipient.attempts.saturating_add(1);
                        recipient.last_ended = *ended;
                        recipient.last_outcome = Some(*outcome);
                        recipient.went_unanswered |= *outcome == Outcome::Unanswered;
                    }
                }
            }
            Fact::ClockSetBack(age) => {
                for recipient in &mut self.recipients {
                    recipient.last_ended = recipient.last_ended.min(*age);
                }
            }
            Fact::Reserved { id, report } => {
                if self
                    .reports
                    .iter()
                    .any(|known| known.id == *id || known.report == *report)
                {
                    return Err(QueueError::Report);
                }
                if let Report::Bounce(places) = report {
                    self.check_places(places, |recipient| {
                        recipient.is_pending() || recipient.is_owed_a_bounce()
                    })?;
                    for place in places {
                        if let Some(recipient) = self.recipients.get_mut(usize::from(*place)) {
                            recipient.bounced = true;
                        }
                    }
                }
                self.reports.push(ReservedReport {
                    id: *id,
                    report: report.clone(),
                    stored: false,
                });
            }
            Fact::Stored(id) => {
                let reserved = self
                    .reports
                    .iter_mut()
                    .find(|known| known.id == *id && !known.stored)
                    .ok_or(QueueError::Report)?;
                reserved.stored = true;
            }
            Fact::Ended(end) => {
                // `Lost` is for a message whose end is not known; one that is known is never forgotten.
                if *end != self.known_end().unwrap_or(End::Lost) {
                    return Err(QueueError::End);
                }
                self.ended = Some(*end);
            }
        }
        Ok(())
    }

    fn places(&self) -> impl Iterator<Item = (u8, &Recipient)> {
        (0..MAX_RECIPIENTS).zip(&self.recipients)
    }

    /// The end, once every recipient has its outcome and every bounce is stored.
    fn known_end(&self) -> Option<End> {
        let open = self
            .recipients
            .iter()
            .any(|recipient| recipient.is_pending() || recipient.is_owed_a_bounce());
        let mut bounces = self
            .reports
            .iter()
            .filter(|reserved| matches!(reserved.report, Report::Bounce(_)))
            .peekable();
        if open {
            None
        } else if bounces.peek().is_none() {
            Some(End::Delivered)
        } else {
            bounces
                .all(|bounce| bounce.stored)
                .then_some(End::Undelivered)
        }
    }

    fn last_notice(&self) -> Option<DelayNotice> {
        self.reports
            .iter()
            .rev()
            .filter(|reserved| reserved.stored)
            .find_map(|reserved| match reserved.report {
                Report::Delay(notice) => Some(notice),
                Report::Bounce(_) => None,
            })
    }

    /// At least one place, none twice, and each one a recipient that is `allowed`.
    fn check_places(
        &self,
        places: &[u8],
        allowed: impl Fn(&Recipient) -> bool,
    ) -> Result<(), QueueError> {
        let fits = |(index, place): (usize, &u8)| {
            self.recipients
                .get(usize::from(*place))
                .is_some_and(&allowed)
                && !places.iter().take(index).any(|earlier| earlier == place)
        };
        if !places.is_empty() && places.iter().enumerate().all(fits) {
            Ok(())
        } else {
            Err(QueueError::Place)
        }
    }
}

impl ReservedReport {
    fn again(&self) -> QueueStep {
        QueueStep::Report {
            id: self.id,
            report: self.report.clone(),
        }
    }
}

/// Picks from the recipients of [`QueueStep::Attempt`] the first and all that share its domain.
///
/// `domains` has the domain of each place, from the opened message, in one spelling. The journal has no domains,
/// so the queue cannot do this by itself.
#[must_use]
pub fn of_one_domain<D: PartialEq>(due: &[u8], domains: &[D]) -> Vec<u8> {
    let domain = |place: &u8| domains.get(usize::from(*place));
    let Some(first) = due.first().and_then(domain) else {
        return Vec::new();
    };
    due.iter()
        .copied()
        .filter(|place| domain(place) == Some(first))
        .collect()
}
