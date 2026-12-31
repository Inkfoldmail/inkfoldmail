//! From what the client saw to what the queue records (SCR-098, decision 2, with SCR-127). The names are card
//! T24f1's own.

use inkfold_mta::queue::Outcome;

use crate::client::{NoTls, Sent, Stage, Unfit};

#[cfg(test)]
mod tests;

/// What one host said about one recipient, that another host may answer otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostFailure {
    Temporary(Option<u16>),
    Permanent(Option<u16>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Record this; no other host is tried for this recipient.
    Record(Outcome),
    /// Try the next host; keep this with the host's preference for `after_hosts`.
    NextHost(HostFailure),
    /// No further host for this recipient in this attempt. The caller adds this to `tried` and records
    /// `after_hosts(tried)`, behind the open line before the dot if there is one.
    LastHost(HostFailure),
    /// Call again at once without the places that lack it, record nothing for this place now.
    Again,
}

/// `dot_line`: the caller's step before the dot said `Go` in this call and named this place.
pub fn verdict(sent: &Sent, others_lack_it: bool, dot_line: bool) -> Verdict {
    use HostFailure::{Permanent, Temporary};
    use Verdict::{Again, LastHost, NextHost, Record};

    // The order of the arms is the order of the card's table: the first that fits decides.
    match *sent {
        Sent::Delivered(code) => Record(Outcome::Delivered(code.number)),
        Sent::Refused(Stage::Rcpt, code) => LastHost(Permanent(Some(code.number))),
        Sent::Refused(Stage::FinalDot, code) => Record(Outcome::Failed(Some(code.number))),
        Sent::Refused(Stage::Mail | Stage::Data, code) => NextHost(Permanent(Some(code.number))),
        // `StartTls` and `Body` cannot occur (`STARTTLS` is `NoTls`, a stop is `Later`): the value that loses nothing.
        Sent::Refused(Stage::Greeting | Stage::Ehlo | Stage::StartTls | Stage::Body, code) => {
            NextHost(Temporary(Some(code.number)))
        }
        Sent::Later(Stage::Mail, None) if others_lack_it => Again,
        Sent::Later(Stage::FinalDot, code) => LastHost(Temporary(code.map(|code| code.number))),
        Sent::Later(
            Stage::Greeting
            | Stage::Ehlo
            | Stage::StartTls
            | Stage::Mail
            | Stage::Rcpt
            | Stage::Data
            | Stage::Body,
            code,
        ) => {
            let failure = Temporary(code.map(|code| code.number));
            // Behind the line before the dot no further host: each recorded line is one attempt (SCR-097).
            if dot_line {
                LastHost(failure)
            } else {
                NextHost(failure)
            }
        }
        Sent::Unanswered => Record(Outcome::Unanswered),
        Sent::NoTls(NoTls::Refused(code)) => NextHost(Temporary(Some(code.number))),
        Sent::NoTls(NoTls::NotOffered | NoTls::Handshake) => NextHost(Temporary(None)),
        Sent::Lacks(_, _) => NextHost(Permanent(None)),
    }
}

/// The outcome of an attempt that did not end in `Record`. `tried` holds, in the order tried, the MX preference and
/// the failure of each host. A host that was skipped or not connected is in it as `Temporary(None)`.
pub fn after_hosts(tried: &[(u16, HostFailure)]) -> Outcome {
    // `min_by_key` gives the first of equal preferences: the order of trial.
    let temporary = tried
        .iter()
        .filter_map(|&(preference, failure)| match failure {
            HostFailure::Temporary(code) => Some((preference, code)),
            HostFailure::Permanent(_) => None,
        })
        .min_by_key(|&(preference, _)| preference);
    let permanent = tried
        .iter()
        .filter_map(|&(preference, failure)| match failure {
            HostFailure::Permanent(code) => Some((preference, code)),
            HostFailure::Temporary(_) => None,
        })
        .min_by_key(|&(preference, _)| preference);
    // A permanent answer counts unless a strictly better host failed only for now.
    match (permanent, temporary) {
        (Some((preference, code)), Some((better, _))) if preference <= better => {
            Outcome::Failed(code)
        }
        (Some((_, code)), None) => Outcome::Failed(code),
        (_, temporary) => Outcome::Deferred(temporary.and_then(|(_, code)| code)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfitness {
    /// `Failed(None)` for the place, and call again without it.
    ForThis(usize),
    /// `Failed(None)` for every recipient.
    ForAll,
    /// Nothing recorded; tell the operator: our own name is unfit.
    Install,
    /// Nothing recorded: a fault of the caller, a call without a recipient.
    Caller,
}

pub fn unfit(error: Unfit) -> Unfitness {
    match error {
        Unfit::Recipient(place) => Unfitness::ForThis(place),
        Unfit::Sender | Unfit::Message => Unfitness::ForAll,
        Unfit::Name => Unfitness::Install,
        Unfit::NoRecipient => Unfitness::Caller,
    }
}
