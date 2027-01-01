//! The call into the real store, and what its result means for the edge.

use std::io::Read;
use std::sync::Arc;
use std::time::SystemTime;

use inkfold_store::{AccountUuid, Budget, Delivery, InsertDelivery, Inserted, PushSink, Role};
use inkfold_wire::Mailbox;

use crate::{Checked, Outcome, Take, Why};

/// The one [`Take`] of the product. It asks the store nothing before the call, and calls it once.
///
/// **It holds the sink of the push handles, the one thing of an account that leaves the insert** (the third exception to
/// the account-data rule; SCR-077, decision 3(a)). It hands them on: it does not open, keep or log them. It has no
/// `Debug`, so that no text of it can hold a sink's content.
///
/// The example below fails for its own reason only, as this shows, which compiles:
///
/// ```
/// fn hold(ingest: inkfold_ingest::Ingest) -> impl Send + Sync { ingest }
/// ```
///
/// ```compile_fail,E0277
/// fn show(ingest: inkfold_ingest::Ingest) -> String { format!("{ingest:?}") }
/// ```
pub struct Ingest {
    insert: InsertDelivery,
    sink: Arc<dyn PushSink>,
}

impl Ingest {
    /// `sink` gets the handles of each new message for the Inbox, once, after its commit, and an empty list for one for
    /// Junk. Nothing else calls it. It runs before the answer to the edge, so it must not block.
    #[must_use]
    pub const fn new(insert: InsertDelivery, sink: Arc<dyn PushSink>) -> Self {
        Self { insert, sink }
    }
}

impl Take for Ingest {
    fn take(
        &self,
        record: &Checked,
        pkesk: &[u8],
        envelope: &[u8],
        body: &mut dyn Read,
    ) -> Outcome {
        let routing = record.routing();
        // What the store charges. Not the sum of `lens`, which has `previews` and lacks `routing`.
        let charged = pkesk.len() + envelope.len() + routing.len() + record.seipd_len() as usize;
        let delivery = Delivery {
            id: record.delivery_id(),
            routing,
            pkesk,
            envelope,
            edge_sig: *record.edge_sig(),
            seal_epoch: record.seal_epoch(),
            received_hour: record.received_hour(),
            size_bucket: record.size_bucket().number(),
            mailbox: match record.mailbox() {
                Mailbox::Inbox => Role::Inbox,
                Mailbox::Junk => Role::Junk,
            },
            body_length: u64::from(record.seipd_len()),
            body,
            budget: &mut Budget::new(charged),
            // Only for `ingest_dedupe.at`. No deadline uses it.
            now: SystemTime::now(),
        };
        let account = AccountUuid(record.account());
        let inserted = self.insert.insert(account, delivery);
        // The exception again: the handles go from the insert to the sink, after the commit, and nowhere else.
        match inserted {
            Inserted::Committed(handles) => {
                self.sink.committed(account, handles);
                Outcome::Stored
            }
            other => outcome(other),
        }
    }
}

/// The answer rule. **Only the first two are durable, and a wrong [`Outcome::Stored`] loses mail:** the edge then deletes
/// its copy. Without a wildcard, so that a new result is decided here.
fn outcome(inserted: Inserted) -> Outcome {
    match inserted {
        // For the table of the test: `take` gives the handles to the sink and does not come here with them.
        Inserted::Committed(handles) => {
            drop(handles);
            Outcome::Stored
        }
        Inserted::StoredAlready => Outcome::Stored,
        Inserted::NoSpace => Outcome::Refused(Why::VaultFull),
        Inserted::NotMigrated => Outcome::NotMigrated,
        Inserted::OverQuota => Outcome::Refused(Why::MailboxFull),
        Inserted::NoMailbox => Outcome::Refused(Why::NotReady),
        Inserted::NoSuchAccount => Outcome::Refused(Why::NoSuchAccount),
        Inserted::Busy | Inserted::BodyFailed | Inserted::BlobGone => {
            Outcome::Refused(Why::TryAgain)
        }
        Inserted::OverBudget | Inserted::CommitFailed | Inserted::Failed => {
            Outcome::Refused(Why::Failure)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkfold_store::PushHandles;

    #[test]
    fn each_of_the_13_results_has_its_answer() {
        // SCR-085, decision 2, by code. `None` is no `Nack` of its own: `Stored` or `NotMigrated`.
        let table = [
            (
                Inserted::Committed(PushHandles::default()),
                Outcome::Stored,
                None,
            ),
            (Inserted::StoredAlready, Outcome::Stored, None),
            (Inserted::NoSpace, Outcome::Refused(Why::VaultFull), Some(1)),
            (Inserted::NotMigrated, Outcome::NotMigrated, None),
            (
                Inserted::OverQuota,
                Outcome::Refused(Why::MailboxFull),
                Some(2),
            ),
            (
                Inserted::NoMailbox,
                Outcome::Refused(Why::NotReady),
                Some(4),
            ),
            (
                Inserted::NoSuchAccount,
                Outcome::Refused(Why::NoSuchAccount),
                Some(3),
            ),
            (Inserted::Busy, Outcome::Refused(Why::TryAgain), Some(5)),
            (
                Inserted::OverBudget,
                Outcome::Refused(Why::Failure),
                Some(7),
            ),
            (
                Inserted::BodyFailed,
                Outcome::Refused(Why::TryAgain),
                Some(5),
            ),
            (Inserted::BlobGone, Outcome::Refused(Why::TryAgain), Some(5)),
            (
                Inserted::CommitFailed,
                Outcome::Refused(Why::Failure),
                Some(7),
            ),
            (Inserted::Failed, Outcome::Refused(Why::Failure), Some(7)),
        ];
        for (inserted, expected, code) in table {
            let case = format!("{inserted:?}");
            let answer = outcome(inserted);
            assert_eq!(answer, expected, "{case}");
            let sent = match answer {
                Outcome::Refused(why) => Some(why.code()),
                Outcome::Stored | Outcome::NotMigrated => None,
            };
            assert_eq!(sent, code, "{case}");
        }
    }
}
