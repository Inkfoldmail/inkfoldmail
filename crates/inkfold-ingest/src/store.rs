//! The call into the real store, and what its result means for the edge.

use std::io::Read;
use std::time::SystemTime;

use inkfold_store::{AccountUuid, Budget, Delivery, InsertDelivery, Inserted, Role};
use inkfold_wire::Mailbox;

use crate::{Checked, Outcome, Take, Why};

/// The one [`Take`] of the product. It asks the store nothing before the call, and calls it once.
pub struct Ingest {
    insert: InsertDelivery,
}

impl Ingest {
    #[must_use]
    pub const fn new(insert: InsertDelivery) -> Self {
        Self { insert }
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
        outcome(self.insert.insert(AccountUuid(record.account()), delivery))
    }
}

/// The answer rule. **Only the first two are durable, and a wrong [`Outcome::Stored`] loses mail:** the edge then deletes
/// its copy. Without a wildcard, so that a new result is decided here.
fn outcome(inserted: Inserted) -> Outcome {
    match inserted {
        // The push handles are dropped here, and so wiped. Card T26c2a gives them to a sink.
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
