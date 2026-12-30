//! The check in front of everything else: rows 5, 5a and 5b of SCR-085, decision 5.

use inkfold_evp::Deliver;
use inkfold_wire::{Budget, Mailbox, RoutingRecord, SizeBucket};

use crate::Why;

/// What the store gets to know of a record whose `Deliver` passed the check. No `Debug`: it names an account (INV-7).
///
/// The check finds a fault of the edge and not a lie: a hostile edge writes both copies of the ids as it likes.
/// **`edge_sig` is carried and never checked. Not reviewed by a cryptographer.**
pub struct Checked {
    routing: Vec<u8>,
    record: RoutingRecord,
    seipd_len: u32,
    edge_sig: [u8; 64],
    seal_epoch: u32,
}

impl Checked {
    /// `over_limits` is the mark that [`inkfold_evp::Counted`] has with this frame.
    ///
    /// # Errors
    ///
    /// [`Why::BadRecord`] if the record is over the limits, `routing` cannot be read, or its account or its delivery
    /// id is not the one beside it.
    pub fn new(deliver: &Deliver<'_>, over_limits: bool) -> Result<Self, Why> {
        if over_limits {
            return Err(Why::BadRecord);
        }
        let mut budget = Budget {
            bytes: deliver.routing.len(),
            items: 0,
            depth: 0,
        };
        let record =
            RoutingRecord::read(deliver.routing, &mut budget).map_err(|_| Why::BadRecord)?;
        if record.account_uuid != deliver.account.0 || record.delivery_id != deliver.delivery_id {
            return Err(Why::BadRecord);
        }
        let [_, _, seipd_len, _] = deliver.lens;
        let mut edge_sig = [0; 64];
        edge_sig.copy_from_slice(deliver.edge_sig.as_flattened());
        Ok(Self {
            routing: deliver.routing.to_vec(),
            record,
            seipd_len,
            edge_sig,
            seal_epoch: deliver.seal_epoch,
        })
    }

    #[must_use]
    pub fn delivery_id(&self) -> [u8; 16] {
        self.record.delivery_id
    }

    #[must_use]
    pub fn account(&self) -> [u8; 16] {
        self.record.account_uuid
    }

    /// The bytes as they came. Nobody encodes them again (SCR-047).
    #[must_use]
    pub fn routing(&self) -> &[u8] {
        &self.routing
    }

    #[must_use]
    pub fn mailbox(&self) -> Mailbox {
        self.record.mailbox_hint
    }

    #[must_use]
    pub fn received_hour(&self) -> u32 {
        self.record.received_hour
    }

    #[must_use]
    pub fn size_bucket(&self) -> SizeBucket {
        self.record.size_bucket
    }

    #[must_use]
    pub fn seipd_len(&self) -> u32 {
        self.seipd_len
    }

    /// The two halves of the frame, joined in their order.
    #[must_use]
    pub fn edge_sig(&self) -> &[u8; 64] {
        &self.edge_sig
    }

    #[must_use]
    pub fn seal_epoch(&self) -> u32 {
        self.seal_epoch
    }
}
