//! What the other threads hold of the sender (card T25c3): the inbox, the slot of the next frame and the wakes. No
//! store is called here. Each method takes one small mutex, puts something there and signals.

use std::collections::{BTreeSet, VecDeque};
use std::future::poll_fn;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};
use std::time::Duration;

use inkfold_evp::AuditHead;
use inkfold_ingest::{OutSaid, OutSaidCode, Own, OwnFrame, OwnLink, Port};
use inkfold_wire::{AccountId, SubmissionId};

#[cfg(test)]
mod tests;

/// R-7: the statuses of a link that wait.
const STATUSES: usize = 128;
/// The `OutStore`s that wait. One more ends its link.
const STORES: usize = 8;

/// One thing of the inbox, in the order in which it came. No `Debug` (it has ids).
pub(super) enum Item {
    /// Also of a link that has ended: the number says which.
    Store {
        link: u64,
        name: [u8; 16],
        accepted: u64,
    },
    /// Of the live link, as are the two below: those of an ended link are dropped.
    Status {
        id: SubmissionId,
        account: AccountId,
        code: OutSaidCode,
    },
    Key(Vec<u8>),
    /// The frame in the slot is written. `was_do`: it was a piece or a stop.
    Written {
        was_do: bool,
    },
}

/// The next frame. No `Debug`.
pub(super) enum Frame {
    Submit {
        id: SubmissionId,
        account: AccountId,
        key_id: [u8; 32],
        size: u32,
        ask: u64,
    },
    Piece(Vec<u8>),
    Stop,
    Done {
        id: SubmissionId,
        account: AccountId,
    },
}

impl Frame {
    /// The frame as the link writes it.
    fn own(&self) -> OwnFrame {
        match *self {
            Self::Submit {
                id,
                account,
                key_id,
                size,
                ask,
            } => OwnFrame::Submit {
                id,
                account,
                key_id,
                size,
                ask,
            },
            Self::Piece(ref bytes) => OwnFrame::Piece(bytes.clone()),
            Self::Stop => OwnFrame::Stop,
            Self::Done { id, account } => OwnFrame::Done { id, account },
        }
    }
}

/// What was dropped here since the sender last asked. Numbers only.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Dropped {
    /// Statuses and keys: over the bound, or of a link that ended.
    pub frames: u64,
    /// `OutStore`s that found no room.
    pub too_often: u64,
    pub audit_heads: u64,
}

/// What the sender takes in one step.
pub(super) struct Batch {
    /// The number of the link that is up.
    pub live: Option<u64>,
    pub items: VecDeque<Item>,
    pub woken: BTreeSet<AccountId>,
    pub dropped: Dropped,
}

struct Slot {
    frame: Frame,
    /// Written, and the sender has not heard it yet.
    written: bool,
}

#[derive(Default)]
struct Inner {
    /// The number of the last link.
    links: u64,
    live: Option<u64>,
    items: VecDeque<Item>,
    slot: Option<Slot>,
    woken: BTreeSet<AccountId>,
    /// Of the `ready` of the live link.
    waiting: Option<Waker>,
    dropped: Dropped,
}

impl Inner {
    /// The link that is up has ended: its number is dead. Only its `OutStore`s stay.
    fn retire(&mut self) {
        self.live = None;
        self.slot = None;
        self.waiting = None;
        let before = self.items.len();
        self.items.retain(|item| matches!(item, Item::Store { .. }));
        self.dropped.frames += (before - self.items.len()) as u64;
    }

    /// The frame of the slot, if it is for this link and not written.
    fn frame(&self, link: Option<u64>) -> Option<&Frame> {
        let slot = self.slot.as_ref().filter(|slot| !slot.written)?;
        (link.is_some() && link == self.live).then_some(&slot.frame)
    }
}

#[derive(Default)]
struct Shared {
    inner: Mutex<Inner>,
    /// Something is there for the sender.
    news: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the other threads hold. A clone is the same.
#[derive(Clone, Default)]
pub struct Handle {
    shared: Arc<Shared>,
}

impl Handle {
    /// This account may have something to send. Never blocks.
    pub fn woken(&self, account: AccountId) {
        self.shared.lock().woken.insert(account);
        self.shared.news.notify_one();
    }

    pub(super) fn take(&self) -> Batch {
        let mut inner = self.shared.lock();
        Batch {
            live: inner.live,
            items: std::mem::take(&mut inner.items),
            woken: std::mem::take(&mut inner.woken),
            dropped: std::mem::take(&mut inner.dropped),
        }
    }

    /// Something waits for [`Self::take`].
    pub(super) fn has_news(&self) -> bool {
        let inner = self.shared.lock();
        !inner.items.is_empty() || !inner.woken.is_empty()
    }

    /// Until there is news, and `most` at the longest.
    pub(super) fn wait(&self, most: Duration) {
        let inner = self.shared.lock();
        let quiet = |inner: &mut Inner| inner.items.is_empty() && inner.woken.is_empty();
        drop(self.shared.news.wait_timeout_while(inner, most, quiet));
    }

    pub(super) fn slot_is_free(&self) -> bool {
        self.shared.lock().slot.is_none()
    }

    /// Fills the empty slot, if `link` is still the one that is up.
    pub(super) fn fill(&self, link: u64, frame: Frame) {
        let mut inner = self.shared.lock();
        if inner.live != Some(link) || inner.slot.is_some() {
            return;
        }
        inner.slot = Some(Slot {
            frame,
            written: false,
        });
        let waiting = inner.waiting.take();
        drop(inner);
        if let Some(waiting) = waiting {
            waiting.wake();
        }
    }

    /// The sender has heard that the frame is written.
    pub(super) fn free(&self) {
        self.shared.lock().slot = None;
    }
}

impl Own for Handle {
    type Link = LinkEnd;

    /// Version 1 has one edge that sends: the sender talks to place 0 (card T25c3, OP-3).
    fn start(&self, edge: usize) -> LinkEnd {
        let link = (edge == 0).then(|| {
            let mut inner = self.shared.lock();
            inner.retire();
            inner.links += 1;
            inner.live = Some(inner.links);
            inner.links
        });
        LinkEnd {
            shared: Arc::clone(&self.shared),
            link,
        }
    }
}

impl Port for Handle {
    fn submission_key(&self, signed: &[u8]) {
        let mut inner = self.shared.lock();
        if inner.live.is_none() {
            inner.dropped.frames += 1;
            return;
        }
        // A newer key takes the place of a waiting one, but not across an `OutStore`.
        let last = inner
            .items
            .iter_mut()
            .rev()
            .find(|item| matches!(item, Item::Store { .. } | Item::Key(_)));
        match last {
            Some(Item::Key(waiting)) => *waiting = signed.to_vec(),
            _ => inner.items.push_back(Item::Key(signed.to_vec())),
        }
        drop(inner);
        self.shared.news.notify_one();
    }

    fn audit_head(&self, _: AuditHead) {
        self.shared.lock().dropped.audit_heads += 1;
    }
}

/// The sender's end of one link. Its `Drop` says that the link ended.
pub struct LinkEnd {
    shared: Arc<Shared>,
    /// `None`: a link of an edge that the sender does not talk to.
    link: Option<u64>,
}

impl Drop for LinkEnd {
    fn drop(&mut self) {
        let mut inner = self.shared.lock();
        if self.link.is_some() && self.link == inner.live {
            inner.retire();
        }
        drop(inner);
        self.shared.news.notify_one();
    }
}

impl OwnLink for LinkEnd {
    /// Ends while the slot has a frame that is not written. The link asks again after a frame that it gave up.
    fn ready(&self) -> impl Future<Output = ()> + Send {
        poll_fn(|context| {
            let mut inner = self.shared.lock();
            if inner.frame(self.link).is_some() {
                return Poll::Ready(());
            }
            if self.link.is_some() && self.link == inner.live {
                inner.waiting = Some(context.waker().clone());
            }
            Poll::Pending
        })
    }

    /// The slot stays full: only [`Self::written`] says that the frame went.
    fn ask(&self) -> impl Future<Output = Option<OwnFrame>> + Send {
        poll_fn(|_| {
            let inner = self.shared.lock();
            Poll::Ready(inner.frame(self.link).map(Frame::own))
        })
    }

    fn written(&self) {
        let mut inner = self.shared.lock();
        if self.link.is_none() || self.link != inner.live {
            return;
        }
        let Some(slot) = inner.slot.as_mut().filter(|slot| !slot.written) else {
            return;
        };
        slot.written = true;
        let was_do = matches!(slot.frame, Frame::Piece(_) | Frame::Stop);
        inner.items.push_back(Item::Written { was_do });
        drop(inner);
        self.shared.news.notify_one();
    }

    fn heard(&self, said: OutSaid) -> bool {
        let mut inner = self.shared.lock();
        let Some(link) = self.link else {
            inner.dropped.frames += 1;
            return true;
        };
        match said {
            OutSaid::Store { store, accepted } => {
                let stores = inner.items.iter();
                if stores
                    .filter(|item| matches!(item, Item::Store { .. }))
                    .count()
                    >= STORES
                {
                    inner.dropped.too_often += 1;
                    return false;
                }
                inner.items.push_back(Item::Store {
                    link,
                    name: store,
                    accepted,
                });
            }
            OutSaid::Status { id, account, code } => {
                let statuses = inner.items.iter();
                let statuses = statuses.filter(|item| matches!(item, Item::Status { .. }));
                if inner.live == Some(link) && statuses.count() < STATUSES {
                    inner.items.push_back(Item::Status { id, account, code });
                } else {
                    inner.dropped.frames += 1;
                }
            }
        }
        drop(inner);
        self.shared.news.notify_one();
        true
    }
}
