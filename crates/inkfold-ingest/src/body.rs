//! The four parts of a record: from the pieces of a link to the values and the `Read` of the store.

use std::io::{self, ErrorKind, Read};
use std::mem;
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::work::{Call, Place};
use crate::{Checked, Take};

/// Takes the pieces of a record that has a place. **Drop it when the record is stopped or its link ends:** unless every
/// byte has arrived, the store then reads an error and never an end.
pub struct Parts {
    /// The bytes of the record that are still to come.
    left: u64,
    state: State,
}

enum State {
    Head(Box<Head>),
    /// The call has begun.
    Body(mpsc::Sender<Vec<u8>>),
    /// Every byte was handed over, or nobody wants another one.
    Over,
}

/// A record whose call has not begun.
struct Head {
    call: Call,
    /// `pkesk` and `envelope`, as far as they have arrived.
    bytes: Vec<u8>,
    pkesk: usize,
    /// The length of both.
    len: usize,
    /// The length of `seipd` and `previews`.
    after: u64,
}

impl Parts {
    /// `lens` as in the `Deliver`.
    pub(crate) fn new(take: Arc<dyn Take>, record: Checked, lens: [u32; 4], place: Place) -> Self {
        let [pkesk, envelope, seipd, previews] = lens;
        let after = u64::from(seipd) + u64::from(previews);
        let left = u64::from(pkesk) + u64::from(envelope) + after;
        let head = Box::new(Head {
            call: Call {
                take,
                record,
                place,
            },
            bytes: Vec::new(),
            pkesk: pkesk as usize,
            len: pkesk as usize + envelope as usize,
            after,
        });
        Self {
            left,
            state: head.start_if_ready(left),
        }
    }

    /// Hands over the next bytes of the record. It waits while the store is behind, and not for the store's outcome. If
    /// the call has returned already, the bytes are dropped.
    ///
    /// **Finish the future.** If it is dropped before its end, the record can never become whole.
    pub async fn piece(&mut self, bytes: &[u8]) {
        // Taken out and only put back at the end, so that a piece that is lost here loses the record.
        let mut state = mem::replace(&mut self.state, State::Over);
        // More bytes than were announced: `Records` lets none through.
        let Some(left) = self.left.checked_sub(bytes.len() as u64) else {
            return;
        };
        self.left = left;
        let mut rest = bytes;
        if let State::Head(mut head) = state {
            rest = head.fill(bytes);
            state = head.start_if_ready(left);
        }
        if let State::Body(pieces) = &state
            && !rest.is_empty()
        {
            // The place first and the copy then, so that no third piece is in memory.
            match pieces.reserve().await {
                Ok(place) => place.send(rest.to_vec()),
                Err(_) => return,
            }
        }
        if left > 0 {
            self.state = state;
        }
    }
}

impl Head {
    /// Takes what `pkesk` and `envelope` still need, and gives back the rest.
    fn fill<'a>(&mut self, bytes: &'a [u8]) -> &'a [u8] {
        let missing = self.len.saturating_sub(self.bytes.len());
        let (head, rest) = bytes.split_at(missing.min(bytes.len()));
        // Exactly, or the room could be twice the bytes. At most 17 pieces hold these two parts.
        self.bytes.reserve_exact(head.len());
        self.bytes.extend_from_slice(head);
        rest
    }

    /// Begins the call as soon as both values are whole. Without a `seipd` the store has no byte to wait for, so then
    /// only with the last byte of the record (SCR-054, decision 7).
    fn start_if_ready(self: Box<Self>, left: u64) -> State {
        let seipd = self.call.record.seipd_len();
        if self.bytes.len() < self.len || (seipd == 0 && left > 0) {
            return State::Head(self);
        }
        let (pieces, arriving) = mpsc::channel(1);
        let body = Body {
            pieces: arriving,
            piece: Vec::new(),
            at: 0,
            seipd,
            to_come: self.after,
            lost: false,
        };
        // Without a thread the place was given back with `TryAgain`.
        match self.call.start(self.bytes, self.pkesk, body) {
            Ok(()) => State::Body(pieces),
            Err(_) => State::Over,
        }
    }
}

/// `seipd`, for the store. It counts what has arrived itself, so a lost piece can never look like an end.
pub(crate) struct Body {
    pieces: mpsc::Receiver<Vec<u8>>,
    piece: Vec<u8>,
    /// How much of `piece` was given.
    at: usize,
    /// The bytes that the store still gets.
    seipd: u32,
    /// The bytes of the record, `previews` included, that no piece has brought yet.
    to_come: u64,
    /// The store has seen an error, and sees nothing else from then on.
    pub(crate) lost: bool,
}

impl Body {
    /// Not `UnexpectedEof`, which a reader could take for an end.
    fn lose(&mut self) -> io::Error {
        self.lost = true;
        ErrorKind::ConnectionAborted.into()
    }

    /// Waits for the next piece and drops the one before.
    fn next(&mut self) -> io::Result<()> {
        let Some(piece) = self.pieces.blocking_recv() else {
            return Err(self.lose());
        };
        self.to_come = self.to_come.saturating_sub(piece.len() as u64);
        self.piece = piece;
        self.at = 0;
        Ok(())
    }
}

impl Read for Body {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.lost {
            return Err(self.lose());
        }
        if out.is_empty() || self.seipd == 0 {
            return Ok(0);
        }
        if self.at >= self.piece.len() {
            self.next()?;
        }
        if self.seipd == 1 {
            // The last byte waits for the last byte of the record (SCR-054, decision 7). `previews` are dropped.
            let last = self.piece.get(self.at).copied();
            while self.to_come > 0 {
                self.next()?;
            }
            let (Some(last), Some(room)) = (last, out.first_mut()) else {
                return Err(self.lose());
            };
            *room = last;
            self.seipd = 0;
            return Ok(1);
        }
        let before_the_last = self.seipd as usize - 1;
        let there = self.piece.len().saturating_sub(self.at);
        let count = there.min(before_the_last).min(out.len());
        let given = self.piece.get(self.at..self.at + count);
        // `count` is 0 only for an empty piece, which must not look like an end.
        let (Some(given), Some(room), 1..) = (given, out.get_mut(..count), count) else {
            return Err(self.lose());
        };
        room.copy_from_slice(given);
        self.at += count;
        self.seipd -= u32::try_from(count).map_err(io::Error::other)?;
        Ok(count)
    }
}
