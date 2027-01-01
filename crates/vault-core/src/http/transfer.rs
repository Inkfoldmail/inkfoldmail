//! Uploads and downloads (SCR-060, decisions 3 and 8). The store blocks, so it runs in a thread and gets or gives the
//! bytes over a channel of a few pieces.

use std::future::{pending, poll_fn};
use std::io::{self, ErrorKind, Read};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use hyper::body::{Bytes, Incoming};
use inkfold_wire::Budget;
use sha2::{Digest, Sha256};
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use super::answer::{Answer, Held, Pieces, Refusal};
#[cfg(test)]
use super::api::completion::Ticket;
use super::body::next;
#[cfg(test)]
use super::path::Route;
use super::serve::{Caller, Checks, Server, Stop, Way, Work};
use crate::download::download;
use crate::ports::{self, AccountId, BlobId, Door, Store};
use crate::upload::upload;

/// Bytes that a download reads at once.
const PIECE: usize = 65_536;
/// Pieces that wait between the two sides.
const WAITING: usize = 2;

/// The caller's own account. Row 10 has compared it with the one in the path.
struct Own(AccountId);

impl Door for Own {
    fn enter(&self, named: AccountId) -> Result<AccountId, ports::Refusal> {
        let own = (named == self.0).then_some(named);
        own.ok_or(ports::Refusal::NotYourAccount)
    }
}

impl From<ports::Refusal> for Refusal {
    fn from(refusal: ports::Refusal) -> Self {
        match refusal {
            ports::Refusal::NoDevice => Self::ProofNotValid,
            ports::Refusal::NotYourAccount => Self::Forbidden,
            ports::Refusal::TooLarge => Self::UploadTooLong,
            ports::Refusal::TooManyUploads => Self::TooManyUploads,
            ports::Refusal::OverQuota => Self::OverQuota,
            ports::Refusal::NoSpace => Self::NotServing,
            // A blob that is not there is answered like a path that is not there.
            ports::Refusal::NoSuchBlob => Self::UnknownPath,
            // The side that reads the body knows why it failed, and answers that. If it knows nothing, the store is
            // wrong.
            ports::Refusal::BodyFailed | ports::Refusal::StoreFailed => Self::Fault,
        }
    }
}

/// What the store's side of an upload gets.
enum Piece<A> {
    Bytes(Bytes),
    /// The body is whole and the second step has passed. Only [`Checks`] makes an `A`, so nobody can say this before.
    End {
        _accepted: A,
        #[cfg(test)]
        ticket: Option<Ticket<A>>,
    },
}

#[cfg(test)]
type OnUploadEnd<A> = Box<dyn FnOnce(A, Ticket<A>) + Send>;

/// The body as the store reads it. It gives 0 only after [`Piece::End`]. If the other side goes before that, it fails.
struct Arriving<A> {
    /// The store has asked for bytes, so the client may be told to send them.
    begun: Arc<Notify>,
    pieces: mpsc::Receiver<Piece<A>>,
    here: Bytes,
    ended: bool,
    #[cfg(test)]
    on_end: Option<OnUploadEnd<A>>,
}

impl<A> Read for Arriving<A> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.begun.notify_one();
        while self.here.is_empty() && !self.ended {
            match self.pieces.blocking_recv() {
                Some(Piece::Bytes(bytes)) => self.here = bytes,
                #[cfg(not(test))]
                Some(Piece::End { .. }) => self.ended = true,
                #[cfg(test)]
                Some(Piece::End {
                    _accepted: accepted,
                    ticket,
                }) => {
                    self.ended = true;
                    if let (Some(on_end), Some(ticket)) = (self.on_end.take(), ticket) {
                        on_end(accepted, ticket);
                    }
                }
                // Not `Interrupted`: the store would read on.
                None => return Err(ErrorKind::ConnectionAborted.into()),
            }
        }
        let read = self.here.len().min(to.len());
        to[..read].copy_from_slice(&self.here.split_to(read));
        Ok(read)
    }
}

/// The caller's account as the store knows it. [`Checks`] has given the text, so one that is no id is our fault.
fn own(account: &str) -> Result<AccountId, Refusal> {
    AccountId::from_text(account, &mut of_text(36)).map_err(|_| Refusal::Fault)
}

/// For a text of so many bytes. The other two play no part.
fn of_text(bytes: usize) -> Budget {
    Budget {
        bytes,
        items: 0,
        depth: 0,
    }
}

/// What `work` gives, or `None` if `over` ends first.
async fn unless<T>(over: impl Future<Output = ()>, work: impl Future<Output = T>) -> Option<T> {
    let (mut over, mut work) = (pin!(over), pin!(work));
    poll_fn(|cx| {
        if over.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        work.as_mut().poll(cx).map(Some)
    })
    .await
}

impl<C: Checks, W: Work<Accepted = C::Accepted>, S: Store> Server<C, W, S> {
    /// Rows 12 to 16 of an upload, behind the declared length. `most` is the most that its body may have.
    pub(super) async fn upload(
        self: &Arc<Self>,
        caller: Caller<C::Step>,
        declared: Option<usize>,
        most: usize,
        body: Incoming,
        way: &mut Way,
    ) -> Result<Answer, Stop> {
        let account = own(&caller.account)?;
        // Before the account's place, which `upload` takes in the thread.
        let place = Arc::clone(&self.uploading).try_acquire_owned();
        let place = place.map_err(|_| Refusal::NotServing)?;
        let declared = declared.and_then(|bytes| u64::try_from(bytes).ok());
        let begun = Arc::new(Notify::new());
        let (sender, pieces) = mpsc::channel(WAITING);
        #[cfg(test)]
        let on_end: OnUploadEnd<C::Accepted> = {
            let server = Arc::clone(self);
            let account = caller.account.clone();
            Box::new(move |accepted, ticket| {
                server.complete_transfer(Route::Upload { account }, accepted, ticket);
            })
        };
        let mut arriving = Arriving {
            begun: Arc::clone(&begun),
            pieces,
            here: Bytes::new(),
            ended: false,
            #[cfg(test)]
            on_end: Some(on_end),
        };
        let server = Arc::clone(self);
        // Dropped with the client: what has not begun then never does, and what has begun reads a broken body.
        let mut storing = JoinSet::new();
        storing.spawn_blocking(move || {
            let _place = place;
            let (door, store) = (Own(account), &server.store);
            upload(
                &door,
                &server.uploads,
                store,
                account,
                declared,
                &mut arriving,
            )
        });

        let receive = async {
            let begins = timeout(self.limits.work, begun.notified()).await;
            begins.map_err(|_| Stop::Closed)?;
            let hash = self.receive(body, most, &sender);
            // Row 14 would refuse whatever comes after that.
            let hash = timeout(caller.lives, hash).await;
            let hash = hash.map_err(|_| Stop::Closed)??;
            way.closes = false;
            let accepted = self.second_step(caller, hash, way).await?;
            let end = Piece::End {
                #[cfg(test)]
                ticket: self.transfer_ticket(&accepted),
                _accepted: accepted,
            };
            drop(sender.send(end).await);
            Ok(())
        };
        let received = unless(sender.closed(), receive).await;
        // Without the end the store's reader fails now.
        drop(sender);
        let stored = timeout(self.limits.work, storing.join_next()).await;
        match (received, stored) {
            // Why the body has failed, which the store does not know.
            (Some(Err(stop)), _) => Err(stop),
            (Some(Ok(())), Ok(Some(Ok(Ok(stored))))) => Ok(Answer::Done(
                format!(
                    r#"{{"accountId":"{}","blobId":"{}","type":"application/octet-stream","size":{}}}"#,
                    account.to_text(),
                    stored.blob.to_text(),
                    stored.size
                )
                .into_bytes(),
            )),
            (_, Ok(Some(Ok(Err(refusal))))) => Err(Refusal::from(refusal).into()),
            // It has not waited for the end.
            (None, Ok(Some(Ok(Ok(_))))) => Err(Refusal::Fault.into()),
            // It panics or takes too long, so whether anything is stored is not known.
            (_, Ok(None | Some(Err(_))) | Err(_)) => Err(Stop::Closed),
        }
    }

    /// Row 13: hands the body on, and gives its hash.
    async fn receive(
        &self,
        mut body: Incoming,
        most: usize,
        to: &mpsc::Sender<Piece<C::Accepted>>,
    ) -> Result<[u8; 32], Stop> {
        let mut hash = Sha256::new();
        let mut left = most;
        loop {
            let piece = next(&mut body, Instant::now() + self.limits.piece).await;
            let Some(bytes) = piece.map_err(|_| Stop::Closed)? else {
                return Ok(hash.finalize().into());
            };
            left = left
                .checked_sub(bytes.len())
                .ok_or(Refusal::UploadTooLong)?;
            hash.update(&bytes);
            if to.send(Piece::Bytes(bytes)).await.is_err() {
                // The store has ended first, and `unless` sees that.
                pending::<()>().await;
            }
        }
    }

    /// Row 16 of a download. `places` are held until every byte that the store has read is sent or given up, so
    /// they bound the bytes that wait and not only the threads.
    pub(super) async fn download(
        self: &Arc<Self>,
        #[cfg(test)] accepted: C::Accepted,
        #[cfg(not(test))] _accepted: C::Accepted,
        account: &str,
        blob: &str,
        places: impl Send + Sync + 'static,
    ) -> Result<Answer, Stop> {
        let account = own(account)?;
        let blob = BlobId::from_text(blob, &mut of_text(32)).map_err(|_| Refusal::UnknownPath)?;
        #[cfg(test)]
        let first_access = self.transfer_ticket(&accepted).map(|ticket| {
            let route = Route::Download {
                account: account.to_text(),
                blob: blob.to_text(),
            };
            (route, accepted, ticket)
        });
        let (opened, length) = oneshot::channel();
        let (sender, pieces) = mpsc::channel(WAITING);
        let (server, runtime) = (Arc::clone(self), Handle::current());
        let mut reading = JoinSet::new();
        reading.spawn_blocking(move || {
            let mut places = Some(Arc::new(places));
            let blob = download(&Own(account), &server.store, account, blob);
            #[cfg(test)]
            if let Some((route, accepted, ticket)) = first_access {
                server.complete_transfer(route, accepted, ticket);
            }
            let (mut left, mut bytes) = match blob {
                Ok(blob) => blob,
                Err(refusal) => {
                    drop(places);
                    opened.send(Err(refusal)).ok();
                    return;
                }
            };
            // Nothing is sent of an empty blob, and the next request finds the places free.
            if left == 0 {
                drop(places.take());
            }
            if opened.send(Ok(left)).is_err() {
                return;
            }
            while left > 0 {
                let Ok(room) = runtime.block_on(sender.reserve()) else {
                    return;
                };
                let mut piece =
                    vec![0; usize::try_from(left).map_or(PIECE, |left| left.min(PIECE))];
                // The other side misses the rest, and breaks the connection.
                if bytes.read_exact(&mut piece).is_err() {
                    return;
                }
                left = left.saturating_sub(u64::try_from(piece.len()).unwrap_or(left));
                // The last piece takes them along, whatever this thread still has to close.
                let holds = if left == 0 {
                    places.take()
                } else {
                    places.clone()
                };
                room.send(Bytes::from_owner(Held {
                    bytes: piece,
                    _holds: holds,
                }));
            }
        });
        let length = timeout(self.limits.work, length).await;
        let length = length.ok().and_then(Result::ok).ok_or(Stop::Closed)?;
        let length = length.map_err(Refusal::from)?;
        Ok(Answer::Blob(Pieces::new(
            length,
            pieces,
            self.limits.download,
        )))
    }
}
