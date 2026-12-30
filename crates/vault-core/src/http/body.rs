//! A whole body in memory, with its hash (SCR-060, decision 3, row 13).

use std::future::poll_fn;
use std::pin::Pin;
use std::time::Duration;

use hyper::body::{Body, Bytes, Incoming};
use sha2::{Digest, Sha256};
use tokio::time::{Instant, timeout_at};

pub struct Gathered {
    pub bytes: Vec<u8>,
    pub sha256: [u8; 32],
}

/// Why there is no whole body.
pub enum Failure {
    /// More than was allowed.
    TooLong,
    /// Broken, too slow, or not as long as declared.
    Gone,
}

/// Reads a body of at most `most` bytes. Its first poll sends `100 Continue`.
///
/// `piece` is the longest wait for the next bytes, the first ones included, and `whole` the time from the first bytes
/// to the last.
pub async fn gather(
    mut body: Incoming,
    most: usize,
    piece: Duration,
    whole: Duration,
) -> Result<Gathered, Failure> {
    // All at once: a vector that grows is there twice while it moves.
    let mut bytes = Vec::with_capacity(most);
    let mut hash = Sha256::new();
    let mut end = None;
    loop {
        let until = Instant::now() + piece;
        let until = end.map_or(until, |end| until.min(end));
        let Some(data) = next(&mut body, until).await? else {
            break;
        };
        end.get_or_insert_with(|| Instant::now() + whole);
        if data.len() > most - bytes.len() {
            return Err(Failure::TooLong);
        }
        hash.update(&data);
        bytes.extend_from_slice(&data);
    }
    Ok(Gathered {
        bytes,
        sha256: hash.finalize().into(),
    })
}

/// The next bytes of a body, or `None` at its end. Trailers are dropped. The first call for a body sends
/// `100 Continue`.
///
/// # Errors
/// [`Failure::Gone`].
pub async fn next(body: &mut Incoming, until: Instant) -> Result<Option<Bytes>, Failure> {
    loop {
        let frame = timeout_at(until, poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx))).await;
        match frame {
            Ok(None) => return Ok(None),
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    return Ok(Some(data));
                }
            }
            Ok(Some(Err(_))) | Err(_) => return Err(Failure::Gone),
        }
    }
}
