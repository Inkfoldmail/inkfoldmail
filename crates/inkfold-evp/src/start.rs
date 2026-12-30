//! How a link starts (SCR-055): the first frame of each direction, the version, and the times of a link. No I/O
//! and no clock.

use core::time::Duration;

use serde::{Deserialize, Serialize};

use crate::frame::{HELLO, TO_EDGE, TO_VAULT, Table, WELCOME, decode, split};
use crate::{Budget, FrameError, Hello, Welcome};

/// The version that this code speaks, on both sides. 0 is never a version.
pub const PROTO: u16 = 1;

// The times are starting values (SCR-055, decision 5; SCR-084, decision 6) and no settings: a wrong pair would break the
// link.
// Whoever needs one gets it as an argument.

/// The start of a link, up to the last byte of `Hello` or `Welcome`.
pub const HANDSHAKE: Duration = Duration::from_secs(30);
/// `S` of SCR-084, decision 6: the limit of `edge-spool` for the whole exchange with `edge-keyd`, from before the first
/// byte of the request to the last byte of the answer. It is above the daemon's three times together.
pub const SIGN_LINK_WAIT: Duration = Duration::from_secs(5);
/// `R` there: `edge-keyd` reads a request, from its first byte to its last. For all its callers.
pub const KEYD_READ: Duration = Duration::from_secs(1);
/// `W` there: `edge-keyd` writes an answer, from the start to the end. For all its callers.
pub const KEYD_WRITE: Duration = Duration::from_secs(1);
/// How often the edge sends a `Ping`.
pub const PING_EVERY: Duration = Duration::from_secs(30);
/// How long a link may be silent, or stuck.
pub const SILENT: Duration = Duration::from_secs(120);
/// A frame, from its first byte to its last; also the time between two frames of an unfinished record.
pub const FRAME: Duration = Duration::from_secs(60);

/// What has arrived of a first frame. No `Debug`, as the frames.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum First<T> {
    /// Read exactly this many bytes more, and ask again with all of them.
    More(usize),
    Frame(T),
}

impl Hello {
    /// Reads the first frame at the vault. `input` is all that the connection has given so far. Who reads only
    /// what [`First::More`] asks for never holds a byte of the next frame. Do not ask again after a frame or an
    /// error. `budget` pays as in [`crate::EdgeToVault::read`]; 8 bytes cover any first frame.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there: at five bytes at the latest, unless
    /// only the body shows it.
    pub fn read_first(input: &[u8], budget: &mut Budget) -> Result<First<Self>, FrameError> {
        read_first(input, &TO_VAULT, HELLO, budget)
    }
}

impl Welcome {
    /// Reads the first frame at the edge, as [`Hello::read_first`] does at the vault.
    ///
    /// # Errors
    ///
    /// Those of [`Hello::read_first`].
    pub fn read_first(input: &[u8], budget: &mut Budget) -> Result<First<Self>, FrameError> {
        read_first(input, &TO_EDGE, WELCOME, budget)
    }
}

fn read_first<'a, T: Deserialize<'a> + Serialize>(
    input: &'a [u8],
    table: &Table,
    awaited: u8,
    budget: &mut Budget,
) -> Result<First<T>, FrameError> {
    if let Some((_, body)) = split(input, table, Some(awaited), budget)? {
        return decode(body).map(First::Frame);
    }
    let more = match input.split_first_chunk() {
        None => 4 - input.len(),
        Some((_, [])) => 1,
        // `split` has checked `len`, which counts the type byte too.
        Some((len, rest)) => {
            let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| FrameError::Length)?;
            len.saturating_sub(rest.len())
        }
    };
    Ok(First::More(more))
}

/// What the vault answers to a `Hello`. The link is up if, and only if, this is the number that the edge offered.
///
/// `newest` is a constant of the vault, at least 1, and never comes from the wire. The vault speaks it and the
/// version before it.
#[must_use]
pub const fn welcome_for(newest: u16, offered: u16) -> Welcome {
    let one_before = offered != 0 && offered == newest.saturating_sub(1);
    Welcome {
        proto: if one_before { offered } else { newest },
    }
}
