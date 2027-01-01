//! The caller's half of SCR-059, S6, towards `edge-spool`.

use std::io;
use std::path::Path;

use tokio::net::UnixStream;

#[cfg(test)]
mod tests;

/// The UID of `edge-spool` on the edge.
pub const EDGE_SPOOL: u32 = 47_105;

/// Connects, and asks for the UID of the other side before a byte goes either way.
///
/// # Errors
///
/// The error of the connect; `PermissionDenied` for another UID than `daemon`, and then the stream is closed.
pub async fn connect(socket: &Path, daemon: u32) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(socket).await?;
    if stream.peer_cred()?.uid() != daemon {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "another user at the socket of edge-spool",
        ));
    }
    Ok(stream)
}
