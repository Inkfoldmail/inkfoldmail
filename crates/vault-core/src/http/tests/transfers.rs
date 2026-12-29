//! Uploads and downloads (card T20c3; SCR-060, decisions 3 and 8, and its tests 9 to 11).

use super::fakes::{NONCE, World};
use super::*;

/// The blob of [`World::default`].
pub const DOWNLOAD: &str = "/jmap/download/a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1/b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1/application%2Foctet-stream/blob";

/// The answer to an upload of so many bytes.
pub fn stored(size: usize) -> Reply {
    let body = format!(
        r#"{{"accountId":"a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1","blobId":"c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3","type":"application/octet-stream","size":{size}}}"#
    );
    let fields = [("content-type", "application/json"), ("dpop-nonce", NONCE)];
    Reply::ours("200 OK", &fields, &body)
}

fn a_blob(bytes: &str) -> Reply {
    let fields = [
        ("content-type", "application/octet-stream"),
        ("content-disposition", r#"attachment; filename="blob""#),
        ("dpop-nonce", NONCE),
    ];
    Reply::ours("200 OK", &fields, bytes)
}

/// The answer to [`DOWNLOAD`].
pub fn blob() -> Reply {
    a_blob("blob")
}
