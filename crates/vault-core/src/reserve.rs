//! The reserve file of `/data` (card T20d1b, deliverable 4): room that is given up when the disk is full, so that a sweep
//! and a start can work again. It deletes `reserve` and `reserve.new` and nothing else, each by its own name, and its
//! callers hold the lock of `/data` (step 7b). This file is also the only one that names the source of random bytes
//! (SCR-110).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use crate::start::step;

/// The length of the reserve, and the free room under which it may be given up.
pub const LEN: u64 = 16 * 1024 * 1024;
const RESERVE: &str = "reserve";
/// The name while it is written.
const NEW: &str = "reserve.new";
/// Written piece by piece, never as one buffer of its length (B1.3).
const PIECE: usize = 64 * 1024;

/// Fills all of a buffer with random bytes, or says that it did not.
pub type Fill = fn(&mut [u8]) -> bool;

/// The kernel's `getrandom` (SCR-110). No key, nonce or token may come from here (decision 6).
#[cfg(target_os = "linux")]
pub fn random(buffer: &mut [u8]) -> bool {
    use rustix::rand::{GetRandomFlags, getrandom};
    fill(buffer, |piece| {
        getrandom(piece, GetRandomFlags::empty()).ok()
    })
}

/// No vault runs on another system, so there are no bytes there.
#[cfg(not(target_os = "linux"))]
pub fn random(_: &mut [u8]) -> bool {
    false
}

/// At most 256 bytes a call. An error or a count that is short is "none", and nothing is tried again (SCR-110, 4).
#[cfg(any(test, target_os = "linux"))]
fn fill(buffer: &mut [u8], mut source: impl FnMut(&mut [u8]) -> Option<usize>) -> bool {
    buffer
        .chunks_mut(256)
        .all(|piece| source(piece) == Some(piece.len()))
}

#[derive(Debug, PartialEq, Eq)]
enum Found {
    Nothing,
    /// A plain file of this length.
    Plain(u64),
    /// Anything else, and what cannot be looked at.
    Other,
}

/// Follows no link.
fn found(path: &Path) -> Found {
    match fs::symlink_metadata(path) {
        Ok(found) if found.is_file() => Found::Plain(found.len()),
        Err(error) if error.kind() == ErrorKind::NotFound => Found::Nothing,
        _ => Found::Other,
    }
}

/// Whether one of the two names is taken by something that is no plain file. Then nothing is deleted or written.
pub fn not_plain(data: &Path) -> bool {
    [RESERVE, NEW]
        .iter()
        .any(|name| found(&data.join(name)) == Found::Other)
}

/// The bytes that are free for this user (`f_bavail`, not `f_bfree`, which counts those kept for root).
pub fn free(data: &Path) -> Option<u64> {
    let disk = rustix::fs::statvfs(data).ok()?;
    Some(disk.f_bavail.saturating_mul(disk.f_frsize))
}

/// What is not known is not a full disk.
pub fn short_of_room(free: Option<u64>) -> bool {
    free.is_some_and(|free| free < LEN)
}

fn sync(directory: &Path) -> std::io::Result<()> {
    File::open(directory)?.sync_all()
}

/// Gives the reserve up, and says whether it did.
pub fn delete(data: &Path) -> bool {
    let path = data.join(RESERVE);
    if not_plain(data) || found(&path) == Found::Nothing {
        return false;
    }
    step("reserve-delete");
    if fs::remove_file(path).is_err() {
        return false;
    }
    step("reserve-deleted");
    // The room is free whether or not this works.
    sync(data).ok();
    true
}

/// Writes the reserve if it is missing or has another length. `false`: there is none, or it is not as it should be.
pub fn keep(data: &Path, random: Fill) -> bool {
    if not_plain(data) {
        return false;
    }
    if found(&data.join(RESERVE)) == Found::Plain(LEN) {
        return true;
    }
    let written = write(data, random).is_ok();
    if !written && matches!(found(&data.join(NEW)), Found::Plain(_)) {
        fs::remove_file(data.join(NEW)).ok();
    }
    written
}

/// Under another name, then renamed: so no link is followed and no file is cut short.
fn write(data: &Path, random: Fill) -> std::io::Result<()> {
    let new = data.join(NEW);
    match fs::remove_file(&new) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    step("reserve-new");
    let mut file = OpenOptions::new().write(true).create_new(true).open(&new)?;
    let mut piece = vec![0; PIECE];
    let mut left = LEN;
    while left > 0 {
        let length = usize::try_from(left).map_or(PIECE, |left| left.min(PIECE));
        let piece = &mut piece[..length];
        if !random(piece) {
            return Err(std::io::Error::other("no random bytes"));
        }
        file.write_all(piece)?;
        left -= length as u64;
        step("reserve-piece");
    }
    step("reserve-written");
    file.sync_all()?;
    step("reserve-synced");
    fs::rename(&new, data.join(RESERVE))?;
    step("reserve-renamed");
    sync(data)
}

#[cfg(test)]
mod tests;
