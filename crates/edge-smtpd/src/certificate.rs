//! The certificate file of port 25 (card T12c2b; SCR-111). It is read once, at start, and checked on the opened file.
//! Neither the dates, nor the names, nor the match with the daemon's key are checked here.

use std::io::{ErrorKind, Read};
use std::path::Path;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::server::ParsedCertificate;
use zeroize::Zeroizing;

/// SCR-111, sentence 1. No setting moves it.
pub const PATH: &str = "/var/lib/inkfoldmail/certificate/smtp.pem";

const MAX_BYTES: usize = 65_536;
const MAX_BLOCKS: usize = 5;

const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const END: &[u8] = b"-----END CERTIFICATE-----";

/// Why the file is refused. No variant holds a path or anything of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    NoFile,
    NotRegular,
    NotRoots,
    Writable,
    Unreadable,
    TooLong,
    NoCertificate,
    TooMany,
    OtherBlock,
    NoDecode,
    NotCertificate,
}

impl Refused {
    /// The line to end with.
    pub const fn line(self) -> &'static str {
        match self {
            Self::NoFile => "the certificate of port 25: no file",
            Self::NotRegular => "the certificate of port 25: not a regular file",
            Self::NotRoots => "the certificate of port 25: not root's",
            Self::Writable => "the certificate of port 25: writable by group or others",
            Self::Unreadable => "the certificate of port 25: cannot be read",
            Self::TooLong => "the certificate of port 25: too long",
            Self::NoCertificate => "the certificate of port 25: no certificate",
            Self::TooMany => "the certificate of port 25: more than 5",
            Self::OtherBlock => "the certificate of port 25: another block or text",
            Self::NoDecode => "the certificate of port 25: a block that does not decode",
            Self::NotCertificate => {
                "the certificate of port 25: the first block is not a certificate"
            }
        }
    }
}

/// What the file may hold. It only shrinks.
struct Budget {
    bytes: usize,
    blocks: usize,
}

impl Budget {
    const fn new() -> Self {
        Self {
            bytes: MAX_BYTES,
            blocks: MAX_BLOCKS,
        }
    }

    /// False, and nothing is charged, if this is more than is left.
    fn charge_bytes(&mut self, count: usize) -> bool {
        let left = self.bytes.checked_sub(count);
        self.bytes = left.unwrap_or(self.bytes);
        left.is_some()
    }

    fn charge_block(&mut self) -> bool {
        let left = self.blocks.checked_sub(1);
        self.blocks = left.unwrap_or(self.blocks);
        left.is_some()
    }
}

/// The chain in the file at `path`, the leaf first.
///
/// # Errors
///
/// The first of the checks of the card's table that the file does not pass.
#[cfg(target_os = "linux")]
pub fn read(path: &Path) -> Result<Vec<CertificateDer<'static>>, Refused> {
    use std::fs::File;
    use std::os::unix::fs::OpenOptionsExt;

    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            _ if error.kind() == ErrorKind::NotFound => Refused::NoFile,
            Some(libc::ELOOP) => Refused::NotRegular,
            _ => Refused::Unreadable,
        })?;
    opened(file)
}

/// Everything after the open. It has no name of a file, so no check can take one.
#[cfg(target_os = "linux")]
fn opened(file: std::fs::File) -> Result<Vec<CertificateDer<'static>>, Refused> {
    use std::os::unix::fs::MetadataExt;

    let metadata = file.metadata().map_err(|_| Refused::Unreadable)?;
    look(metadata.is_file(), metadata.uid(), metadata.mode())?;
    chain(&bounded(file)?)
}

/// Only Linux has the open that this needs.
#[cfg(not(target_os = "linux"))]
pub fn read(_: &Path) -> Result<Vec<CertificateDer<'static>>, Refused> {
    Err(Refused::Unreadable)
}

/// What the opened file must be (SCR-111, sentence 3).
fn look(is_file: bool, uid: u32, mode: u32) -> Result<(), Refused> {
    if !is_file {
        Err(Refused::NotRegular)
    } else if uid != 0 {
        Err(Refused::NotRoots)
    } else if mode & 0o022 != 0 {
        Err(Refused::Writable)
    } else {
        Ok(())
    }
}

/// At most one byte more than the budget, so that a longer file is seen and never held. The buffer does not grow, and is
/// wiped when it is dropped.
fn bounded(mut file: impl Read) -> Result<Zeroizing<Vec<u8>>, Refused> {
    let mut bytes = Zeroizing::new(vec![0; MAX_BYTES + 1]);
    let mut length = 0;
    while length < bytes.len() {
        match file.read(&mut bytes[length..]) {
            Ok(0) => break,
            Ok(count) => length += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(Refused::Unreadable),
        }
    }
    bytes.truncate(length);
    Ok(bytes)
}

/// The blocks of `text`, each as it stands there. Every `BEGIN` line is looked at here, and nothing is decoded before
/// the whole text has passed. Of two faults, the one that is higher in the card's table is given.
fn blocks<'a>(text: &'a [u8], budget: &mut Budget) -> Result<Vec<&'a [u8]>, Refused> {
    if !budget.charge_bytes(text.len()) {
        return Err(Refused::TooLong);
    }
    let mut blocks = Vec::new();
    // Where the open block began.
    let mut open = None;
    let (mut torn, mut too_many) = (false, false);
    let mut at = 0;
    for whole in text.split_inclusive(|byte| *byte == b'\n') {
        let start = at;
        at += whole.len();
        // A line ends at LF or CR LF. A CR anywhere else is part of the line, and no line that is taken has one.
        let line = match whole.strip_suffix(b"\n") {
            Some(line) => line.strip_suffix(b"\r").unwrap_or(line),
            None => whole,
        };
        if line.starts_with(b"-----BEGIN") && line != BEGIN {
            return Err(Refused::OtherBlock);
        }
        match open {
            None if line == BEGIN => {
                open = Some(start);
                too_many |= !budget.charge_block();
            }
            None if line.is_empty() => {}
            None => return Err(Refused::OtherBlock),
            Some(begun) if line == END => {
                blocks.push(&text[begun..at]);
                open = None;
            }
            Some(_) => torn |= line.starts_with(b"-----") || line.contains(&b'\r'),
        }
    }
    if torn || open.is_some() {
        Err(Refused::NoDecode)
    } else if too_many {
        Err(Refused::TooMany)
    } else if blocks.is_empty() {
        Err(Refused::NoCertificate)
    } else {
        Ok(blocks)
    }
}

/// The chain that `text` holds, in its order.
fn chain(text: &[u8]) -> Result<Vec<CertificateDer<'static>>, Refused> {
    let chain = blocks(text, &mut Budget::new())?
        .into_iter()
        .map(|block| CertificateDer::from_pem_slice(block).map_err(|_| Refused::NoDecode))
        .collect::<Result<Vec<_>, _>>()?;
    // A certificate entry has at least one byte. An empty first block is refused by the parse below.
    if chain.iter().skip(1).any(|block| block.is_empty()) {
        return Err(Refused::NoDecode);
    }
    let leaf = chain.first().ok_or(Refused::NoCertificate)?;
    ParsedCertificate::try_from(leaf).map_err(|_| Refused::NotCertificate)?;
    Ok(chain)
}

#[cfg(test)]
mod tests;
