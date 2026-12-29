//! The bytes of a spool file (SCR-044), over any reader:
//! `"VSP1" | u16 hdr_len | hdr | pkesk | envelope | seipd | previews | edge_sig | blake3` (SCR-056).

use std::fmt;
use std::io::{self, ErrorKind, Read};

use blake3::Hasher;

use crate::{Budget, Error, Name};

const MAGIC: [u8; 4] = *b"VSP1";
const VER: u8 = 1;
/// The magic and `hdr_len`.
const PREFIX: usize = 4 + 2;
/// The header without `routing`.
const FIXED: usize = 1 + 16 + 16 + 4 + 4 * 4;
const SIG: usize = 64;
const TRAILER: usize = blake3::OUT_LEN;
/// The most bytes in the four parts of a record (SCR-044, 72 MiB). It binds the writer only: a reader with it
/// could strand stored mail if the number is ever lowered.
const MAX_PARTS: u64 = 75_497_472;
/// The most bytes in `pkesk` and `envelope` together (SCR-054, decision 3): the vault holds both in memory, and
/// takes no record above it. It binds the writer only, as [`MAX_PARTS`].
const MAX_PKESK_AND_ENVELOPE: u64 = 1_048_576;
/// The longest `routing`. It binds the writer only, as [`MAX_PARTS`]: the link takes no longer one.
const MAX_ROUTING: usize = 65_418;
/// The most bytes of the parts that a check holds.
const PIECE: usize = 64 * 1024;

/// What stands before the parts of a record. The spool does not look inside `routing`.
#[derive(Clone, PartialEq, Eq)]
pub struct VspHeader {
    pub delivery_id: [u8; 16],
    /// The bytes of the account's UUID, in the order in which its text form shows them.
    pub account: [u8; 16],
    pub routing: Vec<u8>,
    pub seal_epoch: u32,
    /// The lengths of `pkesk`, `envelope`, `seipd` and `previews`, in file order.
    pub lens: [u32; 4],
}

impl VspHeader {
    #[must_use]
    pub fn name(&self) -> Name {
        Name::of(self.delivery_id, self.account)
    }

    pub(crate) fn parts_len(&self) -> u64 {
        self.lens.into_iter().map(u64::from).sum()
    }

    /// Everything before the parts. Not for callers: public for the fuzz target.
    ///
    /// # Errors
    ///
    /// [`Error::BadRecord`] if `routing` is longer than 65,418 bytes, if `pkesk` and `envelope` together are above
    /// 1,048,576, or if the four parts are above 75,497,472.
    #[doc(hidden)]
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let hdr_len = FIXED + self.routing.len();
        let prefix = u16::try_from(hdr_len).map_err(|_| Error::BadRecord)?;
        let [pkesk, envelope, ..] = self.lens.map(u64::from);
        if self.routing.len() > MAX_ROUTING
            || pkesk + envelope > MAX_PKESK_AND_ENVELOPE
            || self.parts_len() > MAX_PARTS
        {
            return Err(Error::BadRecord);
        }
        let mut bytes = Vec::with_capacity(PREFIX + hdr_len);
        bytes.extend(MAGIC);
        bytes.extend(prefix.to_be_bytes());
        bytes.push(VER);
        bytes.extend(self.delivery_id);
        bytes.extend(self.account);
        bytes.extend(&self.routing);
        bytes.extend(self.seal_epoch.to_be_bytes());
        bytes.extend(self.lens.into_iter().flat_map(u32::to_be_bytes));
        Ok(bytes)
    }
}

/// Without a field: it holds an account id, and a `Debug` ends up in logs.
impl fmt::Debug for VspHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VspHeader(..)")
    }
}

/// A file that passed [`check`]. Not for callers: public for the fuzz target.
#[doc(hidden)]
pub struct Checked {
    header: VspHeader,
    edge_sig: [u8; SIG],
    /// The hash after the header, so that the sending read hashes the header that was checked.
    hash: Hasher,
    trailer: [u8; TRAILER],
}

/// Reads a whole file of `len` bytes in the order of SCR-044, decision 5, and stops at the first refusal.
/// Not for callers: public for the fuzz target.
///
/// # Errors
///
/// See [`crate::Taken::check`].
#[doc(hidden)]
pub fn check(
    file: impl Read,
    len: u64,
    name: &Name,
    budget: &mut Budget,
) -> Result<Checked, Error> {
    let mut file = Hashing {
        file,
        hash: Hasher::new(),
    };
    if len < (PREFIX + 1) as u64 {
        return Err(Error::Damaged);
    }
    let [m0, m1, m2, m3, l0, l1, ver] = file.array()?;
    if [m0, m1, m2, m3] != MAGIC {
        return Err(Error::Damaged);
    }
    if ver != VER {
        return Err(Error::UnknownVersion);
    }
    let hdr_len = usize::from(u16::from_be_bytes([l0, l1]));
    let routing_len = hdr_len.checked_sub(FIXED).ok_or(Error::Damaged)?;
    let around_parts = (PREFIX + hdr_len + SIG + TRAILER) as u64;
    if len < around_parts {
        return Err(Error::Damaged);
    }
    budget.charge(hdr_len)?;
    let delivery_id = file.array()?;
    let account = file.array()?;
    let mut routing = vec![0; routing_len];
    file.fill(&mut routing)?;
    let header = VspHeader {
        delivery_id,
        account,
        routing,
        seal_epoch: file.u32()?,
        lens: [file.u32()?, file.u32()?, file.u32()?, file.u32()?],
    };
    let mut left = header.parts_len();
    // Four `u32` and a `u16` cannot overflow a `u64`.
    if header.name() != *name || len != around_parts + left {
        return Err(Error::Damaged);
    }
    let hash = file.hash.clone();
    let mut piece = vec![0; at_most(left, PIECE)];
    while left > 0 {
        let piece = &mut piece[..at_most(left, PIECE)];
        budget.charge(piece.len())?;
        file.fill(piece)?;
        left -= piece.len() as u64;
    }
    let edge_sig = file.array()?;
    let computed = file.hash.finalize();
    let trailer = file.array()?;
    if trailer != *computed.as_bytes() {
        return Err(Error::Damaged);
    }
    Ok(Checked {
        header,
        edge_sig,
        hash,
        trailer,
    })
}

impl Checked {
    #[must_use]
    pub fn header(&self) -> &VspHeader {
        &self.header
    }

    #[must_use]
    pub fn edge_sig(&self) -> &[u8; SIG] {
        &self.edge_sig
    }

    /// The parts, from the same file opened again. The bytes before them are passed over unseen: the store
    /// has no seek.
    ///
    /// # Errors
    ///
    /// Input or output failed.
    pub fn parts<'a>(&self, mut file: Box<dyn Read + Send + 'a>) -> Result<Parts<'a>, Error> {
        let before = (PREFIX + FIXED + self.header.routing.len()) as u64;
        // A file that ends in here has no parts either, and the first read says so.
        io::copy(&mut file.by_ref().take(before), &mut io::sink())?;
        Ok(Parts {
            file,
            hash: self.hash.clone(),
            edge_sig: self.edge_sig,
            trailer: self.trailer,
            left: self.header.parts_len(),
            damaged: false,
        })
    }
}

/// The bytes of the four parts of a record, in file order, for sending. They are hashed again as they pass,
/// and the last piece comes out only if the hash is the trailer that was checked.
pub struct Parts<'a> {
    file: Box<dyn Read + Send + 'a>,
    hash: Hasher,
    edge_sig: [u8; SIG],
    trailer: [u8; TRAILER],
    left: u64,
    damaged: bool,
}

impl Parts<'_> {
    /// Reads the next piece into `buffer` and returns its length: 0 at the end, or for an empty buffer.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] if the parts are no longer those that were checked, and again at every later read:
    /// what was handed out must not be finished. The last piece then stays back, and `buffer` holds nothing
    /// of it. Any other error is as in [`crate::Taken::check`].
    pub fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        if self.damaged {
            return Err(Error::Damaged);
        }
        let most = at_most(self.left, buffer.len());
        let buffer = &mut buffer[..most];
        if buffer.is_empty() {
            return Ok(0);
        }
        let read = read_some(&mut self.file, buffer)?;
        self.hash.update(&buffer[..read]);
        self.left -= read as u64;
        if self.left == 0 {
            self.hash.update(&self.edge_sig);
        }
        let ended_early = read == 0;
        if ended_early || self.left == 0 && *self.hash.finalize().as_bytes() != self.trailer {
            self.damaged = true;
            buffer.fill(0);
            return Err(Error::Damaged);
        }
        Ok(read)
    }
}

/// A file whose bytes are hashed as they are read.
struct Hashing<R> {
    file: R,
    hash: Hasher,
}

impl<R: Read> Hashing<R> {
    /// Fills the whole buffer. A file that ends before that is damaged, since its length was known.
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), Error> {
        let mut done = 0;
        while done < buffer.len() {
            match read_some(&mut self.file, &mut buffer[done..])? {
                0 => return Err(Error::Damaged),
                read => done += read,
            }
        }
        self.hash.update(buffer);
        Ok(())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut bytes = [0; N];
        self.fill(&mut bytes)?;
        Ok(bytes)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }
}

/// One read, tried again when a signal interrupts it.
pub(crate) fn read_some(file: &mut impl Read, buffer: &mut [u8]) -> Result<usize, Error> {
    loop {
        match file.read(buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            read => return Ok(read?),
        }
    }
}

pub(crate) fn at_most(left: u64, most: usize) -> usize {
    usize::try_from(left).map_or(most, |left| left.min(most))
}
