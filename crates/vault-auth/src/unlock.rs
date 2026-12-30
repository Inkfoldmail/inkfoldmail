//! Step 6 of the start: the login secret (SCR-074, part 2). Only a test install has a way to get it, from standard
//! input, and only a build with the feature `test-install` contains it. **This is no format for a secret at rest.** What
//! unlocks it in a release is open (O-33). No secret is ever made here: with another one every password stops working.
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use std::fs::File;
#[cfg(feature = "test-install")]
use std::io::{ErrorKind, Read};

use inkfold_authsvc::opaque::ServerSetup;
use inkfold_config::TEST_MARKER;
use inkfold_obs::{error, warn};
#[cfg(feature = "test-install")]
use zeroize::Zeroizing;

/// Why there is no secret, in the order in which it is looked for. It does not say what was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locked {
    /// This build has no way to get it.
    #[cfg(not(feature = "test-install"))]
    NoWay,
    #[cfg(feature = "test-install")]
    OverBudget,
    /// The input ends inside an item, or cannot be read to its end.
    #[cfg(feature = "test-install")]
    Cut,
    #[cfg(feature = "test-install")]
    WrongCount,
    #[cfg(feature = "test-install")]
    KeyRefused,
}

impl Locked {
    /// The one line of this refusal. The process has to end after it.
    pub fn log(self) {
        match self {
            #[cfg(not(feature = "test-install"))]
            Self::NoWay => error!("refusing to start: no way to unlock the login secret"),
            #[cfg(feature = "test-install")]
            Self::OverBudget => {
                error!(
                    "refusing to start: too many keys on standard input, or one that is too long"
                );
            }
            #[cfg(feature = "test-install")]
            Self::Cut => error!("refusing to start: the keys on standard input are cut off"),
            #[cfg(feature = "test-install")]
            Self::WrongCount => {
                error!("refusing to start: not one key on standard input");
            }
            #[cfg(feature = "test-install")]
            Self::KeyRefused => {
                error!("refusing to start: the key on standard input is no login secret");
            }
        }
    }
}

/// The marker of a test install, as the message of a log line.
const MARKER: &str = match TEST_MARKER {
    Some(marker) => marker,
    None => "",
};

/// Logs the marker of a test install, and nothing in another build. It has to be the first line of the log (SCR-074,
/// part 2, rule 4).
pub fn log_marker() {
    if TEST_MARKER.is_some() {
        warn!(MARKER);
    }
}

/// Refuses, and does not read `input`.
#[cfg(not(feature = "test-install"))]
pub fn unlock(_input: File) -> Result<ServerSetup, Locked> {
    Err(Locked::NoWay)
}

/// Reads one item from `input`, to its end: the 128 bytes of [`ServerSetup::from_bytes`].
///
/// `input` is a copy of the descriptor of standard input, and never `std::io::stdin()`, which reads into a buffer of
/// its own that nobody wipes.
#[cfg(feature = "test-install")]
pub fn unlock(input: File) -> Result<ServerSetup, Locked> {
    let bytes = read(input, BUDGET)?;
    let [setup] = *items(&bytes, BUDGET)? else {
        return Err(Locked::WrongCount);
    };
    let setup = setup.try_into().map_err(|_| Locked::KeyRefused)?;
    ServerSetup::from_bytes(setup).map_err(|_| Locked::KeyRefused)
}

/// What the reader of the secret may take (INV-5).
#[cfg(feature = "test-install")]
#[derive(Clone, Copy)]
struct Budget {
    items: usize,
    item_bytes: usize,
}

/// SCR-074, part 2, rule 6.
#[cfg(feature = "test-install")]
const BUDGET: Budget = Budget {
    items: 16,
    item_bytes: 4096,
};

/// All of `input`, or one byte more than the budget has room for. The buffer has its full size from the start, so it
/// never moves and leaves no copy behind.
// shortcut: this and `items` are those of `edge-keyd`; a third reader is the time for a shared crate.
#[cfg(feature = "test-install")]
fn read(mut input: impl Read, budget: Budget) -> Result<Zeroizing<Vec<u8>>, Locked> {
    let most = budget.items * (size_of::<u32>() + budget.item_bytes);
    let mut bytes = Zeroizing::new(vec![0; most + 1]);
    let mut filled = 0;
    while filled < bytes.len() {
        match input.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(Locked::Cut),
        }
    }
    bytes.truncate(filled);
    Ok(bytes)
}

/// Each item is 4 bytes of length, big-endian, and then its bytes.
#[cfg(feature = "test-install")]
fn items(mut input: &[u8], budget: Budget) -> Result<Vec<&[u8]>, Locked> {
    let mut items = Vec::new();
    while !input.is_empty() {
        if items.len() == budget.items {
            return Err(Locked::OverBudget);
        }
        let (length, rest) = input.split_first_chunk().ok_or(Locked::Cut)?;
        let length = usize::try_from(u32::from_be_bytes(*length));
        let length = length.ok().filter(|length| *length <= budget.item_bytes);
        let length = length.ok_or(Locked::OverBudget)?;
        let (item, rest) = rest.split_at_checked(length).ok_or(Locked::Cut)?;
        items.push(item);
        input = rest;
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use std::io::{Write, pipe};
    use std::os::fd::OwnedFd;

    use super::*;

    /// The reading end of a pipe that holds `bytes` and then ends.
    fn input(bytes: &[u8]) -> File {
        let (reader, mut writer) = pipe().unwrap();
        // A pipe has room for all of it.
        assert!(bytes.len() < 32_768);
        writer.write_all(bytes).unwrap();
        File::from(OwnedFd::from(reader))
    }

    fn item(bytes: &[u8]) -> Vec<u8> {
        let length = u32::try_from(bytes.len()).unwrap().to_be_bytes();
        [&length[..], bytes].concat()
    }

    #[cfg(not(feature = "test-install"))]
    #[test]
    fn without_the_feature_a_good_secret_is_not_read() {
        use std::io::Read;

        let setup = ServerSetup::generate().unwrap();
        let bytes = item(setup.as_bytes());
        let mut file = input(&bytes);
        let taken = unlock(file.try_clone().unwrap());
        assert_eq!(taken.err(), Some(Locked::NoWay));
        let mut left = Vec::new();
        file.read_to_end(&mut left).unwrap();
        assert_eq!(left, bytes);
    }

    #[cfg(feature = "test-install")]
    #[test]
    fn a_test_install_takes_one_secret_of_128_bytes_and_nothing_else() {
        let setup = ServerSetup::generate().unwrap();
        let good = item(setup.as_bytes());
        // The worked example of SCR-074: `00000080`, then the 128 bytes.
        assert_eq!((good.len(), &good[..4]), (132, &[0, 0, 0, 0x80][..]));
        let taken = unlock(input(&good)).ok().unwrap();
        assert_eq!(taken.as_bytes(), setup.as_bytes());

        let refused = |bytes: &[u8]| unlock(input(bytes)).err();
        assert_eq!(refused(&[]), Some(Locked::WrongCount));
        assert_eq!(
            refused(&[&good[..], &good].concat()),
            Some(Locked::WrongCount)
        );
        assert_eq!(refused(&good[..131]), Some(Locked::Cut));
        assert_eq!(refused(&good[..3]), Some(Locked::Cut));
        assert_eq!(refused(&item(&[1; 127])), Some(Locked::KeyRefused));
        assert_eq!(refused(&item(&[1; 129])), Some(Locked::KeyRefused));
        assert_eq!(refused(&item(&[0xff; 128])), Some(Locked::KeyRefused));
        // An item as long as the budget allows is read, and then is no secret.
        assert_eq!(refused(&item(&[0; 4096])), Some(Locked::KeyRefused));
        assert_eq!(refused(&item(&[0; 4097])), Some(Locked::OverBudget));
        assert_eq!(refused(&item(&[]).repeat(17)), Some(Locked::OverBudget));
    }
}
