//! Step 6 of the start: the link's private key (SCR-074, part 2). Only a test install has a way to get it, from standard
//! input, and only a build with the feature `test-install` contains it. **This is no format for keys at rest.** The key
//! is checked and dropped: card T20d2 has the link that uses it.
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use std::fs::File;
#[cfg(feature = "test-install")]
use std::io::{ErrorKind, Read};

use inkfold_config::{Link, TEST_MARKER};
use inkfold_obs::{error, warn};
#[cfg(feature = "test-install")]
use rustls::SignatureAlgorithm;
#[cfg(feature = "test-install")]
use rustls::crypto::aws_lc_rs::default_provider;
#[cfg(feature = "test-install")]
use rustls::pki_types::PrivatePkcs8KeyDer;
#[cfg(feature = "test-install")]
use rustls::sign::CertifiedKey;
#[cfg(feature = "test-install")]
use zeroize::Zeroizing;

/// Why there are no keys, in the order of SCR-074, part 2, rule 7. It does not say what was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locked {
    /// This build has no way to get a key.
    #[cfg(not(feature = "test-install"))]
    NoWay,
    /// Too many items, or one that is too long.
    #[cfg(feature = "test-install")]
    OverBudget,
    /// The input ends inside an item, or cannot be read to its end.
    #[cfg(feature = "test-install")]
    Cut,
    #[cfg(feature = "test-install")]
    WrongCount,
    #[cfg(feature = "test-install")]
    KeyRefused,
    #[cfg(feature = "test-install")]
    OtherLinkKey,
}

impl Locked {
    /// The one line of this refusal. The process has to end after it.
    pub fn log(self) {
        match self {
            #[cfg(not(feature = "test-install"))]
            Self::NoWay => {
                error!("refusing to start: this version has no way to unlock its keys");
            }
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
                error!(
                    "refusing to start: not as many keys on standard input as the configuration needs"
                );
            }
            #[cfg(feature = "test-install")]
            Self::KeyRefused => {
                error!(
                    "refusing to start: a key on standard input is not of the kind for its place"
                );
            }
            #[cfg(feature = "test-install")]
            Self::OtherLinkKey => {
                error!(
                    "refusing to start: the key of the link is not that of the configured certificate"
                );
            }
        }
    }
}

/// The marker of a test install, as the message of a log line.
const MARKER: &str = match TEST_MARKER {
    Some(marker) => marker,
    None => "",
};

/// Logs the marker of a test install, and nothing in another build. It has to be the first line of the log.
pub fn log_marker() {
    if TEST_MARKER.is_some() {
        warn!(MARKER);
    }
}

/// Refuses, and does not read `input`.
#[cfg(not(feature = "test-install"))]
pub fn unlock(_input: File, _link: &Link) -> Result<(), Locked> {
    Err(Locked::NoWay)
}

/// Reads the one item from `input` to its end: the link's key, PKCS#8.
///
/// `input` is a copy of the descriptor of standard input, and never `std::io::stdin()`, which reads into a buffer of
/// its own that nobody wipes.
#[cfg(feature = "test-install")]
pub fn unlock(input: File, link: &Link) -> Result<(), Locked> {
    let bytes = read(input, BUDGET)?;
    let items = items(&bytes, BUDGET)?;
    let [key] = &*items else {
        return Err(Locked::WrongCount);
    };
    // The copy goes to the library, which wipes it.
    let key = default_provider()
        .key_provider
        .load_private_key(PrivatePkcs8KeyDer::from(key.to_vec()).into())
        .map_err(|_| Locked::KeyRefused)?;
    // Ed25519 (SCR-084, decision 2).
    if key.algorithm() != SignatureAlgorithm::ED25519 {
        return Err(Locked::KeyRefused);
    }
    let certificate = vec![link.vault_certificate.clone().into()];
    // An answer that says "unknown" is a refusal too.
    CertifiedKey::new(certificate, key)
        .keys_match()
        .map_err(|_| Locked::OtherLinkKey)
}

/// What the reader of the keys may take (INV-5).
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
