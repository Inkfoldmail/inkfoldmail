//! Step 6 of the start: the link's private key, the clients' key, and the seed of the Directory key (SCR-074, part 2; SCR-122). Only a test
//! install has a way to get them, from standard input, and only a build with the feature `test-install` contains it.
//! **This is no format for keys at rest.** The keys are checked and handed to the link (card T20d2) and to the Directory (card T17d2).
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use std::fs::File;
#[cfg(feature = "test-install")]
use std::io::{ErrorKind, Read};

#[cfg(feature = "test-install")]
use inkfold_config::{Error, Verified};
use inkfold_config::{Link, TEST_MARKER};
use inkfold_obs::{error, warn};
use inkfold_signed::ed25519::SigningKey;

use crate::edge_link::Key;
#[cfg(feature = "test-install")]
use rustls::crypto::aws_lc_rs::sign::any_eddsa_type;
#[cfg(feature = "test-install")]
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
#[cfg(feature = "test-install")]
use rustls::sign::CertifiedKey;
#[cfg(feature = "test-install")]
use zeroize::Zeroizing;

#[cfg(feature = "test-install")]
use crate::http::tls::p256;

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
    #[cfg(feature = "test-install")]
    OtherClientKey,
    #[cfg(feature = "test-install")]
    OtherDirectoryKey,
    #[cfg(feature = "test-install")]
    DirectoryKeyIsLinkKey,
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
            #[cfg(feature = "test-install")]
            Self::OtherClientKey => {
                error!(
                    "refusing to start: the key for clients is not that of the configured certificate"
                );
            }
            #[cfg(feature = "test-install")]
            Self::OtherDirectoryKey => {
                error!(
                    "refusing to start: the key of the Directory is not vault.directory_key of the configuration"
                );
            }
            #[cfg(feature = "test-install")]
            Self::DirectoryKeyIsLinkKey => {
                error!("refusing to start: the key of the Directory is the key of the link");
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
pub fn unlock(
    _input: File,
    _link: &Link,
    _directory_key: &[u8; 32],
) -> Result<(Key, SigningKey), Locked> {
    Err(Locked::NoWay)
}

/// The certificate of the listener for clients, for step 2 of the start in a test install: without the table `client`
/// or the field there is no start (SCR-112, decision 2).
///
/// # Errors
/// [`Error::Value`], as for any field that is missing.
#[cfg(feature = "test-install")]
pub fn client_certificate(config: &Verified) -> Result<Vec<u8>, Error> {
    config.client()?.certificate.clone().ok_or(Error::Value)
}

/// The three keys of a test install start.
#[cfg(feature = "test-install")]
pub struct Keys {
    /// Checked against the configured certificate, for the link.
    pub link: Key,
    /// For [`config`](crate::http::tls::config), in PKCS #8, wiped when it is dropped.
    pub client: Zeroizing<Vec<u8>>,
    /// The checked key for issuing the Directory.
    pub directory: SigningKey,
}

/// Step 6 (SCR-112, decision 1): exactly three items from `input` to its end: the link's key, the ECDSA P-256
/// key for clients, and the Directory seed (SCR-122). Check their kinds before matching any of them.
///
/// `input` is a copy of the descriptor of standard input, and never `std::io::stdin()`, which reads into a buffer of
/// its own that nobody wipes.
///
/// # Errors
/// As [`Locked`] says.
#[cfg(feature = "test-install")]
pub fn unlock_both(
    input: File,
    link: &Link,
    certificate: &[u8],
    directory_key: &[u8; 32],
) -> Result<Keys, Locked> {
    let bytes = read(input, BUDGET)?;
    let items = items(&bytes, BUDGET)?;
    let [link_key, client_item, seed] = &*items else {
        return Err(Locked::WrongCount);
    };
    let link_key =
        any_eddsa_type(&PrivatePkcs8KeyDer::from(*link_key)).map_err(|_| Locked::KeyRefused)?;
    // The copy has its final size and goes to the library.
    let copy = || PrivateKeyDer::from(PrivatePkcs8KeyDer::from(client_item.to_vec()));
    let client = p256(copy()).ok_or(Locked::KeyRefused)?;
    let seed: &[u8; 32] = (*seed).try_into().map_err(|_| Locked::KeyRefused)?;
    let directory = SigningKey::from_seed(seed);
    let certified = vec![link.vault_certificate.clone().into()];
    // An answer that says "unknown" is a refusal too.
    let link_key = CertifiedKey::new(certified, link_key);
    link_key.keys_match().map_err(|_| Locked::OtherLinkKey)?;
    CertifiedKey::new(vec![certificate.to_vec().into()], client)
        .keys_match()
        .map_err(|_| Locked::OtherClientKey)?;
    // These are public halves. The link's key ends its SubjectPublicKeyInfo.
    let public = directory.public_half();
    if public != *directory_key {
        return Err(Locked::OtherDirectoryKey);
    }
    let link_public = link_key.key.public_key().ok_or(Locked::KeyRefused)?;
    if link_public.as_ref().ends_with(&public) {
        return Err(Locked::DirectoryKeyIsLinkKey);
    }
    Ok(Keys {
        directory,
        link: std::sync::Arc::new(link_key),
        client: Zeroizing::new(client_item.to_vec()),
    })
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
