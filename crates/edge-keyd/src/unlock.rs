//! Step 6 of the start: the private keys (SCR-074, part 2). Only a test install has a way to get them, from standard
//! input, and only a build with the feature `test-install` contains it. **This is no format for keys at rest.**
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use std::fs::File;
#[cfg(feature = "test-install")]
use std::io::{ErrorKind, Read};

use inkfold_config::{Dkim, Link, TEST_MARKER};
use inkfold_obs::{error, warn};
use inkfold_signed::ed25519::SigningKey;
use inkfold_signed::seal::SealKeys;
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

#[cfg(feature = "test-install")]
use crate::dkim::Domain;
use crate::dkim::Domains;
use crate::key::{LinkKey, TlsKey};

/// Every private key of a start.
pub struct Keys {
    pub port_25: TlsKey,
    /// Ed25519, and the key of the first certificate in `link.edge_certificates`.
    pub link: LinkKey,
    /// That of the last entry of `edge.seal_keys`, if there is one. `Daemon::new` checks that it is.
    pub seal: Option<Box<SigningKey>>,
    pub domains: Domains,
}

/// Why there are no keys, in the order in which it is looked for. It does not say what was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locked {
    /// This build has no way to get a key.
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

/// Logs the marker of a test install, and nothing in another build. It has to be the first line of the log (SCR-074,
/// part 2, rule 4), so `main` calls this as soon as the log has started, and not only when it unlocks.
pub fn log_marker() {
    if TEST_MARKER.is_some() {
        warn!(MARKER);
    }
}

/// Refuses, and does not read `input`.
#[cfg(not(feature = "test-install"))]
pub fn unlock(
    _input: File,
    _dkim: &[Dkim],
    _link: &Link,
    _seal_keys: &SealKeys,
) -> Result<Keys, Locked> {
    Err(Locked::NoWay)
}

/// Reads the keys from `input` to its end: that of port 25, the link's, if `seal_keys` is not empty the 32-byte seed
/// of the seal key of its last entry, and for each entry of `dkim` its Ed25519 and its RSA key.
///
/// `input` is a copy of the descriptor of standard input, and never `std::io::stdin()`, which reads into a buffer of
/// its own that nobody wipes.
#[cfg(feature = "test-install")]
pub fn unlock(
    input: File,
    dkim: &[Dkim],
    link: &Link,
    seal_keys: &SealKeys,
) -> Result<Keys, Locked> {
    let bytes = read(input, BUDGET)?;
    let items = items(&bytes, BUDGET)?;
    let [port_25, link_key, rest @ ..] = &*items else {
        return Err(Locked::WrongCount);
    };
    let (seed, dkim_keys) = match (seal_keys.current(), rest) {
        (None, rest) => (None, rest),
        (Some(_), [seed, rest @ ..]) => (Some(*seed), rest),
        (Some(_), []) => return Err(Locked::WrongCount),
    };
    let (pairs, []) = dkim_keys.as_chunks::<2>() else {
        return Err(Locked::WrongCount);
    };
    if pairs.len() != dkim.len() {
        return Err(Locked::WrongCount);
    }

    // Each copy has the right size at once and goes to the library, which wipes it.
    let load = |item: &[u8]| TlsKey::load(item.to_vec()).map_err(|_| Locked::KeyRefused);
    let port_25 = load(port_25)?;
    let link_public = certified(link_key, link)?;
    let link_key = LinkKey::load(link_key.to_vec()).map_err(|_| Locked::KeyRefused)?;
    // From the wiped buffer into the box, with no array of ours between them.
    let seal = seed
        .map(|seed| {
            let seed = <&[u8; 32]>::try_from(seed).map_err(|_| Locked::KeyRefused)?;
            Ok(Box::new(SigningKey::from_seed(seed)))
        })
        .transpose()?;
    let domain = |(entry, [ed25519, rsa]): (&Dkim, &[&[u8]; 2])| {
        Domain::load(
            entry.domain.as_str().to_owned(),
            (entry.ed25519_selector.clone(), ed25519.to_vec()),
            (entry.rsa_selector.clone(), rsa.to_vec()),
        )
    };
    let domains: Result<_, _> = dkim.iter().zip(pairs).map(domain).collect();
    let domains = domains
        .and_then(Domains::new)
        .map_err(|_| Locked::KeyRefused)?;
    // After every key was looked at. An answer that says "unknown" is a refusal too.
    if link_public.keys_match().is_err() {
        return Err(Locked::OtherLinkKey);
    }
    Ok(Keys {
        port_25,
        link: link_key,
        seal,
        domains,
    })
}

/// The link's key once more, beside the certificate that it has to belong to. The key is Ed25519 (SCR-084, decision 2).
#[cfg(feature = "test-install")]
fn certified(pkcs8: &[u8], link: &Link) -> Result<CertifiedKey, Locked> {
    let key = default_provider()
        .key_provider
        .load_private_key(PrivatePkcs8KeyDer::from(pkcs8.to_vec()).into())
        .map_err(|_| Locked::KeyRefused)?;
    if key.algorithm() != SignatureAlgorithm::ED25519 {
        return Err(Locked::KeyRefused);
    }
    let first = link.edge_certificates.iter().take(1);
    let first = first.map(|der| der.clone().into()).collect();
    Ok(CertifiedKey::new(first, key))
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

#[cfg(test)]
pub mod tests;
