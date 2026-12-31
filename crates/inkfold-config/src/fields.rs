//! The working list of fields (SCR-033). It is not frozen (O-40), and the file holds no secret.
//!
//! [`Schema`] is what the text may say, in the types of TOML alone. [`Fields`] is what the programs get. A number or a
//! text that is no good value is found on the way from the one to the other, so it is refused after everything else.

use core::net::{IpAddr, SocketAddr};

use inkfold_signed::ed25519;
use inkfold_signed::seal::SealKeys;
use serde::Deserialize;

use crate::load::Error;
use crate::reader::Lists;

#[cfg(test)]
mod tests;

/// Where [`Schema`] has a list.
pub(crate) const LISTS: Lists = Lists {
    arrays: &["edge_certificates"],
    tables: &[&["dkim"], &["edge", "seal_keys"], &["pins"]],
};

/// The spec's 8 GB (B5.3).
const SPOOL_BYTES: u64 = 8_000_000_000;

/// The number of `domains` of the Directory (SCR-088), for every install (SCR-003, part a, decision 6). In the sum of
/// SCR-033, decision 1, it is 160 items for 20 `dkim` entries: 434 without the list `pins`, and 1,934 with its 250
/// entries, below the 2,048 of the budget (SCR-004, part b, K1).
const MAX_DKIM: usize = 20;

/// One for each account that an install can have (SCR-004, part b, K1).
const MAX_PINS: usize = 250;

/// The bytes of the certificate of the listener for clients, at most (SCR-112, decision 2).
const MAX_CLIENT_CERTIFICATE: usize = 2_048;

/// The one schema.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Schema {
    /// Signed, so that 0 and what is below it are read, and then refused as a version.
    pub(crate) version: i64,
    pub(crate) install_id: String,
    accounts: Option<i64>,
    access: Option<String>,
    edge: Option<EdgeText>,
    vault: Option<VaultText>,
    #[serde(default)]
    dkim: Vec<DkimText>,
    link: Option<LinkText>,
    client: Option<ClientText>,
    public: Option<PublicText>,
    #[serde(default)]
    pins: Vec<PinText>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeText {
    host_name: String,
    smtp_listen: String,
    resolver: String,
    spool_bytes: Option<i64>,
    postmaster: String,
    #[serde(default)]
    seal_keys: Vec<SealKeyText>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealKeyText {
    epoch: i64,
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultText {
    directory_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DkimText {
    domain: String,
    ed25519_selector: String,
    rsa_selector: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkText {
    vault: String,
    vault_certificate: String,
    edge_certificates: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientText {
    listen: String,
    api_name: String,
    web_name: Option<String>,
    web_listen: Option<String>,
    certificate: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicText {
    gate_listen: String,
    pages_listen: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinText {
    account: String,
    aik: String,
}

/// Every value of one file, each in its range.
pub(crate) struct Fields {
    pub(crate) accounts: Option<u8>,
    pub(crate) access: Option<Access>,
    pub(crate) edge: Option<Edge>,
    pub(crate) vault: Option<Vault>,
    pub(crate) dkim: Vec<Dkim>,
    pub(crate) link: Option<Link>,
    pub(crate) client: Option<Client>,
    pub(crate) public: Option<Public>,
    pub(crate) pins: Vec<Pin>,
}

/// How clients reach the vault (M-9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Tailnet,
    Public,
}

/// A host name in lower case with at least two labels, the last of which is no number. So it is no address.
#[derive(Clone, PartialEq, Eq)]
pub struct HostName(String);

impl HostName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The table `edge`.
#[derive(Clone)]
pub struct Edge {
    pub host_name: HostName,
    pub smtp_listen: SocketAddr,
    pub resolver: SocketAddr,
    pub spool_bytes: u64,
    /// `local@domain` in lower case, without a `+`: the form in which the Directory has an address.
    pub postmaster: String,
    pub seal_keys: SealKeys,
}

/// The table `vault`.
#[derive(Clone)]
pub struct Vault {
    /// Who may sign the Directory (SCR-088).
    pub directory_key: [u8; 32],
}

/// One entry of the list `dkim`. No domain is in the list twice.
#[derive(Clone)]
pub struct Dkim {
    pub domain: HostName,
    /// One label of a name, in lower case, and not the other selector.
    pub ed25519_selector: String,
    pub rsa_selector: String,
}

/// The table `link`.
#[derive(Clone)]
pub struct Link {
    pub vault: SocketAddr,
    /// DER, not looked into.
    pub vault_certificate: Vec<u8>,
    /// One or two, DER, not looked into. The first is the edge's own.
    pub edge_certificates: Vec<Vec<u8>>,
}

/// The table `client`.
#[derive(Clone)]
pub struct Client {
    pub listen: SocketAddr,
    /// `mail-api.<domain>`.
    pub api_name: HostName,
    /// `web_name`, which is not `api_name`, and `web_listen`. The file has both or neither.
    pub web: Option<(HostName, SocketAddr)>,
    /// The certificate of the listener for clients: DER, not looked into.
    pub certificate: Option<Vec<u8>>,
}

/// The table `public`.
#[derive(Clone)]
pub struct Public {
    pub gate_listen: SocketAddr,
    pub pages_listen: SocketAddr,
}

/// One entry of the list `pins`: the account identity key that the edge takes for one account. No account and no key is
/// in the list twice. It has no `Debug` (INV-7):
///
/// ```compile_fail,E0277
/// fn shown<T: core::fmt::Debug>() {}
/// shown::<inkfold_config::Pin>();
/// ```
#[derive(Clone)]
pub struct Pin {
    pub account: [u8; 16],
    pub aik: [u8; 32],
}

impl Schema {
    /// [`Error::Value`] if one value of the file is out of its range, whoever reads it.
    pub(crate) fn fields(self) -> Result<Fields, Error> {
        Ok(Fields {
            accounts: checked(self.accounts, |count| {
                u8::try_from(count).ok().filter(|n| (1..=250).contains(n))
            })?,
            access: checked(self.access, |text| match &*text {
                "tailnet" => Some(Access::Tailnet),
                "public" => Some(Access::Public),
                _ => None,
            })?,
            edge: checked(self.edge, edge)?,
            vault: checked(self.vault, |text| {
                let directory_key = key(&text.directory_key)?;
                Some(Vault { directory_key })
            })?,
            dkim: dkim(self.dkim).ok_or(Error::Value)?,
            link: checked(self.link, |text| link(&text))?,
            client: checked(self.client, client)?,
            public: checked(self.public, |text| {
                Some(Public {
                    gate_listen: listens(&text.gate_listen)?,
                    pages_listen: reached(&text.pages_listen)?,
                })
            })?,
            pins: pins(self.pins).ok_or(Error::Value)?,
        })
    }
}

/// `None` for a field or a table that is absent.
fn checked<T, U>(value: Option<T>, check: impl FnOnce(T) -> Option<U>) -> Result<Option<U>, Error> {
    value
        .map(|value| check(value).ok_or(Error::Value))
        .transpose()
}

fn edge(text: EdgeText) -> Option<Edge> {
    let pair = |entry: &SealKeyText| Some((u32::try_from(entry.epoch).ok()?, key(&entry.key)?));
    let seal_keys: Vec<_> = text.seal_keys.iter().map(pair).collect::<Option<_>>()?;
    let spool_bytes = match text.spool_bytes {
        Some(bytes) => u64::try_from(bytes).ok().filter(|bytes| *bytes > 0)?,
        None => SPOOL_BYTES,
    };
    Some(Edge {
        host_name: host_name(text.host_name)?,
        smtp_listen: listens(&text.smtp_listen)?,
        resolver: reached(&text.resolver)?,
        spool_bytes,
        postmaster: address(text.postmaster)?,
        // Its rules: 32 at most, no epoch 0, ascending, and no key twice (SCR-089, decision 3).
        seal_keys: SealKeys::new(&seal_keys).ok()?,
    })
}

fn dkim(list: Vec<DkimText>) -> Option<Vec<Dkim>> {
    if list.len() > MAX_DKIM {
        return None;
    }
    let mut entries: Vec<Dkim> = Vec::with_capacity(list.len());
    for text in list {
        let domain = host_name(text.domain)?;
        // The rules of `edge-keyd` for what it signs with.
        let good = is_label(&text.ed25519_selector)
            && is_label(&text.rsa_selector)
            && text.ed25519_selector != text.rsa_selector
            && entries.iter().all(|entry| entry.domain != domain);
        if !good {
            return None;
        }
        entries.push(Dkim {
            domain,
            ed25519_selector: text.ed25519_selector,
            rsa_selector: text.rsa_selector,
        });
    }
    Some(entries)
}

fn pins(list: Vec<PinText>) -> Option<Vec<Pin>> {
    if list.len() > MAX_PINS {
        return None;
    }
    let mut entries: Vec<Pin> = Vec::with_capacity(list.len());
    for text in list {
        let account: [u8; 16] = hex(&text.account)?.try_into().ok()?;
        let aik = key(&text.aik)?;
        let twice = |entry: &Pin| entry.account == account || entry.aik == aik;
        if entries.iter().any(twice) {
            return None;
        }
        entries.push(Pin { account, aik });
    }
    Some(entries)
}

fn link(text: &LinkText) -> Option<Link> {
    if !(1..=2).contains(&text.edge_certificates.len()) {
        return None;
    }
    let certificate = |text: &String| hex(text).filter(|der| !der.is_empty());
    let edges = text.edge_certificates.iter().map(certificate);
    Some(Link {
        vault: reached(&text.vault)?,
        vault_certificate: certificate(&text.vault_certificate)?,
        edge_certificates: edges.collect::<Option<_>>()?,
    })
}

fn client(text: ClientText) -> Option<Client> {
    let web = match (text.web_name, text.web_listen) {
        (Some(name), Some(listen)) => Some((host_name(name)?, reached(&listen)?)),
        (None, None) => None,
        _ => return None,
    };
    let domain = text.api_name.strip_prefix("mail-api.")?;
    // Without a dot in it, `<domain>` is a top-level domain, and the name is somebody's domain itself.
    if !domain.contains('.') {
        return None;
    }
    let api_name = host_name(text.api_name)?;
    // The gate tells the two services apart by the name.
    if web.as_ref().is_some_and(|(name, _)| *name == api_name) {
        return None;
    }
    let certificate = match text.certificate {
        Some(text) => {
            Some(hex(&text).filter(|der| (1..=MAX_CLIENT_CERTIFICATE).contains(&der.len()))?)
        }
        None => None,
    };
    Some(Client {
        listen: reached(&text.listen)?,
        api_name,
        web,
        certificate,
    })
}

/// An address and a port to listen on. Port 0 would be any port.
fn listens(text: &str) -> Option<SocketAddr> {
    text.parse().ok().filter(|to: &SocketAddr| to.port() != 0)
}

/// One that another process connects to, so the address of one host, also behind `::ffff:`.
fn reached(text: &str) -> Option<SocketAddr> {
    listens(text).filter(|to| {
        let ip = to.ip().to_canonical();
        let broadcast = matches!(ip, IpAddr::V4(ip) if ip.is_broadcast());
        !ip.is_unspecified() && !ip.is_multicast() && !broadcast
    })
}

fn host_name(text: String) -> Option<HostName> {
    let (_, last) = text.rsplit_once('.')?;
    let good = text.len() <= 253
        && text.split('.').all(is_label)
        // No top-level domain is a number, and some readers take `127.1` for an address.
        && !last.bytes().all(|byte| byte.is_ascii_digit());
    good.then_some(HostName(text))
}

/// One label of a name in DNS, in lower case.
fn is_label(label: &str) -> bool {
    let allowed = |byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-');
    (1..=63).contains(&label.len())
        && label.bytes().all(allowed)
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// The normal form of SCR-088, decision 2: at most 254 bytes, and the characters that it allows in the local part.
fn address(text: String) -> Option<String> {
    let (local, domain) = text.split_once('@')?;
    let allowed =
        |byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9') || b".!#$%&'*-/=?^_`{|}~".contains(&byte);
    let good = !local.is_empty()
        && local.bytes().all(allowed)
        && host_name(domain.to_owned()).is_some()
        && text.len() <= 254;
    good.then_some(text)
}

/// A public key that a signature can be checked with.
fn key(text: &str) -> Option<[u8; 32]> {
    let key = hex(text)?.try_into().ok()?;
    ed25519::usable(&key).then_some(key)
}

/// Lower-case digits only, so that one value has one text.
fn hex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = text.as_bytes().as_chunks();
    let byte = |&[high, low]: &[u8; 2]| Some(digit(high)? << 4 | digit(low)?);
    let bytes = pairs.iter().map(byte).collect::<Option<_>>()?;
    rest.is_empty().then_some(bytes)
}
