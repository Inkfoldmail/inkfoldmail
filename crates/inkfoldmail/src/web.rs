//! The two checks on the web name (card T44c1; SCR-079, change 6). Pure. What the RFCs and the SCR leave
//! open is a FAIL: only the form that SCR-079, change 4, shows passes.

use crate::facts::{CaaRecord, Fact, Missing, WebFacts};
use crate::options::Web;
use crate::report::{LIMIT, NO_ANSWER, Outcome};
use crate::vault_files::Line;
use std::net::IpAddr;

const ADDRESS: &str = "web address";
const CAA: &str = "CAA";

const NO_NAME: &str = "no web name was given";
/// SCR-021: the resolver is believed as it is.
const DNSSEC: &str = "DNSSEC was not checked";

const NONE: &str = "no CAA record at this name or above it, so any authority may issue";
const NO_ISSUE: &str = "there is no issue record, so any authority may issue";
const NO_WILD: &str = "there is no issuewild record with the value \";\"";
const WILD: &str = "an issuewild record names somebody who may issue a wildcard certificate";
const ACCOUNT: &str =
    "an issue record lets another account in: it has no accounturi, or another one";
const METHOD: &str = "an issue record does not limit validationmethods to tls-alpn-01 alone";
const FORM: &str =
    "an issue record is not an authority with accounturi and validationmethods alone";
const AUTHORITIES: &str = "two issue records name different authorities";
const CRITICAL: &str =
    "a record with an unknown tag is marked critical, so no certificate is issued";

/// What one CAA set may hold, as for any other answer. A set over it is not judged.
struct Budget {
    records: usize,
    bytes: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            records: 100,
            bytes: 65_536,
        }
    }

    fn spend(&mut self, bytes: usize) -> Result<(), Missing> {
        self.records = self.records.checked_sub(1).ok_or(Missing::Limit)?;
        self.bytes = self.bytes.checked_sub(bytes).ok_or(Missing::Limit)?;
        Ok(())
    }
}

/// The two lines when no web name was given.
pub(crate) fn not_checked() -> [Line; 2] {
    [ADDRESS, CAA].map(|name| Line {
        name,
        outcome: Outcome::NotChecked,
        text: NO_NAME.to_owned(),
    })
}

/// The only value in a line is the name a set was found at: the web name or a parent of it, from the
/// command line. Nothing from DNS is written.
pub(crate) fn judge(web: &Web, facts: &WebFacts) -> [Line; 2] {
    let (address_outcome, address_text) = address(web, &facts.addresses);
    let (caa_outcome, caa_text) = match caa(&web.ca_account, &facts.caa) {
        Ok(None) => (
            Outcome::Pass,
            "the CAA set that counts for this name names this vault's account and method alone"
                .to_owned(),
        ),
        Ok(Some((None, reason))) => (Outcome::Fail, reason.to_owned()),
        Ok(Some((Some(owner), reason))) => (Outcome::Fail, format!("at {owner}: {reason}")),
        Err(missing) => (Outcome::Fail, unanswered(missing).to_owned()),
    };
    [
        Line {
            name: ADDRESS,
            outcome: address_outcome,
            text: address_text.to_owned(),
        },
        Line {
            name: CAA,
            outcome: caa_outcome,
            text: format!("{caa_text}; {DNSSEC}"),
        },
    ]
}

fn unanswered(missing: Missing) -> &'static str {
    match missing {
        Missing::Limit => LIMIT,
        Missing::NoAnswer | Missing::BadList | Missing::NotGiven => NO_ANSWER,
    }
}

/// The A and AAAA records are the edge's addresses, all of them and no other.
fn address(web: &Web, found: &Fact<Vec<IpAddr>>) -> (Outcome, &'static str) {
    let found = match found {
        Ok(found) => found,
        Err(missing) => return (Outcome::Fail, unanswered(*missing)),
    };
    if found.len() > Budget::new().records {
        return (Outcome::Fail, LIMIT);
    }
    let edge: Vec<IpAddr> = [IpAddr::V4(web.edge_ipv4)]
        .into_iter()
        .chain(web.edge_ipv6.map(IpAddr::V6))
        .collect();
    if edge.iter().all(|a| found.contains(a)) && found.iter().all(|a| edge.contains(a)) {
        (Outcome::Pass, "the name leads to the edge and nowhere else")
    } else {
        (
            Outcome::Fail,
            "the name does not lead to exactly the edge's addresses; point its A and AAAA records at \
             the edge and remove the others",
        )
    }
}

/// What is wrong, and at which name.
type Wrong<'a> = (Option<&'a str>, &'static str);

/// `Ok(None)` when the set is as it must be.
fn caa<'a>(
    account: &str,
    found: &'a Fact<Option<(String, Vec<CaaRecord>)>>,
) -> Result<Option<Wrong<'a>>, Missing> {
    let Some((owner, records)) = found.as_ref().map_err(|missing| *missing)? else {
        return Ok(Some((None, NONE)));
    };
    let wrong = judge_set(account, records, &mut Budget::new())?;
    Ok(wrong.map(|reason| (Some(owner.as_str()), reason)))
}

/// Every record of the set counts: `issue` records add up (RFC 8659, section 4.2).
fn judge_set(
    account: &str,
    records: &[CaaRecord],
    budget: &mut Budget,
) -> Result<Option<&'static str>, Missing> {
    let mut authority: Option<&str> = None;
    let mut wild = false;
    let mut wrong = None;
    for (critical, tag, value) in records {
        budget.spend(tag.len() + value.len())?;
        // Property tags match without regard to case (RFC 8659, section 4.1).
        let found = if tag.eq_ignore_ascii_case("issue") {
            match issue(account, value) {
                Ok(name) if authority.is_some_and(|one| !one.eq_ignore_ascii_case(name)) => {
                    Some(AUTHORITIES)
                }
                Ok(name) => {
                    authority = Some(name);
                    None
                }
                Err(reason) => Some(reason),
            }
        } else if tag.eq_ignore_ascii_case("issuewild") {
            wild = true;
            let names_nobody = matches!(std::str::from_utf8(value).map(trim), Ok("" | ";"));
            (!names_nobody).then_some(WILD)
        } else {
            (*critical && !tag.eq_ignore_ascii_case("iodef")).then_some(CRITICAL)
        };
        wrong = wrong.or(found);
    }
    Ok(wrong
        .or_else(|| authority.is_none().then_some(NO_ISSUE))
        .or_else(|| (!wild).then_some(NO_WILD)))
}

/// Without the white space of the grammar, which is space and tab (RFC 8659, section 4.2).
fn trim(part: &str) -> &str {
    part.trim_matches([' ', '\t'])
}

/// The authority of an `issue` value that lets in this account by TLS-ALPN-01 and nobody else: the grammar
/// of RFC 8659, section 4.2, with exactly the two parameters of RFC 8657. Their names and values are
/// compared byte for byte.
fn issue<'a>(account: &str, value: &'a [u8]) -> Result<&'a str, &'static str> {
    let value = std::str::from_utf8(value).map_err(|_| FORM)?;
    let mut parts = value.split(';');
    let authority = trim(parts.next().unwrap_or_default());
    let is_label = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    if !authority.split('.').all(is_label) {
        return Err(FORM);
    }
    let (mut uri, mut method) = (None, None);
    for part in parts {
        let (name, value) = part.split_once('=').ok_or(FORM)?;
        let slot = match trim(name) {
            "accounturi" => &mut uri,
            "validationmethods" => &mut method,
            _ => return Err(FORM),
        };
        let value = trim(value);
        // A value has no space in it: two parameters without a `;` between them are not two.
        if !value.bytes().all(|byte| byte.is_ascii_graphic()) || slot.replace(value).is_some() {
            return Err(FORM);
        }
    }
    if uri != Some(account) {
        Err(ACCOUNT)
    } else if method != Some("tls-alpn-01") {
        Err(METHOD)
    } else {
        Ok(authority)
    }
}
