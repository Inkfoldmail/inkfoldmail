//! ASCII delivery notices from resolved values (T24d1, SCR-194).

use std::fmt::{self, Write};

use inkfold_mta::{DelayNotice, queue::MAX_RECIPIENTS};

const MAX_BYTES: usize = 96 * 1024;
const BOUNDARY: &str = "inkfold-dsn-v1";

/// The already authorized mailboxes and the caller's date and fresh report identity.
pub(super) struct Header<'a> {
    pub(super) host: &'a str,
    pub(super) postmaster: &'a str,
    pub(super) return_to: &'a str,
    pub(super) date: Date,
    pub(super) message_id: [u8; 16],
}

/// Calendar fields of the report preparation time in UTC.
#[derive(Clone, Copy)]
pub(super) struct Date {
    pub(super) year: u16,
    pub(super) month: u8,
    pub(super) day: u8,
    pub(super) hour: u8,
    pub(super) minute: u8,
    pub(super) second: u8,
}

#[derive(Clone, Copy)]
pub(super) enum Report<'a> {
    Delay(DelayNotice, &'a [(&'a str, Pending)]),
    Terminal(&'a [(&'a str, Terminal)]),
}

#[derive(Clone, Copy)]
pub(super) enum Pending {
    Waiting,
    Uncertain,
}

#[derive(Clone, Copy)]
pub(super) enum Terminal {
    Failed,
    Expired,
    Uncertain,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error {
    Recipients,
    UnsupportedMailbox,
    Host,
    Date,
    Size,
}

impl From<fmt::Error> for Error {
    fn from(_: fmt::Error) -> Self {
        Self::Size
    }
}

#[derive(Clone, Copy)]
enum Outcome {
    Pending(Pending),
    Terminal(Terminal),
}

impl Outcome {
    fn sentence(self) -> &'static str {
        match self {
            Self::Pending(Pending::Waiting) => "This server will continue trying.",
            Self::Pending(Pending::Uncertain) => {
                "The recipient may have received the message. This server will continue trying."
            }
            Self::Terminal(Terminal::Failed) => "Delivery failed.",
            Self::Terminal(Terminal::Expired) => "The time allowed for delivery expired.",
            Self::Terminal(Terminal::Uncertain) => {
                "Delivery is uncertain. The recipient may have received the message."
            }
        }
    }

    fn machine(self) -> Option<(&'static str, &'static str, &'static str)> {
        match self {
            Self::Pending(Pending::Waiting) => Some(("delayed", "4.0.0", "")),
            Self::Pending(Pending::Uncertain) => Some((
                "delayed",
                "4.0.0",
                "X-Inkfold-Delivery-Outcome: unknown\r\n",
            )),
            Self::Terminal(Terminal::Failed) => Some(("failed", "5.0.0", "")),
            Self::Terminal(Terminal::Expired) => Some(("failed", "4.4.7", "")),
            Self::Terminal(Terminal::Uncertain) => None,
        }
    }
}

/// Render one complete bounded report, or refuse without returning any bytes.
pub(super) fn render(header: &Header<'_>, report: Report<'_>) -> Result<Vec<u8>, Error> {
    if !domain(header.host) {
        return Err(Error::Host);
    }
    if !mailbox(header.postmaster) || !mailbox(header.return_to) {
        return Err(Error::UnsupportedMailbox);
    }
    let (weekday, month) = header.date.names().ok_or(Error::Date)?;
    let (subject, intro, recipients) = resolved(report)?;
    let plain = recipients
        .iter()
        .any(|&(_, outcome)| outcome.machine().is_none());
    let subject = if plain {
        "Delivery attempts stopped with uncertainty"
    } else {
        subject
    };

    // SCR-194 bounds the fixed fields at 2 KiB and each resolved row at 700 bytes.
    let mut bytes = Buffer(String::with_capacity(2 * 1024 + 700 * recipients.len()));
    let Date {
        year,
        day,
        hour,
        minute,
        second,
        ..
    } = header.date;
    write!(
        bytes,
        "Date: {weekday}, {day:02} {month} {year:04} {hour:02}:{minute:02}:{second:02} +0000\r\n"
    )?;
    write!(
        bytes,
        "From: <{}>\r\nTo: <{}>\r\nMessage-ID: <dsn.",
        header.postmaster, header.return_to
    )?;
    for byte in header.message_id {
        write!(bytes, "{byte:02x}")?;
    }
    write!(
        bytes,
        "@{}>\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\n",
        header.host
    )?;
    if !plain {
        write!(
            bytes,
            "Content-Type: multipart/report; report-type=delivery-status;\r\n boundary=\"{BOUNDARY}\"\r\n\r\n--{BOUNDARY}\r\n"
        )?;
    }
    write!(
        bytes,
        "Content-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: 7bit\r\n\r\n{intro}\r\n\r\n"
    )?;
    for &(address, outcome) in &recipients {
        write!(bytes, "  {address}\r\n  {}\r\n", outcome.sentence())?;
    }
    if !plain {
        write!(
            bytes,
            "\r\n--{BOUNDARY}\r\nContent-Type: message/delivery-status\r\nContent-Transfer-Encoding: 7bit\r\n\r\nReporting-MTA: dns; {}\r\n",
            header.host
        )?;
        for (address, outcome) in recipients {
            if let Some((action, status, extension)) = outcome.machine() {
                write!(
                    bytes,
                    "\r\nFinal-Recipient: rfc822; {address}\r\nAction: {action}\r\nStatus: {status}\r\n{extension}"
                )?;
            }
        }
        write!(bytes, "\r\n--{BOUNDARY}--\r\n")?;
    }
    Ok(bytes.0.into_bytes())
}

type Rows<'a> = Vec<(&'a str, Outcome)>;

fn resolved(report: Report<'_>) -> Result<(&'static str, &'static str, Rows<'_>), Error> {
    let (subject, intro, rows) = match report {
        Report::Delay(notice, rows) => {
            check_rows(rows)?;
            let subject = match notice {
                DelayNotice::OneDay => "Delivery delayed after one day",
                DelayNotice::ThreeDays => "Delivery delayed after three days",
            };
            (
                subject,
                "Delivery is still pending for the recipients listed below.",
                rows.iter()
                    .map(|&(address, outcome)| (address, Outcome::Pending(outcome)))
                    .collect(),
            )
        }
        Report::Terminal(rows) => {
            check_rows(rows)?;
            (
                "Delivery attempts stopped",
                "This server will make no more attempts for the recipients listed below.",
                rows.iter()
                    .map(|&(address, outcome)| (address, Outcome::Terminal(outcome)))
                    .collect(),
            )
        }
    };
    Ok((subject, intro, rows))
}

fn check_rows<T>(rows: &[(&str, T)]) -> Result<(), Error> {
    if !(1..=usize::from(MAX_RECIPIENTS)).contains(&rows.len()) {
        return Err(Error::Recipients);
    }
    if rows.iter().any(|(address, _)| !mailbox(address)) {
        return Err(Error::UnsupportedMailbox);
    }
    Ok(())
}

fn mailbox(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    address.split_once('@').is_some_and(|(local, host)| {
        local.len() <= 64
            && local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte)
                    })
            })
            && domain(host)
    })
}

fn domain(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
}

impl Date {
    fn names(self) -> Option<(&'static str, &'static str)> {
        const WEEK: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        if !(1900..=9999).contains(&self.year)
            || self.hour > 23
            || self.minute > 59
            || self.second > 59
        {
            return None;
        }
        let year = usize::from(self.year);
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        let month = usize::from(self.month.checked_sub(1)?);
        let day = usize::from(self.day.checked_sub(1)?);
        if day >= *days.get(month)? {
            return None;
        }
        let previous = year - 1;
        let since_monday = 365 * previous + previous / 4 - previous / 100
            + previous / 400
            + days[..month].iter().sum::<usize>()
            + day;
        Some((WEEK[since_monday % 7], MONTHS[month]))
    }
}

struct Buffer(String);

impl Write for Buffer {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if text.len() > MAX_BYTES - self.0.len() {
            return Err(fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
