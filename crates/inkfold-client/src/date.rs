//! The field `Date`, in the one form that the server sends: `Tue, 29 Dec 2026 00:00:00 GMT`.

#[cfg(test)]
mod tests;

const MONTHS: [(&[u8], u64); 12] = [
    (b"Jan", 31),
    (b"Feb", 28),
    (b"Mar", 31),
    (b"Apr", 30),
    (b"May", 31),
    (b"Jun", 30),
    (b"Jul", 31),
    (b"Aug", 31),
    (b"Sep", 30),
    (b"Oct", 31),
    (b"Nov", 30),
    (b"Dec", 31),
];

/// The first day of 1970 was a Thursday.
const WEEKDAYS: [&[u8]; 7] = [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];

/// Seconds since 1970. `None` for any other form, a day that does not exist, a wrong weekday and a year before 1970.
/// It needs no budget: a text of another length than 29 bytes is not looked at.
pub(crate) fn seconds(text: &str) -> Option<u64> {
    let text: &[u8; 29] = text.as_bytes().try_into().ok()?;
    let mark = |at: usize, mark: &[u8]| text[at..].starts_with(mark);
    let form = mark(3, b", ")
        && mark(7, b" ")
        && mark(11, b" ")
        && mark(16, b" ")
        && mark(19, b":")
        && mark(22, b":")
        && mark(25, b" GMT");
    if !form {
        return None;
    }
    let day = number(&text[5..7])?;
    let month = MONTHS.iter().position(|(name, _)| *name == &text[8..11])?;
    let year = number(&text[12..16])?;
    let (hour, minute, second) = (
        number(&text[17..19])?,
        number(&text[20..22])?,
        number(&text[23..25])?,
    );

    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let longest = MONTHS[month].1 + u64::from(leap && month == 1);
    if year < 1970 || !(1..=longest).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let before: u64 = MONTHS[..month].iter().map(|(_, days)| days).sum();
    let days = (year - 1970) * 365 + leap_days(year - 1) - leap_days(1969)
        + before
        + u64::from(leap && month > 1)
        + day
        - 1;
    let weekday = WEEKDAYS[usize::try_from(days % 7).ok()?];
    (weekday == &text[..3]).then_some(((days * 24 + hour) * 60 + minute) * 60 + second)
}

/// The days of 29 February from year 1 to the end of `year`.
const fn leap_days(year: u64) -> u64 {
    year / 4 - year / 100 + year / 400
}

/// Digits only: `parse` would take a `+`.
fn number(digits: &[u8]) -> Option<u64> {
    digits.iter().try_fold(0, |value, digit| {
        digit
            .is_ascii_digit()
            .then(|| value * 10 + u64::from(digit - b'0'))
    })
}
