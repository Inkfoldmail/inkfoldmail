use super::seconds;

const EXAMPLE: &str = "Tue, 29 Dec 2026 00:00:00 GMT";

#[test]
fn known_dates() {
    for (text, expected) in [
        // SCR-060, "A worked refresh", with the `iat` of its proof.
        (EXAMPLE, 1_798_502_400),
        ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
        // RFC 9110, 5.6.7.
        ("Sun, 06 Nov 1994 08:49:37 GMT", 784_111_777),
        ("Tue, 29 Feb 2000 23:59:59 GMT", 951_868_799),
        ("Thu, 29 Feb 2024 12:00:00 GMT", 1_709_208_000),
        ("Thu, 31 Dec 2026 23:59:59 GMT", 1_798_761_599),
        ("Fri, 01 Jan 2027 00:00:00 GMT", 1_798_761_600),
    ] {
        assert_eq!(seconds(text), Some(expected), "{text}");
    }
}

/// The dates of 1970 to 2199, by a walk over the days.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn every_month_of_two_centuries() {
    use crate::testing::date_of;

    for day in (0..84_000).step_by(13) {
        let time = day * 86_400 + 45_296;
        assert_eq!(seconds(&date_of(time)), Some(time), "{day}");
    }
}

#[test]
fn any_other_text_is_no_date() {
    for text in [
        "",
        "Tue, 29 Dec 2026 00:00:00 GM",
        "Tue, 29 Dec 2026 00:00:00 GMT ",
        "Tue, 29 Dec 2026 0:00:00 GMT",
        "Tuesday, 29-Dec-26 00:00:00 GMT",
        "Tue Dec 29 00:00:00 2026     ",
        // Days that do not exist, each with the weekday of the day that they would be.
        "Mon, 29 Feb 2027 00:00:00 GMT",
        "Mon, 29 Feb 2100 00:00:00 GMT",
        "Thu, 31 Apr 2026 00:00:00 GMT",
        "Fri, 32 Jan 2026 00:00:00 GMT",
        "Wed, 00 Jan 2026 00:00:00 GMT",
        // The day before 1970.
        "Wed, 31 Dec 1969 23:59:59 GMT",
        // A wrong weekday, month and case.
        "Wed, 29 Dec 2026 00:00:00 GMT",
        "Tue, 29 dec 2026 00:00:00 GMT",
        "tue, 29 Dec 2026 00:00:00 GMT",
        "Tue, 29 Dec 2026 24:00:00 GMT",
        "Tue, 29 Dec 2026 00:60:00 GMT",
        "Tue, 29 Dec 2026 00:00:60 GMT",
        "Tue, +9 Dec 2026 00:00:00 GMT",
        "Tue, 29 Dec 2026 00:00:0: GMT",
        "Tue, 29 Dec 2026 00:00:0/ GMT",
        // 29 bytes, one of them inside a letter of two.
        "Tue, 29 Dec 2026 00:00:0é GM",
    ] {
        assert_eq!(seconds(text), None, "{text}");
    }
}

#[test]
fn each_mark_must_be_there() {
    for at in [3, 4, 7, 11, 16, 19, 22, 25, 26, 27, 28] {
        let mut text = EXAMPLE.to_owned();
        text.replace_range(at..=at, "x");
        assert_eq!(seconds(&text), None, "{text}");
    }
}

#[test]
fn the_last_moment_of_a_day() {
    let text = EXAMPLE.replace("00:00:00", "23:59:59");
    assert_eq!(seconds(&text), Some(1_798_502_400 + 86_399));
}
