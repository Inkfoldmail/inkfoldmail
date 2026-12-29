//! Which answer belongs to which question: the whole matrix of SCR-064, decision 3 (its test 4).

use crate::{ACCOUNT, DEVICE, TEXT_1, TEXT_2, TOKEN, framed, from_auth, from_core};

/// The columns are the types from `b1` to `be`, then the codes 1 to 6 and 9 of `Refused`. An `x` is an answer that
/// the table of the request lists.
const MATRIX: [(&str, &str); 10] = [
    //              Ac De Do Pa Lo Pw Wa  1  2  3  4  5  6  9
    ("FindAccess", " x  .  .  .  .  .  .  x  .  .  .  .  .  x"),
    ("FindDevice", " .  x  .  .  .  .  .  x  .  .  .  .  .  x"),
    ("FindRefresh", ".  .  x  .  .  .  .  x  x  x  .  .  .  x"),
    ("Use", "        .  .  x  .  .  .  .  x  .  .  .  .  .  x"),
    ("Refresh", "    .  .  .  x  .  .  x  x  x  x  .  .  .  x"),
    ("LogOut", "     .  .  x  .  .  .  .  x  .  .  .  .  .  x"),
    ("LoginStart", " .  .  .  .  x  .  x  x  .  .  x  .  .  x"),
    ("LoginFinish", ".  .  .  x  .  .  .  .  .  .  .  x  .  x"),
    ("PasswordStart", " .  .  .  .  .  x  x  x  .  .  x  .  x  x"),
    ("PasswordFinish", ".  .  x  .  .  .  .  x  .  .  x  .  x  x"),
];

/// In the order of the rows.
fn questions() -> [Vec<u8>; 10] {
    [
        framed(0x31, &[&[0], &TOKEN]),
        framed(0x32, &[&DEVICE]),
        framed(0x33, &[&[0], &DEVICE, &TOKEN]),
        framed(0x34, &[&[0], &TOKEN]),
        framed(0x35, &[&[0], &DEVICE, &TOKEN]),
        framed(0x36, &[&[0], &TOKEN]),
        framed(0x37, &[&DEVICE, &[1; 96]]),
        framed(0x38, &[&[0], &DEVICE, &[1; 64]]),
        framed(0x39, &[&[0], &TOKEN, &[1; 32]]),
        framed(0x3a, &[&[0], &TOKEN, &[1; 192]]),
    ]
}

/// In the order of the columns.
fn answers() -> Vec<Vec<u8>> {
    let mut answers = vec![
        framed(0xb1, &[&ACCOUNT, &DEVICE, &[43], TEXT_1, &[0, 0, 0]]),
        framed(0xb2, &[&ACCOUNT, &TOKEN]),
        framed(0xb3, &[]),
        framed(0xb4, &[&[43], TEXT_1, &[43], TEXT_2, &[1]]),
        framed(0xb5, &[&[1; 320]]),
        framed(0xb6, &[&[1; 64]]),
        framed(0xbe, &[&[1]]),
    ];
    answers.extend([1, 2, 3, 4, 5, 6, 9].map(|code| framed(0xbf, &[&[code]])));
    answers
}

#[test]
fn inv_11_only_an_answer_that_the_table_lists_fits_its_question() {
    let answers = answers();
    for ((name, row), question) in MATRIX.into_iter().zip(questions()) {
        let (question, _) = from_core(&question).unwrap().unwrap();
        let row: Vec<&str> = row.split_whitespace().collect();
        assert_eq!(row.len(), answers.len(), "{name}");
        for (mark, bytes) in row.into_iter().zip(&answers) {
            let (answer, _) = from_auth(bytes).unwrap().unwrap();
            assert_eq!(
                answer.fits(&question),
                mark == "x",
                "{name} {:02x?}",
                &bytes[4..6.min(bytes.len())]
            );
        }
    }
}
