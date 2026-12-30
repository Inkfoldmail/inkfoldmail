//! Drives the reader and writes down what it says, and works out the same from the whole input. The fuzz
//! target uses this too.

use inkfold_smtp_codec::{Budget, REPLY_LINE, ReplyLine, ReplyReader};

/// What the reader says about `input` when it arrives in pieces of the sizes in `sizes`, over and over. No
/// sizes: in one piece. An error comes with the number of bytes that were left unread.
pub fn run(bytes: usize, lines: usize, input: &[u8], sizes: &[usize]) -> Vec<String> {
    let mut reader = ReplyReader::new(Budget::new(bytes), Budget::new(lines));
    let mut log = Vec::new();
    let mut waiting = input;
    let mut sizes = sizes.iter().cycle();
    loop {
        let size = sizes.next().map_or(waiting.len(), |size| *size);
        let (mut piece, rest) = waiting.split_at(size.min(waiting.len()));
        loop {
            // Every line takes bytes, so a reader that spins is caught here.
            assert!(log.len() <= input.len(), "more events than bytes");
            match reader.next(&mut piece) {
                Ok(Some(line)) => log.push(show(&line)),
                Ok(None) => break,
                Err(error) => {
                    let unread = piece.len() + rest.len();
                    // Final, whatever comes next, and nothing more is taken.
                    for mut later in [&b""[..], b"250 ok\r\n", piece] {
                        let before = later.len();
                        assert_eq!(reader.next(&mut later).err(), Some(error));
                        assert_eq!(later.len(), before);
                    }
                    log.push(format!("error: {error:?}, {unread} unread"));
                    return log;
                }
            }
        }
        assert!(piece.is_empty(), "bytes dropped without a word");
        waiting = rest;
        if waiting.is_empty() {
            return log;
        }
    }
}

fn show(line: &ReplyLine<'_>) -> String {
    let enhanced = line.enhanced.map_or(String::new(), |code| {
        format!(" [{}.{}.{}]", code.class, code.subject, code.detail)
    });
    let more = if line.more { "+" } else { "." };
    format!("{}{more}{enhanced} {}", line.code, line.text.escape_ascii())
}

/// The same log, worked out from the complete input.
pub fn expected(bytes: usize, lines: usize, input: &[u8]) -> Vec<String> {
    let mut log: Vec<String> = Vec::new();
    let mut start = 0;
    let mut first_code = None;
    let failed = |log: Vec<String>, error: &str, at: usize| {
        let last = format!("error: {error}, {} unread", input.len() - at);
        [log, vec![last]].concat()
    };
    loop {
        // The first byte of this line that cannot be taken, and the end of the line if none comes first.
        let mut at = start;
        let end = loop {
            let Some(&byte) = input.get(at) else {
                return log;
            };
            let after_cr = at > start && input[at - 1] == b'\r';
            if at >= bytes {
                return failed(log, "OverBudget", at);
            } else if after_cr && byte == b'\n' {
                break at + 1;
            } else if after_cr {
                return failed(log, "BareCr", at);
            } else if byte == b'\n' {
                return failed(log, "BareLf", at);
            } else if byte != b'\r' && at - start >= REPLY_LINE - 2 {
                return failed(log, "LineTooLong", at);
            }
            at += 1;
        };
        let line = &input[start..end - 2];
        if log.len() == lines {
            return failed(log, "OverBudget", end);
        }
        let digits = line.len() >= 3 && line[..3].iter().all(u8::is_ascii_digit);
        let (code, text) = line.split_at(line.len().min(3));
        let separated = matches!(text.first(), None | Some(b' ' | b'-'));
        if !digits || !separated || !(b'2'..=b'5').contains(&line[0]) {
            return failed(log, "BadCode", end);
        }
        if *first_code.get_or_insert(code) != code {
            return failed(log, "MixedCodes", end);
        }
        let more = text.first() == Some(&b'-');
        let text = text.get(1..).unwrap_or_default();
        log.push(format!(
            "{}{}{} {}",
            code.escape_ascii(),
            if more { "+" } else { "." },
            enhanced(code[0], text).map_or(String::new(), |shown| format!(" [{shown}]")),
            text.escape_ascii()
        ));
        start = end;
        if !more {
            return if end < input.len() {
                failed(log, "BytesBehind", end)
            } else {
                log
            };
        }
    }
}

/// The first word of the text, if writing its numbers again gives the same word.
fn enhanced(class: u8, text: &[u8]) -> Option<String> {
    let word = std::str::from_utf8(text.split(|byte| *byte == b' ').next()?).ok()?;
    let numbers: Vec<u16> = word
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect();
    let again: Vec<String> = numbers.iter().map(u16::to_string).collect();
    let fits = numbers.len() == 3 && numbers.iter().all(|number| *number < 1_000);
    (fits
        && again.join(".") == word
        && class != b'3'
        && word.as_bytes()[0] == class
        && word.as_bytes()[1] == b'.')
        .then(|| word.to_owned())
}
