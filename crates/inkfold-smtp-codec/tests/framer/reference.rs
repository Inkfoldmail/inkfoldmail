//! The rules of the framer once more, worked out from complete inputs. The fuzz targets use this too.

/// Where the first CR or LF stands that is not half of a CRLF. If `more` may follow, a CR at the very end
/// is not counted.
pub fn first_bare(bytes: &[u8], more: bool) -> Option<usize> {
    (0..bytes.len()).find(|&at| match bytes[at] {
        b'\n' => at == 0 || bytes[at - 1] != b'\r',
        b'\r' => bytes.get(at + 1).map_or(!more, |next| *next != b'\n'),
        _ => false,
    })
}

/// What `DATA` must deliver, by splitting it at every CRLF.
pub fn expected_data(raw: &[u8]) -> Vec<String> {
    let mut text = Vec::new();
    let mut rest = raw;
    let verdict = loop {
        let end = rest.windows(2).position(|pair| pair == b"\r\n");
        let line = &rest[..end.unwrap_or(rest.len())];
        let bare = first_bare(line, end.is_none());
        let shown = &line[..bare.unwrap_or(line.len())];
        let shown = shown.strip_prefix(b".").unwrap_or(shown);
        match (bare, end) {
            (Some(at), _) => {
                text.extend_from_slice(shown);
                let error = if line[at] == b'\n' {
                    "BareLf"
                } else {
                    "BareCr"
                };
                break Some(format!("error: {error}"));
            }
            (None, Some(_)) if line == b"." => break Some("end of data".into()),
            (None, Some(end)) => {
                text.extend_from_slice(shown);
                text.extend_from_slice(b"\r\n");
                rest = &rest[end + 2..];
            }
            (None, None) => {
                text.extend_from_slice(shown.strip_suffix(b"\r").unwrap_or(shown));
                break None;
            }
        }
    };
    let mut log = vec!["DATA".to_owned()];
    if !text.is_empty() {
        log.push(format!("message {}", text.escape_ascii()));
    }
    log.extend(verdict);
    log
}
