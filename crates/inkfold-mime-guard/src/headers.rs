use crate::{Budget, Limits, Refusal};

/// Applies the limits on a header block to the one that `bytes` starts with. It ends at an empty line,
/// or else at the end of `bytes`.
///
/// This looks for line ends and nothing else. A line ends at LF, with or without a CR before it.
pub(crate) fn check_block(
    bytes: &[u8],
    limits: &Limits,
    budget: &mut Budget,
) -> Result<(), Refusal> {
    let mut fields = 0_usize;
    let mut size = 0_usize;
    let mut rest = bytes;
    while !rest.is_empty() {
        // The longest line allowed, with its CR and LF.
        let window = rest
            .get(..limits.header_line_bytes.saturating_add(2))
            .unwrap_or(rest);
        let newline = window.iter().position(|&byte| byte == b'\n');
        let taken = newline.map_or(window.len(), |at| at.saturating_add(1));
        budget.work(taken)?;
        let line = match newline {
            Some(at) => {
                let line = window.get(..at).unwrap_or_default();
                line.strip_suffix(b"\r").unwrap_or(line)
            }
            None => window,
        };
        if line.is_empty() {
            return Ok(());
        }
        if line.len() > limits.header_line_bytes {
            return Err(Refusal::HeaderLineTooLong);
        }
        // A first line that starts with a blank has no field to continue, so it counts as one.
        if fields == 0 || !matches!(line.first(), Some(b' ' | b'\t')) {
            fields = fields.saturating_add(1);
        }
        if fields > limits.header_fields {
            return Err(Refusal::TooManyHeaderFields);
        }
        size = size.saturating_add(taken);
        if size > limits.header_block_bytes() {
            return Err(Refusal::HeadersTooLarge);
        }
        rest = rest.get(taken..).unwrap_or_default();
    }
    Ok(())
}
