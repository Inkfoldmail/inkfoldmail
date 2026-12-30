//! At most one log line a second of one kind.

use std::time::{Duration, Instant};

/// A caller that fails without pause must not fill the log, so the lines in between are only counted.
#[derive(Default)]
pub struct Seldom {
    last: Option<Instant>,
    left_out: u64,
}

impl Seldom {
    /// The number of lines left out since the last one, if a line may be written now.
    pub fn line(&mut self, now: Instant) -> Option<u64> {
        let since = self.last.map(|last| now.duration_since(last));
        if since.is_some_and(|since| since < Duration::from_secs(1)) {
            self.left_out = self.left_out.saturating_add(1);
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.left_out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_line_a_second_and_the_count_of_the_others() {
        let mut seldom = Seldom::default();
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        assert_eq!(seldom.line(at(0)), Some(0));
        assert_eq!(seldom.line(at(1)), None);
        assert_eq!(seldom.line(at(999)), None);
        assert_eq!(seldom.line(at(1000)), Some(2));
        assert_eq!(seldom.line(at(1999)), None);
        assert_eq!(seldom.line(at(5000)), Some(1));
        assert_eq!(seldom.line(at(6000)), Some(0));
    }
}
