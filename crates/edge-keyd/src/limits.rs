//! The limits that need a count. Pure: the time is a value.

use std::time::{Duration, Instant};

/// Counts the requests for one operation in windows that follow each other. A window starts with its first request.
// shortcut: up to twice the limit can pass around the edge of two windows, until OP-13 asks for a sliding one.
#[derive(Debug, Default)]
pub struct Window {
    started: Option<Instant>,
    requests: u32,
}

impl Window {
    /// Counts one request, a refused one too. Whether it is within the limit of `most` in each `length`.
    pub fn count(&mut self, now: Instant, length: Duration, most: u32) -> bool {
        if self
            .started
            .is_none_or(|started| now.saturating_duration_since(started) >= length)
        {
            self.started = Some(now);
            self.requests = 0;
        }
        self.requests = self.requests.saturating_add(1);
        self.requests <= most
    }
}

/// Lets one log line a second through and counts the rest.
#[derive(Debug, Default)]
pub struct LogGate {
    last: Option<Instant>,
    left_out: u64,
}

impl LogGate {
    /// The number of lines left out since the last one, if a line may be written now.
    pub fn pass(&mut self, now: Instant) -> Option<u64> {
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(1))
        {
            self.left_out = self.left_out.saturating_add(1);
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.left_out))
    }
}

/// The bytes that one request may still take. The caller sets it: there is no default.
#[derive(Debug)]
pub struct Budget(usize);

/// More bytes than the budget has left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverBudget;

impl Budget {
    pub const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    /// Takes all of `bytes`, or nothing. Called before the bytes are read or held.
    pub fn charge(&mut self, bytes: usize) -> Result<(), OverBudget> {
        self.0 = self.0.checked_sub(bytes).ok_or(OverBudget)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    /// The last nanosecond before `seconds`.
    fn before(seconds: u64) -> Duration {
        Duration::new(seconds - 1, 999_999_999)
    }

    #[test]
    fn inv_5_requests_below_at_and_above_the_limit() {
        let start = Instant::now();
        let mut window = Window::default();
        let mut count = |after| window.count(start + after, 10 * SECOND, 2);
        assert!(count(Duration::ZERO));
        assert!(count(SECOND));
        assert!(!count(2 * SECOND));
        assert!(!count(before(10)));
        // The next window, which starts here and not at a multiple of ten.
        assert!(count(12 * SECOND));
        assert!(count(12 * SECOND));
        assert!(!count(before(22)));
        assert!(count(22 * SECOND));
    }

    #[test]
    fn inv_5_a_limit_of_zero_lets_nothing_through() {
        assert!(!Window::default().count(Instant::now(), SECOND, 0));
    }

    #[test]
    fn one_line_a_second_with_the_number_left_out() {
        let start = Instant::now();
        let mut gate = LogGate::default();
        assert_eq!(gate.pass(start), Some(0));
        assert_eq!(gate.pass(start), None);
        assert_eq!(gate.pass(start + before(1)), None);
        assert_eq!(gate.pass(start + SECOND), Some(2));
        assert_eq!(gate.pass(start + SECOND), None);
        assert_eq!(gate.pass(start + 3 * SECOND), Some(1));
        assert_eq!(gate.pass(start + 5 * SECOND), Some(0));
    }

    #[test]
    fn inv_5_a_budget_gives_all_or_nothing() {
        let mut budget = Budget::new(5);
        assert_eq!(budget.charge(3), Ok(()));
        assert_eq!(budget.charge(3), Err(OverBudget));
        assert_eq!(budget.charge(2), Ok(()));
        assert_eq!(budget.charge(1), Err(OverBudget));
        assert_eq!(budget.charge(0), Ok(()));
    }
}
