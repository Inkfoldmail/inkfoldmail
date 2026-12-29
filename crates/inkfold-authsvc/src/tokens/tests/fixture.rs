//! One device with its tokens and *spent* tokens in memory, and a clock.

use std::convert::Infallible;

use super::*;

pub const NOW: u64 = 1_798_502_400;
pub const DAY: u64 = 86_400;
/// The starting values of the card.
pub const RULES: Rules = Rules {
    access_seconds: 900,
    refresh_seconds: 30 * DAY,
    late_seconds: 120,
    max_access: 32,
};

/// An answer to a refresh without its tokens, so that it can be compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Pair,
    Invalid,
    Reused,
    TooOften(u64),
}

pub fn kind(answer: &Refreshed) -> Kind {
    match answer {
        Refreshed::Pair(_) => Kind::Pair,
        Refreshed::InvalidToken => Kind::Invalid,
        Refreshed::Reused => Kind::Reused,
        Refreshed::TooOften { wait } => Kind::TooOften(*wait),
    }
}

type Access = ([u8; 32], String, u64, [u8; 32], Origin);

/// All that is stored, as numbers.
#[derive(Debug, PartialEq)]
pub struct Stored {
    refresh: [Option<([u8; 32], u64)>; 2],
    access: Vec<Access>,
    spent: Vec<([u8; 32], u64, u64)>,
}

#[derive(Clone)]
pub struct Store {
    pub tokens: Tokens,
    pub spent: Vec<SpentToken>,
    pub now: u64,
    pub rules: Rules,
}

impl Store {
    pub fn new() -> Self {
        Self {
            tokens: Tokens::new(AccountId([1; 16]), DeviceId([2; 16])),
            spent: Vec::new(),
            now: NOW,
            rules: RULES,
        }
    }

    /// A device that has just logged in.
    pub fn logged_in() -> (Self, Pair) {
        let mut store = Self::new();
        let pair = store.login();
        (store, pair)
    }

    pub fn keep<T>(&mut self, step: Step<T>) -> T {
        let stored = step.store(|tokens, spent| {
            self.tokens = tokens;
            match spent {
                SpentChange::Keep => {}
                SpentChange::Add(token) => self.spent.push(token),
                SpentChange::ForgetAll => self.spent.clear(),
            }
            Ok::<_, Infallible>(())
        });
        stored.unwrap()
    }

    /// Drops what has expired, as the caller may do in any transaction of the device.
    pub fn prune(&mut self) {
        let now = self.now;
        let lives = |token: &RefreshToken| now < token.end;
        self.tokens.newest = self.tokens.newest.filter(lives);
        self.tokens.replaced = self.tokens.replaced.filter(lives);
        self.tokens.access.retain(|token| now < token.end);
        self.spent.retain(|token| now < token.end);
    }

    fn spent(&self, token: &TokenHash) -> Option<SpentToken> {
        self.spent
            .iter()
            .find(|spent| spent.sha256.0 == token.0)
            .copied()
    }

    pub fn login(&mut self) -> Pair {
        let step = self
            .tokens
            .clone()
            .login("key-1", self.now, &self.rules)
            .unwrap();
        self.keep(step)
    }

    pub fn judge(&self, token: &str) -> Judgment {
        let sent = TokenHash::of(token);
        self.tokens
            .judge(&sent, self.spent(&sent).as_ref(), self.now, &self.rules)
    }

    pub fn answer(&mut self, token: &str) -> Refreshed {
        let hash = TokenHash::of(token);
        let spent = self.spent(&hash);
        let step = self
            .tokens
            .clone()
            .refresh(&hash, spent.as_ref(), "key-1", self.now, &self.rules)
            .unwrap();
        self.keep(step)
    }

    /// A refresh that must give a pair.
    pub fn refresh(&mut self, token: &str) -> Pair {
        match self.answer(token) {
            Refreshed::Pair(pair) => pair,
            other => panic!("no pair: {:?}", kind(&other)),
        }
    }

    pub fn kind(&mut self, token: &str) -> Kind {
        kind(&self.answer(token))
    }

    pub fn uses(&mut self, token: &str) -> bool {
        let step = self
            .tokens
            .clone()
            .use_access(&TokenHash::of(token), self.now);
        self.keep(step).is_ok()
    }

    pub fn logout(&mut self, token: &str) -> bool {
        let step = self.tokens.clone().logout(&TokenHash::of(token), self.now);
        self.keep(step).is_ok()
    }

    pub fn change_password(&mut self) {
        self.tokens = self.tokens.clone().password_changed();
    }

    pub fn origin(&self, token: &str) -> Option<Origin> {
        let token = self.tokens.access(&TokenHash::of(token), self.now)?;
        Some(token.origin)
    }

    pub fn stored(&self) -> Stored {
        let access = self.tokens.access.iter();
        Stored {
            refresh: [self.tokens.newest, self.tokens.replaced]
                .map(|token| token.map(|token| (token.sha256.0, token.end))),
            access: access
                .map(|token| {
                    let jkt = token.jkt.clone();
                    (token.sha256.0, jkt, token.end, token.pair.0, token.origin)
                })
                .collect(),
            spent: self
                .spent
                .iter()
                .map(|token| (token.sha256.0, token.end, token.since))
                .collect(),
        }
    }

    /// The answer to this token, which must change nothing.
    pub fn unchanged(&mut self, token: &str) -> Kind {
        let before = self.stored();
        let kind = self.kind(token);
        assert_eq!(self.stored(), before);
        kind
    }
}
