//! From the signed text to a structure: one pass that counts, then `toml` (SCR-033, decision 1).
//!
//! The pass exists for two reasons. `toml` has limits of its own that multiply, 80 levels of 80 parts each. And a
//! derived reader takes an array where a structure is meant, its fields by position, so one meaning would have two texts.

use serde::de::DeserializeOwned;
use toml_parser::decoder::Encoding;
use toml_parser::parser::{EventReceiver, parse_document};
use toml_parser::{ErrorSink, Source, Span};

use crate::load::Error;

#[cfg(test)]
mod tests;

/// What one file may use (INV-5). The numbers are SCR-033's, but the items are SCR-004's, part b, K1.
struct Budget {
    /// Each part of a key, each table header, each value and each element of an array.
    items: usize,
    /// The parts of one key or header.
    parts: usize,
    /// Arrays and inline tables open at once.
    open: usize,
}

const BUDGET: Budget = Budget {
    items: 2_048,
    parts: 4,
    open: 4,
};

/// Where a schema has a list. Anywhere else `[` as a value and `[[…]]` are refused. Only bare words count.
pub(crate) struct Lists {
    /// The last part of a key whose value may be an array.
    pub(crate) arrays: &'static [&'static str],
    /// The whole header of a list of tables, in parts.
    pub(crate) tables: &'static [&'static [&'static str]],
}

/// Reads `text`, which has a good signature, as a `T`.
pub(crate) fn parse<T: DeserializeOwned>(text: &[u8], lists: &Lists) -> Result<T, Error> {
    let text = str::from_utf8(text).map_err(|_| Error::Shape)?;
    check(text, lists)?;
    // The error of `toml` quotes the file, so it ends here (INV-7).
    toml::from_str(text).map_err(|_| Error::Shape)
}

/// Refuses what is over the budget, and then a list where `lists` has none. It builds no structure, and it says nothing
/// about a syntax error: that is `toml`'s to find.
fn check(text: &str, lists: &Lists) -> Result<(), Error> {
    let source = Source::new(text);
    let tokens = source.lex().into_vec();
    let mut pass = Pass {
        source,
        lists,
        left: BUDGET,
        over: false,
        unlisted: 0,
        key: Vec::new(),
        after_dot: false,
        after_equals: false,
    };
    parse_document(&tokens, &mut pass, &mut ());
    if pass.over {
        Err(Error::Budget)
    } else if pass.unlisted > 0 {
        Err(Error::Shape)
    } else {
        Ok(())
    }
}

struct Pass<'a> {
    source: Source<'a>,
    lists: &'a Lists,
    left: Budget,
    over: bool,
    /// Lists where the schema has none. A `[[` counts until its header is complete and is a listed one.
    unlisted: usize,
    /// The parts of the last key or header, `None` for a quoted one.
    key: Vec<Option<&'a str>>,
    after_dot: bool,
    /// The next value is the one of `key`, and not an element of an array.
    after_equals: bool,
}

impl Pass<'_> {
    fn item(&mut self) {
        take(&mut self.left.items, &mut self.over);
    }

    /// Whether the parser may go in: it calls itself for each level, so past the budget it must not.
    fn open(&mut self) -> bool {
        self.item();
        take(&mut self.left.open, &mut self.over);
        !self.over
    }

    fn close(&mut self) {
        self.left.open += 1;
    }
}

fn take(left: &mut usize, over: &mut bool) {
    match left.checked_sub(1) {
        Some(less) => *left = less,
        None => *over = true,
    }
}

impl EventReceiver for Pass<'_> {
    fn std_table_open(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.item();
    }

    fn array_table_open(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.item();
        self.unlisted += 1;
    }

    fn array_table_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        let header = |parts: &&[&str]| parts.iter().map(|part| Some(*part)).eq(self.key.clone());
        if self.lists.tables.iter().any(header) {
            self.unlisted = self.unlisted.saturating_sub(1);
        }
    }

    fn simple_key(&mut self, span: Span, quoted: Option<Encoding>, _: &mut dyn ErrorSink) {
        self.item();
        if !core::mem::take(&mut self.after_dot) {
            self.key.clear();
        }
        if self.key.len() == self.left.parts {
            self.over = true;
            return;
        }
        let word = self.source.get(span).map(|raw| raw.as_str());
        self.key.push(word.filter(|_| quoted.is_none()));
    }

    fn key_sep(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.after_dot = true;
    }

    fn key_val_sep(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.after_equals = true;
    }

    fn scalar(&mut self, _: Span, _: Option<Encoding>, _: &mut dyn ErrorSink) {
        self.item();
        self.after_equals = false;
    }

    fn inline_table_open(&mut self, _: Span, _: &mut dyn ErrorSink) -> bool {
        self.after_equals = false;
        self.open()
    }

    fn inline_table_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.close();
    }

    fn array_open(&mut self, _: Span, _: &mut dyn ErrorSink) -> bool {
        let value = core::mem::take(&mut self.after_equals);
        let word = self.key.last().copied().flatten();
        if !(value && word.is_some_and(|word| self.lists.arrays.contains(&word))) {
            self.unlisted += 1;
        }
        self.open()
    }

    fn array_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.close();
    }
}
