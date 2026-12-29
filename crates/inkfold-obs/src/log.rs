//! The log macros, the one function behind them, and the sink.

use std::fmt::{self, Write as _};
use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::span;
use tracing::{Event, Level as TracingLevel, Metadata, Subscriber};

use crate::LogSafe;

/// Marks the events of this crate, together with this module's path, since any library can name a
/// target. The sink drops every other event: libraries such as rustls log through `tracing` too, and
/// nothing checks what they put into an event.
const TARGET: &str = "inkfold_obs::door";

#[doc(hidden)]
#[macro_export]
macro_rules! __log {
    ($level:ident, $message:expr $(, $key:ident = $value:expr)* $(,)?) => {
        $crate::__private::event(
            $crate::__private::Level::$level,
            const { $message },
            &[$(($crate::__private::core::stringify!($key), &$value)),*],
        )
    };
}

macro_rules! level_macros {
    ($d:tt $($name:ident $level:ident)*) => {$(
        /// Logs a constant message and `key = value` pairs, each value [`LogSafe`](crate::LogSafe).
        #[macro_export]
        macro_rules! $name {
            ($d($d args:tt)+) => { $d crate::__log!($level, $d($d args)+) };
        }
    )*};
}

level_macros! { $ error Error warn Warn info Info debug Debug trace Trace }

#[derive(Clone, Copy)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

pub fn event(level: Level, message: &'static str, fields: &[(&'static str, &dyn LogSafe)]) {
    let body = Body { message, fields };
    match level {
        Level::Error => tracing::error!(target: TARGET, "{body}"),
        Level::Warn => tracing::warn!(target: TARGET, "{body}"),
        Level::Info => tracing::info!(target: TARGET, "{body}"),
        Level::Debug => tracing::debug!(target: TARGET, "{body}"),
        Level::Trace => tracing::trace!(target: TARGET, "{body}"),
    }
}

struct Body<'a> {
    message: &'static str,
    fields: &'a [(&'static str, &'a dyn LogSafe)],
}

impl fmt::Display for Body<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "message=\"{}\"", self.message.escape_default())?;
        for (key, value) in self.fields {
            f.write_char(' ')?;
            for c in key.chars() {
                f.write_char(if c.is_ascii_alphanumeric() { c } else { '_' })?;
            }
            f.write_str("=\"")?;
            write!(Escaped(f), "{}", Shown(*value))?;
            f.write_char('"')?;
        }
        Ok(())
    }
}

struct Shown<'a>(&'a dyn LogSafe);

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.render(f)
    }
}

/// Lets only printable ASCII through, with quotes and backslashes escaped.
struct Escaped<'a, 'b>(&'a mut fmt::Formatter<'b>);

impl fmt::Write for Escaped<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        write!(self.0, "{}", text.escape_default())
    }
}

/// Writes the events of the whole process to `writer`, one line for each:
///
/// ```text
/// time="1798416000.123" level="INFO" program="edge-smtpd" message="session ended" count="3"
/// ```
///
/// The first four fields always come first and in this order, so a field of the caller that has one of
/// their names is still told apart. The time is Unix time. Every value is quoted, and inside the quotes
/// everything but printable ASCII is escaped as in a Rust string (`\"`, `\\`, `\'`, `\n`, `\u{2028}`).
/// In a key, everything but ASCII letters and digits becomes `_`.
///
/// Before this call, events go nowhere.
///
/// # Errors
/// When the process has a sink already.
pub fn log_to(
    program: &'static str,
    writer: impl io::Write + Send + 'static,
) -> Result<(), SinkAlreadyInstalled> {
    tracing::subscriber::set_global_default(Sink {
        program,
        writer: Mutex::new(writer),
    })
    .map_err(|_| SinkAlreadyInstalled)
}

/// The process has a log sink already.
#[derive(Clone, Copy, Debug)]
pub struct SinkAlreadyInstalled;

impl fmt::Display for SinkAlreadyInstalled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a log sink is already installed")
    }
}

impl std::error::Error for SinkAlreadyInstalled {}

fn start_of_line(program: &str, level: TracingLevel) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!(
        "time=\"{}.{:03}\" level=\"{level}\" program=\"{}\" ",
        now.as_secs(),
        now.subsec_millis(),
        program.escape_default(),
    )
}

/// A line in the format of [`log_to`] that does not come from an event.
pub(crate) fn whole_line(
    program: &str,
    level: TracingLevel,
    message: &'static str,
    fields: &[(&'static str, &dyn LogSafe)],
) -> String {
    let start = start_of_line(program, level);
    format!("{start}{}\n", Body { message, fields })
}

struct Sink<W> {
    program: &'static str,
    writer: Mutex<W>,
}

impl<W: io::Write + Send + 'static> Subscriber for Sink<W> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target() == TARGET && metadata.module_path() == Some(module_path!())
    }

    fn event(&self, event: &Event<'_>) {
        let mut line = start_of_line(self.program, *event.metadata().level());
        event.record(&mut Line(&mut line));
        line.push('\n');
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        // A log line that cannot be written has nowhere to be reported.
        writer
            .write_all(line.as_bytes())
            .and_then(|()| writer.flush())
            .ok();
    }

    // This crate opens no spans, and `enabled` refuses those of others.
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

struct Line<'a>(&'a mut String);

impl Visit for Line<'_> {
    /// An event of this crate has one field, a [`Body`], which is escaped already.
    fn record_debug(&mut self, _: &Field, body: &dyn fmt::Debug) {
        // Writing to a `String` does not fail.
        write!(self.0, "{body:?}").ok();
    }
}
