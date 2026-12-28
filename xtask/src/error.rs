//! What can stop a check from reaching a verdict. A check that hits one of these has failed.

use std::fmt;
use std::path::{Path, PathBuf};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    /// A file or directory could not be read or written.
    Io(PathBuf, std::io::Error),
    /// A command did not start, or exited with a failure.
    Command(String, String),
    /// A command printed JSON of another shape than expected.
    Json(String, serde_json::Error),
    /// A line of a data file in this repository makes no sense.
    Line(&'static str, usize, String),
    /// There is nothing to compare: no base is known, or nothing changed since.
    NoBase(String),
    /// Anything else that makes the input unusable.
    Input(String),
}

impl Error {
    pub fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Self {
        let path = path.to_owned();
        move |source| Self::Io(path, source)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(path, source) => write!(f, "{}: {source}", path.display()),
            Self::Command(command, why) => write!(f, "`{command}`: {why}"),
            Self::Json(command, source) => {
                write!(f, "`{command}` printed unexpected JSON: {source}")
            }
            Self::Line(file, line, why) => write!(f, "{file} line {line}: {why}"),
            Self::NoBase(why) | Self::Input(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}
