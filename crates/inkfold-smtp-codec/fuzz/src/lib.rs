#![forbid(unsafe_code)]
//! The fuzz targets drive the framer with the session of the integration tests and judge it by their
//! reference. `SPEC.md` says how to run one. Every target starts from `seeds/`, the smuggling corpus.

#[path = "../../tests/framer/reference.rs"]
pub mod reference;
#[path = "../../tests/framer/session.rs"]
pub mod session;

/// The first byte says how the rest is cut.
pub fn cut(data: &[u8]) -> (usize, &[u8]) {
    data.split_first()
        .map_or((1, data), |(size, rest)| (usize::from(*size).max(1), rest))
}

/// Whether the framer stopped with an error, and which.
pub fn error(log: &[String]) -> Option<&str> {
    log.last()?.strip_prefix("error: ")
}
