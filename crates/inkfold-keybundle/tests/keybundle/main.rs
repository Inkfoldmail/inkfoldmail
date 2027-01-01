#![forbid(unsafe_code)]
//! The bytes of a `KeyBundle` and the edge's check with the real reader, through the public interface only: the tests
//! that SCR-049 lists. Test 2, the published signatures, is in `inkfold-crypto`; test 19 is the fuzz target.
//!
//! `cfg(test)` is always on here. Clippy allows `unwrap` in helpers only where it sees that.

#[cfg(test)]
mod budget;
#[cfg(test)]
mod check;
#[cfg(test)]
mod device_list;
#[cfg(test)]
mod example;
#[cfg(test)]
mod held;
#[cfg(test)]
mod layout;
#[cfg(test)]
mod pair;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod signature;
#[cfg(test)]
mod support;
#[cfg(test)]
mod writer;
