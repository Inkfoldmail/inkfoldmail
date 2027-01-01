//! The HTTP connection of the vault: the paths and the refusals (card T20c1), bodies held in memory under the
//! install's ceiling (card T20c2), uploads and downloads (card T20c3). SCR-060, decisions 1 to 4 and 8. The check of the
//! caller, the work and the store are traits; only the tests have them yet.

pub(crate) mod answer;
pub mod api;
mod body;
mod ceiling;
pub(crate) mod io;
mod joining;
mod open;
pub(crate) mod path;
pub(crate) mod serve;
#[cfg(test)]
mod tests;
/// Card T20d3 starts what listens through it.
#[cfg(feature = "test-install")]
pub(crate) mod tls;
mod transfer;
