//! The HTTP connection of the vault: the paths and the refusals (card T20c1), and bodies held in memory under the
//! install's ceiling (card T20c2). SCR-060, decisions 1 to 4. The check of the caller and the work are traits; only
//! the tests have them yet.

mod answer;
mod body;
mod ceiling;
mod io;
mod path;
mod serve;
#[cfg(test)]
mod tests;
