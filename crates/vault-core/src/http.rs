//! The HTTP connection of the vault: the paths, and every refusal that needs no byte of a body (card T20c1,
//! SCR-060, decisions 1, 3 and 4). The check of the caller and the work are traits; only the tests have them yet.

mod answer;
mod io;
mod path;
mod serve;
#[cfg(test)]
mod tests;
