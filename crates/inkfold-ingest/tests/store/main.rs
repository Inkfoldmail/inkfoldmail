#![forbid(unsafe_code)]
//! [`Ingest`] on the real store and the real pool (card T17a), joined as `vault-core` will join them. Failures come from
//! the pool's side of that joint; nothing here stands in for the store.

// `cfg(test)` is always on here. Clippy allows `unwrap` in a helper only where it sees that.
#[cfg(test)]
mod bound;
#[cfg(test)]
mod pushed;
#[cfg(test)]
mod refused;
#[cfg(test)]
mod stored;
#[cfg(test)]
mod vault;
