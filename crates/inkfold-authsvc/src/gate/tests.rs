//! The acceptance tests of card T22b4. The stores are fakes that run the real rules of `tokens`, `login` and
//! `opaque`, and the proofs are signed here with test keys.

use super::*;

mod changes;
mod fixture;
mod login;
mod order;
mod password;
mod refresh;
mod with_token;
