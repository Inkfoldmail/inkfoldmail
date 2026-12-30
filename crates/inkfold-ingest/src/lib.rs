#![forbid(unsafe_code)]
//! EVP server side and the commit protocol (M-4) (spec B4). So far one record in work (card T17b2): the check of its
//! `Deliver`, its four parts, the four places of an edge key, and the thread that calls the store. The call itself is
//! card T17a's, the loop of a link card T17b3's.

mod body;
mod check;
mod link;
mod work;

pub use body::Parts;
pub use check::Checked;
pub use link::{End, Notice, Port, Times, serve};
pub use work::{Begun, Ending, Outcome, Take, Why, Work};
