#![forbid(unsafe_code)]
//! EVP server side and the commit protocol (M-4) (spec B4). So far one record in work (card T17b2): the check of its
//! `Deliver`, its four parts, the four places of an edge key, and the thread that calls the store. The call itself is
//! [`Ingest`] (card T17a), the loop of one link is [`serve`] (card T17b3), and the links of all
//! edges are [`Links`] (card T17b4).

mod body;
mod check;
mod link;
mod links;
mod store;
mod work;

pub use body::Parts;
pub use check::Checked;
pub use link::{End, Notice, OutSaid, OutSaidCode, OwnFrame, OwnLink, Port, Times, serve};
pub use links::{Links, LinksNotice, Listen, Own, Terms};
pub use store::Ingest;
pub use work::{Begun, Ending, Outcome, Take, Why, Work};
