//! The member's calls that read mail (card T19a1; SCR-061, sections 1 to 4), and what they share.
//!
//! No handler here asks who calls or opens anything: each gets the handle of the caller's own account (INV-11).
//! Nothing here is logged, and no error says more than its name (INV-7).

use std::collections::BTreeSet;

use inkfold_wire::{Error, Given, MethodErrorType};

pub(crate) mod changes;
pub(crate) mod email;
pub(crate) mod list;
pub(crate) mod mailbox;
pub(crate) mod set_email;
pub(crate) mod set_mailbox;

/// Why `into_type` refused: the arguments do not fit.
fn invalid(_: Error) -> MethodErrorType {
    MethodErrorType::InvalidArguments
}

/// An answer that cannot be written.
fn unwritable(_: Error) -> MethodErrorType {
    MethodErrorType::ServerFail
}

/// Which members of an object go into an answer: all of them if `properties` is absent or `null` (SCR-061, 1.3).
fn wanted<P: PartialEq>(properties: Given<Vec<P>>) -> impl Fn(P) -> bool {
    move |property| match &properties {
        Given::Value(asked) => asked.contains(&property),
        Given::Absent | Given::Null => true,
    }
}

/// The ids of a `/get` once each, ascending: the order of `list` and of `notFound`.
fn in_order<Id: Ord>(ids: Vec<Id>) -> BTreeSet<Id> {
    ids.into_iter().collect()
}

/// A stored value in its type on the wire. One that has no form there is a fault of ours.
fn on_wire<T: TryFrom<S>, S>(stored: S) -> Result<T, MethodErrorType> {
    T::try_from(stored).map_err(|_| MethodErrorType::ServerFail)
}

#[cfg(test)]
mod tests {
    use inkfold_wire::{EmailId, MailboxId, State, UnsignedInt};

    use super::*;

    #[test]
    fn the_most_of_a_page_and_of_a_thread() {
        assert_eq!(changes::MOST.get(), 4_096);
        assert_eq!(list::THREAD.get(), 1_024);
    }

    /// A number out of range cannot be stored without SQL, so the conversions are asked here.
    #[test]
    fn a_stored_number_without_a_form_is_our_fault() {
        let fault = Some(MethodErrorType::ServerFail);
        assert_eq!(on_wire::<EmailId, i64>(0).err(), fault);
        assert_eq!(on_wire::<MailboxId, i64>(-1).err(), fault);
        assert_eq!(on_wire::<State, i64>(-1).err(), fault);
        assert_eq!(on_wire::<UnsignedInt, u64>(1 << 53).err(), fault);
        assert_eq!(on_wire::<u64, i64>(-1).err(), fault);
        assert_eq!(on_wire::<EmailId, i64>(1).map(EmailId::get), Ok(1));
    }
}
