//! What the public interface cannot show: the reader of the lists before the first item, and what is missing
//! from the public types.

use std::marker::PhantomData;

use serde::de::value::Error;
use serde::de::{DeserializeSeed, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use super::{
    Address, Attachment, AuthResults, CheckResult, Cut, List, Marks, Plaintext, Policy, Signature,
    room,
};

/// Announces a count and must never be asked for an item.
struct NoItems(Option<usize>);

impl<'de> SeqAccess<'de> for NoItems {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        _: T,
    ) -> Result<Option<T::Value>, Error> {
        panic!("an item was asked for")
    }

    fn size_hint(&self) -> Option<usize> {
        self.0
    }
}

/// It cannot see a small reservation made elsewhere: an allocator that counts needs `unsafe`.
#[test]
fn inv_5_a_count_over_the_limit_reads_no_item_and_reserves_nothing() {
    for announced in [Some(17), Some(usize::MAX), None] {
        let list = List::<&str, 16>(PhantomData);
        assert!(list.visit_seq(NoItems(announced)).is_err(), "{announced:?}");
        assert_eq!(room(announced, 16), None);
    }
    assert_eq!(room(Some(0), 16), Some(0));
    assert_eq!(room(Some(16), 16), Some(16));
}

/// Has two answers for a type that `serde` can read or write, so that naming it for one does not compile.
trait NoSerde<Which> {
    fn holds() {}
}
impl<T> NoSerde<()> for T {}
impl<T: Serialize> NoSerde<u8> for T {}
impl<T: Deserialize<'static>> NoSerde<[u8; 1]> for T {}

/// Else another crate could go around the budget and the checks of `read`. The compiler is the test.
#[test]
fn no_public_type_can_be_read_or_written_by_serde_alone() {
    <Plaintext as NoSerde<_>>::holds();
    <Address as NoSerde<_>>::holds();
    <Attachment as NoSerde<_>>::holds();
    <AuthResults as NoSerde<_>>::holds();
    <Signature as NoSerde<_>>::holds();
    <CheckResult as NoSerde<_>>::holds();
    <Policy as NoSerde<_>>::holds();
    <Cut as NoSerde<_>>::holds();
    <Marks as NoSerde<_>>::holds();
}
