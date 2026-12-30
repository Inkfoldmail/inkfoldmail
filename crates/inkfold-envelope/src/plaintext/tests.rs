//! The reader of the lists by itself: what it does before the first item.

use std::marker::PhantomData;

use serde::de::value::Error;
use serde::de::{DeserializeSeed, SeqAccess, Visitor};

use super::{List, room};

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
