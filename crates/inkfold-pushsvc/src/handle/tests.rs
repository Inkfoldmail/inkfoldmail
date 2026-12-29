use core::fmt::{Debug, Display};

use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::*;
use crate::queue::{Due, Push, Queue};

/// Stops the build if the type has one of the traits: `_` then has two answers.
macro_rules! has_none_of {
    ($what:ty: $($unwanted:path),+) => {
        const _: () = {
            trait Ambiguous<A> {
                fn here() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            $({
                #[allow(dead_code)]
                struct Unwanted;
                impl<T: ?Sized + $unwanted> Ambiguous<Unwanted> for T {}
            })+
            let _ = <$what as Ambiguous<_>>::here;
        };
    };
}

// INV-7: nothing that holds a handle can be printed, or copied without the name `copy`.
has_none_of!(Handle: Debug, Display, Clone);
has_none_of!(Push: Debug, Display, Clone);
has_none_of!(Due: Debug, Display, Clone);
has_none_of!(Queue: Debug, Display, Clone);

/// Stops the build if what the box holds is not wiped.
const _: () = {
    const fn wiped_when_dropped<T: ZeroizeOnDrop>() {}
    wiped_when_dropped::<Zeroizing<[u8; HANDLE_LEN]>>();
};

#[test]
fn two_handles_are_equal_only_if_every_byte_is() {
    let bytes = [7; HANDLE_LEN];
    assert!(Handle::new(&bytes) == Handle::new(&bytes));
    for at in 0..HANDLE_LEN {
        let mut other = bytes;
        other[at] ^= 1;
        assert!(Handle::new(&bytes) != Handle::new(&other), "byte {at}");
    }
}

#[test]
fn a_copy_has_the_same_bytes_in_a_place_of_its_own() {
    let bytes: [u8; HANDLE_LEN] = core::array::from_fn(|n| u8::try_from(n).unwrap());
    let handle = Handle::new(&bytes);
    let copy = handle.copy();
    assert!(!core::ptr::eq(handle.bytes(), copy.bytes()));
    drop(handle);
    assert_eq!(*copy.bytes(), bytes);
}
