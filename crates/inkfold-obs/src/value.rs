//! The types a log field or a metric label may have.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// How a value is written into a log line. Hidden, which is what seals [`LogSafe`].
pub trait Render {
    /// # Errors
    /// When `f` fails.
    fn render(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result;
}

/// The variant's name. Hidden, which is what seals [`LabelValue`].
pub trait Named {
    fn name(&self) -> &'static str;
}

/// Writes `bytes` in hexadecimal.
///
/// # Errors
/// When `f` fails.
pub fn hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
}

/// A type whose values may appear in a log line.
///
/// Other crates opt a type in with [`claim_carries_no_mail_data!`](crate::claim_carries_no_mail_data)
/// and in no other way:
///
/// ```compile_fail,E0277
/// struct Subject(String);
/// impl inkfold_obs::LogSafe for Subject {}
/// ```
///
/// This compiles; each example after it changes one thing and is refused.
///
/// ```
/// inkfold_obs::info!("accepted", peer = "a static text");
/// ```
///
/// A `String`:
///
/// ```compile_fail,E0277
/// inkfold_obs::info!("accepted", peer = String::from("a"));
/// ```
///
/// A formatted string, as a value and as the message:
///
/// ```compile_fail,E0277
/// inkfold_obs::info!("accepted", peer = format!("{}", 1));
/// ```
///
/// ```compile_fail,E0015
/// inkfold_obs::info!(format!("{}", 1).leak(), peer = "a static text");
/// ```
///
/// Text that is not `'static`, as a value and as the message:
///
/// ```compile_fail,E0597
/// let owned = String::from("a");
/// inkfold_obs::info!("accepted", peer = owned.as_str());
/// ```
///
/// ```compile_fail,E0435
/// let message: &str = "accepted";
/// inkfold_obs::info!(message, peer = "a static text");
/// ```
///
/// A full IP address:
///
/// ```compile_fail,E0277
/// inkfold_obs::info!("accepted", peer = std::net::IpAddr::from([203, 0, 113, 77]));
/// ```
///
/// Bytes and a path:
///
/// ```compile_fail,E0277
/// inkfold_obs::info!("accepted", peer = b"a".as_slice());
/// ```
///
/// ```compile_fail,E0277
/// inkfold_obs::info!("accepted", peer = std::path::Path::new("a"));
/// ```
pub trait LogSafe: Render {}

/// A type whose values may be a metric label: an enum without fields that opted in with
/// [`claim_carries_no_mail_data!`](crate::claim_carries_no_mail_data).
pub trait LabelValue: Named {}

macro_rules! log_safe_as_displayed {
    ($($type:ty)*) => {$(
        impl LogSafe for $type {}
        impl Render for $type {
            fn render(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }
    )*};
}

log_safe_as_displayed! { u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize bool &'static str }

impl LogSafe for Duration {}
/// Seconds, with nine decimals.
impl Render for Duration {
    fn render(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:09}", self.as_secs(), self.subsec_nanos())
    }
}

/// A value that must not be logged. It prints as `[redacted]`.
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// The value itself. Every call is a place where it can leak.
    pub const fn expose_redacted(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl<T> LogSafe for Redacted<T> {}
impl<T> Render for Redacted<T> {
    fn render(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The /24 of an IPv4 address or the /64 of an IPv6 address. The rest of the address is not kept.
#[derive(Clone, Copy, Debug)]
pub struct IpPrefix(IpAddr);

impl From<IpAddr> for IpPrefix {
    /// An IPv4 address written as IPv6 (`::ffff:a.b.c.d`) counts as IPv4.
    fn from(ip: IpAddr) -> Self {
        Self(match ip.to_canonical() {
            IpAddr::V4(ip) => Ipv4Addr::from_bits(ip.to_bits() & (!0 << 8)).into(),
            IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & (!0 << 64)).into(),
        })
    }
}

impl LogSafe for IpPrefix {}
impl Render for IpPrefix {
    fn render(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.0, if self.0.is_ipv4() { 24 } else { 64 })
    }
}

/// Defines a type and claims that its values never carry mail data, which makes it [`LogSafe`].
///
/// It takes an enum without fields, which prints as the variant's name and is a [`LabelValue`] too, or
/// a named wrapper of at most 32 random bytes or of the bytes of a UUID, which prints in hexadecimal.
///
/// ```
/// inkfold_obs::claim_carries_no_mail_data! {
///     pub enum EndKind { Quit, TimedOut }
/// }
/// inkfold_obs::claim_carries_no_mail_data! {
///     pub struct DeliveryId([u8; 16]);
/// }
/// inkfold_obs::info!("ended", kind = EndKind::Quit, delivery = DeliveryId([0; 16]));
/// ```
///
/// A variant with a field, and a wrapper of text, are refused. These two examples name no error code,
/// because "no rules expected this token" has none, so they would pass for another error too:
///
/// ```compile_fail
/// inkfold_obs::claim_carries_no_mail_data! {
///     pub enum EndKind { Quit, TimedOut(String) }
/// }
/// ```
///
/// ```compile_fail
/// inkfold_obs::claim_carries_no_mail_data! {
///     pub struct DeliveryId(String);
/// }
/// ```
///
/// So are more than 32 bytes, which could hold an address:
///
/// ```
/// inkfold_obs::claim_carries_no_mail_data! { pub struct Digest([u8; 32]); }
/// ```
///
/// ```compile_fail,E0080
/// inkfold_obs::claim_carries_no_mail_data! { pub struct Digest([u8; 33]); }
/// ```
///
/// `u8` is the primitive type, whatever the caller calls `u8`:
///
/// ```compile_fail,E0308
/// mod shadow {
///     pub struct u8(pub String);
///     impl std::fmt::LowerHex for u8 {
///         fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///             f.write_str(&self.0)
///         }
///     }
/// }
/// mod caller {
///     use super::shadow::u8;
///     inkfold_obs::claim_carries_no_mail_data! { pub struct Id(pub [u8; 1]); }
/// }
/// # fn main() {
/// inkfold_obs::info!("m", id = caller::Id([shadow::u8(String::from("a"))]));
/// # }
/// ```
#[macro_export]
macro_rules! claim_carries_no_mail_data {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident { $($(#[$variant_meta:meta])* $variant:ident),+ $(,)? }
    ) => {
        $(#[$meta])*
        $vis enum $name { $($(#[$variant_meta])* $variant),+ }

        impl $crate::LabelValue for $name {}
        impl $crate::__private::Named for $name {
            fn name(&self) -> &'static $crate::__private::core::primitive::str {
                match self { $(Self::$variant => $crate::__private::core::stringify!($variant)),+ }
            }
        }
        impl $crate::LogSafe for $name {}
        impl $crate::__private::Render for $name {
            fn render(&self, f: &mut $crate::__private::core::fmt::Formatter<'_>) -> $crate::__private::core::fmt::Result {
                $crate::__private::core::fmt::Formatter::write_str(f, $crate::__private::Named::name(self))
            }
        }
    };
    ($(#[$meta:meta])* $vis:vis struct $name:ident($bytes_vis:vis [u8; $len:expr]);) => {
        $(#[$meta])*
        $vis struct $name($bytes_vis [$crate::__private::core::primitive::u8; $len]);

        const _: () = $crate::__private::core::assert!($len <= 32, "a wrapper of random bytes has at most 32 bytes");

        impl $crate::LogSafe for $name {}
        impl $crate::__private::Render for $name {
            fn render(&self, f: &mut $crate::__private::core::fmt::Formatter<'_>) -> $crate::__private::core::fmt::Result {
                $crate::__private::hex(&self.0, f)
            }
        }
    };
}
