//! The routing record of spec B5.2, step 4: 39 bytes, as SCR-047 fixes them. They are the associated data of
//! the sealed envelope. **Not reviewed by a cryptographer.**
//!
//! This is no JSON type: it has neither `Serialize` nor `Deserialize`, and the duties of the types that
//! [`crate::read`] reads are not its own.

use core::fmt;

use crate::Budget;

const VERSION: u8 = 0x01;

/// What the vault may know of a message. Any two ids and any hour are allowed here: a rule about which are
/// plausible belongs above this type.
///
/// **Whoever stores the bytes of a record keeps them as they came.** Nobody encodes a record again in order
/// to open or check an envelope: that would hide a difference.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RoutingRecord {
    /// In the order in which the text form of the UUID shows the bytes.
    pub account_uuid: [u8; 16],
    pub mailbox_hint: Mailbox,
    /// Whole hours since 1970-01-01 00:00 UTC, rounded down.
    pub received_hour: u32,
    pub size_bucket: SizeBucket,
    pub delivery_id: [u8; 16],
}

/// Where a message goes first. The numbers are those of the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mailbox {
    Inbox = 0x00,
    Junk = 0x01,
}

/// The number of a padding bucket: 0 for 4 KiB, then one more for each bucket of spec B5.2 step 5, to 7 for
/// 64 MiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizeBucket(u8);

/// Why there is no record. None of them carries anything from the input (INV-7). The reader stops at the
/// first that applies, in this order, but looks for an empty input before the version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutingError {
    /// The input is longer than [`Budget::bytes`]. Nothing was read.
    OverBudget,
    /// The first byte is not `0x01`, whatever the length.
    UnknownVersion,
    /// The input is empty or ends inside the record.
    CutShort,
    /// The input goes on behind the record.
    LeftOver,
    /// The mailbox is neither Inbox nor Junk.
    UnknownMailbox,
    /// The number of the bucket is above 7.
    UnknownBucket,
}

impl RoutingRecord {
    /// The bytes of the record.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 39] {
        let mut bytes = [0; 39];
        let fields = [VERSION]
            .into_iter()
            .chain(self.account_uuid)
            .chain([self.mailbox_hint as u8])
            .chain(hour_to_bytes(self.received_hour))
            .chain([self.size_bucket.0])
            .chain(self.delivery_id);
        for (byte, value) in bytes.iter_mut().zip(fields) {
            *byte = value;
        }
        bytes
    }

    /// Reads a record. It takes the length of the input out of `budget.bytes`, also when it then fails,
    /// unless the error is [`RoutingError::OverBudget`], which takes nothing. `items` and `depth` play no
    /// part.
    ///
    /// # Errors
    ///
    /// Any [`RoutingError`].
    pub fn read(input: &[u8], budget: &mut Budget) -> Result<Self, RoutingError> {
        let left = budget.bytes.checked_sub(input.len());
        budget.bytes = left.ok_or(RoutingError::OverBudget)?;

        // The version comes before the length: another version may have another length.
        let (&version, rest) = input.split_first().ok_or(RoutingError::CutShort)?;
        if version != VERSION {
            return Err(RoutingError::UnknownVersion);
        }
        let (&account_uuid, rest) = rest.split_first_chunk().ok_or(RoutingError::CutShort)?;
        let (&[mailbox, h0, h1, h2, h3, bucket], rest) =
            rest.split_first_chunk().ok_or(RoutingError::CutShort)?;
        let (&delivery_id, rest) = rest.split_first_chunk().ok_or(RoutingError::CutShort)?;
        if !rest.is_empty() {
            return Err(RoutingError::LeftOver);
        }
        Ok(Self {
            account_uuid,
            mailbox_hint: [Mailbox::Inbox, Mailbox::Junk]
                .into_iter()
                .find(|known| *known as u8 == mailbox)
                .ok_or(RoutingError::UnknownMailbox)?,
            received_hour: hour_from_bytes([h0, h1, h2, h3]),
            size_bucket: SizeBucket::try_from(bucket)?,
            delivery_id,
        })
    }
}

// The one place with the byte order of the record (SCR-047, decision 1).
const fn hour_to_bytes(hour: u32) -> [u8; 4] {
    hour.to_be_bytes()
}
const fn hour_from_bytes(bytes: [u8; 4]) -> u32 {
    u32::from_be_bytes(bytes)
}

impl SizeBucket {
    /// 0 to 7.
    #[must_use]
    pub const fn number(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for SizeBucket {
    type Error = RoutingError;

    fn try_from(number: u8) -> Result<Self, RoutingError> {
        if number > 7 {
            return Err(RoutingError::UnknownBucket);
        }
        Ok(Self(number))
    }
}

/// Shows no field: the record names an account (INV-7).
impl fmt::Debug for RoutingRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoutingRecord").finish_non_exhaustive()
    }
}

impl fmt::Display for RoutingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OverBudget => "the routing record is longer than the budget allows",
            Self::UnknownVersion => "the routing record has an unknown version",
            Self::CutShort => "the routing record is cut short",
            Self::LeftOver => "the routing record has bytes left over",
            Self::UnknownMailbox => "the routing record names an unknown mailbox",
            Self::UnknownBucket => "the number is not that of a size bucket",
        })
    }
}

impl core::error::Error for RoutingError {}
