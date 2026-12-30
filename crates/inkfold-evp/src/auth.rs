//! The frames between `vault-core`, which asks, and `vault-auth`, which answers (SCR-064, decision 3, and SCR-070,
//! decision 11): the header and the rules of an EVP frame, with other types and limits.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize, Serializer, ser::Error};
use zeroize::Zeroizing;

use crate::frame::{Budget, FrameError, HEADER, Table, Uuid, decode, encode, split};

const FIND_ACCESS: u8 = 0x31;
const FIND_DEVICE: u8 = 0x32;
const FIND_REFRESH: u8 = 0x33;
const USE: u8 = 0x34;
const REFRESH: u8 = 0x35;
const LOG_OUT: u8 = 0x36;
const LOGIN_START: u8 = 0x37;
const LOGIN_FINISH: u8 = 0x38;
const PASSWORD_START: u8 = 0x39;
const PASSWORD_FINISH: u8 = 0x3a;
const REGISTER_START: u8 = 0x3b;
const ENROL: u8 = 0x3c;
const ADD_DEVICE: u8 = 0x3d;
const FIND_RECOVERY: u8 = 0x3e;
const RECOVER: u8 = 0x3f;
const ACCESS: u8 = 0xb1;
const DEVICE: u8 = 0xb2;
const DONE: u8 = 0xb3;
const PAIR: u8 = 0xb4;
const LOGIN_ANSWER: u8 = 0xb5;
const PASSWORD_ANSWER: u8 = 0xb6;
const RECOVERY: u8 = 0xb7;
const WAIT: u8 = 0xbe;
const REFUSED: u8 = 0xbf;

const TO_AUTH: Table = Table {
    limits,
    largest: 289,
    half: 0,
};
const TO_CORE: Table = Table {
    limits,
    largest: 321,
    half: 0x80,
};

/// The smallest and the largest `len` of a type (SCR-064, decision 3; SCR-070, decision 11), or `None` for any other number, the
/// reserved ones included.
fn limits(kind: u8) -> Option<(usize, usize)> {
    match kind {
        FIND_ACCESS | USE | LOG_OUT => Some((34, 43)),
        FIND_DEVICE => Some((17, 17)),
        FIND_REFRESH | REFRESH => Some((50, 59)),
        LOGIN_START => Some((113, 113)),
        LOGIN_FINISH => Some((82, 91)),
        PASSWORD_START => Some((66, 75)),
        PASSWORD_FINISH => Some((226, 235)),
        REGISTER_START => Some((50, 50)),
        ENROL | RECOVER => Some((289, 289)),
        FIND_RECOVERY => Some((33, 33)),
        ACCESS => Some((80, 89)),
        DEVICE => Some((49, 49)),
        DONE => Some((1, 1)),
        PAIR => Some((90, 91)),
        LOGIN_ANSWER => Some((321, 321)),
        ADD_DEVICE | PASSWORD_ANSWER | RECOVERY => Some((65, 65)),
        WAIT => Some((2, 3)),
        REFUSED => Some((2, 2)),
        _ => None,
    }
}

/// A secret, encoded as what it holds and wiped when it is dropped.
mod secret {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::{Zeroize, Zeroizing};

    pub(super) fn serialize<T: Serialize + Zeroize, S: Serializer>(
        secret: &Zeroizing<T>,
        output: S,
    ) -> Result<S::Ok, S::Error> {
        (**secret).serialize(output)
    }

    pub(super) fn deserialize<'de, T: Deserialize<'de> + Zeroize, D: Deserializer<'de>>(
        input: D,
    ) -> Result<Zeroizing<T>, D::Error> {
        T::deserialize(input).map(Zeroizing::new)
    }
}

/// A byte string of exactly 43 bytes, with its length in front. `len` alone lets 42 and 44 pass in one `Pair`.
mod text {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub(super) fn serialize<S: Serializer>(text: &[u8; 43], output: S) -> Result<S::Ok, S::Error> {
        output.serialize_bytes(text)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        input: D,
    ) -> Result<&'de [u8; 43], D::Error> {
        let text = <&[u8]>::deserialize(input)?;
        text.try_into()
            .map_err(|_| D::Error::custom("not 43 bytes"))
    }
}

/// From 1 to 900 seconds. `len` alone lets 16,383 pass. A reader meets this too, since [`decode`] encodes again.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde passes a reference"
)]
fn seconds<S: Serializer>(seconds: &u16, output: S) -> Result<S::Ok, S::Error> {
    if !(1..=900).contains(seconds) {
        return Err(S::Error::custom("out of range"));
    }
    seconds.serialize(output)
}

// The order of the fields below is the order of their bytes. None of these types has a `Debug` (INV-7), and none
// that holds a secret has a `Clone` or an `==`. `now` is seconds since 1970 by `vault-core`, and any value passes.
// A `token` in a request is the SHA-256 of the token's text. `serde` has no form for an array above 32 bytes, so
// the longer ones are arrays of 32-byte arrays.

/// A question about an access token.
#[derive(Serialize, Deserialize)]
pub struct AccessQuestion {
    pub now: u64,
    #[serde(with = "secret")]
    pub token: Zeroizing<[u8; 32]>,
}

/// A question about a refresh token of a device.
#[derive(Serialize, Deserialize)]
pub struct RefreshQuestion {
    pub now: u64,
    pub device: Uuid,
    #[serde(with = "secret")]
    pub token: Zeroizing<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
pub struct LoginStart {
    pub device: Uuid,
    pub ke1: [[u8; 32]; 3],
}

#[derive(Serialize, Deserialize)]
pub struct LoginFinish {
    pub now: u64,
    pub device: Uuid,
    #[serde(with = "secret")]
    pub ke3: Zeroizing<[[u8; 32]; 2]>,
}

#[derive(Serialize, Deserialize)]
pub struct PasswordStart {
    pub now: u64,
    #[serde(with = "secret")]
    pub token: Zeroizing<[u8; 32]>,
    pub request: [u8; 32],
}

#[derive(Serialize, Deserialize)]
pub struct PasswordFinish {
    pub now: u64,
    #[serde(with = "secret")]
    pub token: Zeroizing<[u8; 32]>,
    #[serde(with = "secret")]
    pub upload: Zeroizing<[[u8; 32]; 6]>,
}

/// A start of the password function for a new record.
#[derive(Serialize, Deserialize)]
pub struct RegisterStart {
    pub account: Uuid,
    pub request: [u8; 32],
    /// An enrolment, not a recovery.
    pub first: bool,
}

/// The first record of an account, with its device and its recovery key.
#[derive(Serialize, Deserialize)]
pub struct Enrol {
    pub account: Uuid,
    pub device: Uuid,
    pub pubkey: [u8; 32],
    #[serde(with = "secret")]
    pub upload: Zeroizing<[[u8; 32]; 6]>,
    /// The public key of the recovery.
    pub recovery: [u8; 32],
}

#[derive(Serialize, Deserialize)]
pub struct AddDevice {
    pub account: Uuid,
    pub device: Uuid,
    pub pubkey: [u8; 32],
}

/// A new record in place of the old one, and a new device.
#[derive(Serialize, Deserialize)]
pub struct Recover {
    pub account: Uuid,
    pub device: Uuid,
    pub pubkey: [u8; 32],
    #[serde(with = "secret")]
    pub upload: Zeroizing<[[u8; 32]; 6]>,
    /// The SHA-256 of the body that asked for it.
    pub body: [u8; 32],
}

/// Whose access token it is, and what it may do.
#[derive(Serialize, Deserialize)]
pub struct Access<'a> {
    pub account: Uuid,
    pub device: Uuid,
    /// Nothing here looks into it.
    #[serde(borrow, with = "text")]
    pub jkt: &'a [u8; 43],
    /// Seconds since 1970.
    pub expires: u64,
    pub from_login: bool,
    pub first_use: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Device {
    pub account: Uuid,
    pub pubkey: [u8; 32],
}

/// The only frame with the text of tokens. Nothing here looks into it.
#[derive(Serialize, Deserialize)]
pub struct Pair<'a> {
    #[serde(borrow, with = "text")]
    pub access: &'a [u8; 43],
    #[serde(borrow, with = "text")]
    pub refresh: &'a [u8; 43],
    /// From 1 to 900 seconds.
    #[serde(serialize_with = "seconds")]
    pub expires_in: u16,
}

/// Whose recovery key it is, and the latest recovery. `device` and `body` are all zero if there was none: nothing
/// here looks into them.
#[derive(Serialize, Deserialize)]
pub struct Recovery {
    pub account: Uuid,
    pub device: Uuid,
    /// The SHA-256 of the body that asked for it.
    pub body: [u8; 32],
}

/// The backoff still runs: of this device, or of this account for a [`RegisterStart`].
#[derive(Serialize, Deserialize)]
pub struct Wait {
    /// From 1 to 900.
    #[serde(serialize_with = "seconds")]
    pub seconds: u16,
}

/// The `code` of a refusal by `vault-auth`: one byte. The same numbers mean something else in
/// [`crate::Refusal`] and [`crate::SpoolRefusal`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum AuthRefusal {
    /// Never made, ended, expired, or another device's.
    NotKnown = 1,
    /// Spent at most 120 s ago.
    Spent = 2,
    /// The device must be revoked.
    Reused = 3,
    Malformed = 4,
    LoginFailed = 5,
    NotFromLogin = 6,
    /// Something else is stored there.
    AlreadyStored = 7,
    /// A failure of `vault-auth` itself, which any question can meet.
    Failed = 9,
}

impl From<AuthRefusal> for u8 {
    fn from(code: AuthRefusal) -> Self {
        code as Self
    }
}

impl TryFrom<u8> for AuthRefusal {
    type Error = &'static str;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        match code {
            1 => Ok(Self::NotKnown),
            2 => Ok(Self::Spent),
            3 => Ok(Self::Reused),
            4 => Ok(Self::Malformed),
            5 => Ok(Self::LoginFailed),
            6 => Ok(Self::NotFromLogin),
            7 => Ok(Self::AlreadyStored),
            9 => Ok(Self::Failed),
            _ => Err("unknown code"),
        }
    }
}

/// The questions of `vault-core`.
pub enum CoreToAuth {
    FindAccess(AccessQuestion),
    FindDevice(Uuid),
    FindRefresh(RefreshQuestion),
    Use(AccessQuestion),
    Refresh(RefreshQuestion),
    LogOut(AccessQuestion),
    LoginStart(LoginStart),
    LoginFinish(LoginFinish),
    PasswordStart(PasswordStart),
    PasswordFinish(PasswordFinish),
    RegisterStart(RegisterStart),
    Enrol(Enrol),
    AddDevice(AddDevice),
    /// The public key of a recovery.
    FindRecovery([u8; 32]),
    Recover(Recover),
}

/// The answers of `vault-auth`. Nothing in one says whose it is: [`Self::fits`] finds only an answer of a wrong
/// kind.
#[expect(
    clippy::large_enum_variant,
    reason = "an answer lives as long as one question, and a box would be one more allocation"
)]
pub enum AuthToCore<'a> {
    Access(Access<'a>),
    Device(Device),
    Done,
    Pair(Pair<'a>),
    /// `ke2`.
    LoginAnswer([[u8; 32]; 10]),
    PasswordAnswer([[u8; 32]; 2]),
    Recovery(Recovery),
    Wait(Wait),
    Refused(AuthRefusal),
}

impl CoreToAuth {
    /// The bytes of the largest question, header included: the [`Budget`] for each one.
    pub const LARGEST_FRAME: usize = 4 + TO_AUTH.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before. The caller wipes `input`.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &[u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &TO_AUTH, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            FIND_ACCESS => Self::FindAccess(decode(body)?),
            FIND_DEVICE => Self::FindDevice(decode(body)?),
            FIND_REFRESH => Self::FindRefresh(decode(body)?),
            USE => Self::Use(decode(body)?),
            REFRESH => Self::Refresh(decode(body)?),
            LOG_OUT => Self::LogOut(decode(body)?),
            LOGIN_START => Self::LoginStart(decode(body)?),
            LOGIN_FINISH => Self::LoginFinish(decode(body)?),
            PASSWORD_START => Self::PasswordStart(decode(body)?),
            PASSWORD_FINISH => Self::PasswordFinish(decode(body)?),
            REGISTER_START => Self::RegisterStart(decode(body)?),
            ENROL => Self::Enrol(decode(body)?),
            ADD_DEVICE => Self::AddDevice(decode(body)?),
            FIND_RECOVERY => Self::FindRecovery(decode(body)?),
            RECOVER => Self::Recover(decode(body)?),
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`. The caller wipes `out`, and gives it room for [`Self::LARGEST_FRAME`] bytes
    /// first: a buffer that grows leaves its old memory behind.
    ///
    /// # Errors
    ///
    /// None in practice: every question is within its limits.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::FindAccess(frame) => encode(&TO_AUTH, FIND_ACCESS, frame, out),
            Self::FindDevice(frame) => encode(&TO_AUTH, FIND_DEVICE, frame, out),
            Self::FindRefresh(frame) => encode(&TO_AUTH, FIND_REFRESH, frame, out),
            Self::Use(frame) => encode(&TO_AUTH, USE, frame, out),
            Self::Refresh(frame) => encode(&TO_AUTH, REFRESH, frame, out),
            Self::LogOut(frame) => encode(&TO_AUTH, LOG_OUT, frame, out),
            Self::LoginStart(frame) => encode(&TO_AUTH, LOGIN_START, frame, out),
            Self::LoginFinish(frame) => encode(&TO_AUTH, LOGIN_FINISH, frame, out),
            Self::PasswordStart(frame) => encode(&TO_AUTH, PASSWORD_START, frame, out),
            Self::PasswordFinish(frame) => encode(&TO_AUTH, PASSWORD_FINISH, frame, out),
            Self::RegisterStart(frame) => encode(&TO_AUTH, REGISTER_START, frame, out),
            Self::Enrol(frame) => encode(&TO_AUTH, ENROL, frame, out),
            Self::AddDevice(frame) => encode(&TO_AUTH, ADD_DEVICE, frame, out),
            Self::FindRecovery(pubkey) => encode(&TO_AUTH, FIND_RECOVERY, pubkey, out),
            Self::Recover(frame) => encode(&TO_AUTH, RECOVER, frame, out),
        }
    }
}

impl<'a> AuthToCore<'a> {
    /// The bytes of the largest answer, header included: the [`Budget`] for each one.
    pub const LARGEST_FRAME: usize = 4 + TO_CORE.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before. The caller wipes `input`.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &TO_CORE, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            ACCESS => Self::Access(decode(body)?),
            DEVICE => Self::Device(decode(body)?),
            DONE => Self::Done,
            PAIR => Self::Pair(decode(body)?),
            LOGIN_ANSWER => Self::LoginAnswer(decode(body)?),
            PASSWORD_ANSWER => Self::PasswordAnswer(decode(body)?),
            RECOVERY => Self::Recovery(decode(body)?),
            WAIT => Self::Wait(decode(body)?),
            REFUSED => Self::Refused(decode(body)?),
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`. The caller wipes `out`, and gives it room for [`Self::LARGEST_FRAME`] bytes
    /// first: a buffer that grows leaves its old memory behind.
    ///
    /// # Errors
    ///
    /// [`FrameError::Body`] if `expires_in` or `seconds` is not from 1 to 900. Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::Access(frame) => encode(&TO_CORE, ACCESS, frame, out),
            Self::Device(frame) => encode(&TO_CORE, DEVICE, frame, out),
            Self::Done => encode(&TO_CORE, DONE, &(), out),
            Self::Pair(frame) => encode(&TO_CORE, PAIR, frame, out),
            Self::LoginAnswer(frame) => encode(&TO_CORE, LOGIN_ANSWER, frame, out),
            Self::PasswordAnswer(frame) => encode(&TO_CORE, PASSWORD_ANSWER, frame, out),
            Self::Recovery(frame) => encode(&TO_CORE, RECOVERY, frame, out),
            Self::Wait(frame) => encode(&TO_CORE, WAIT, frame, out),
            Self::Refused(code) => encode(&TO_CORE, REFUSED, code, out),
        }
    }

    /// Whether SCR-064 or SCR-070 lists this answer, by its type and its code, for `question`. If not, it is a
    /// broken frame, and the caller closes the connection.
    #[must_use]
    pub fn fits(&self, question: &CoreToAuth) -> bool {
        use AuthRefusal::{
            AlreadyStored, Failed, LoginFailed, Malformed, NotFromLogin, NotKnown, Reused, Spent,
        };
        use CoreToAuth as Q;

        match self {
            Self::Access(_) => matches!(question, Q::FindAccess(_)),
            Self::Device(_) => matches!(question, Q::FindDevice(_)),
            Self::Done => matches!(
                question,
                Q::FindRefresh(_)
                    | Q::Use(_)
                    | Q::LogOut(_)
                    | Q::PasswordFinish(_)
                    | Q::Enrol(_)
                    | Q::AddDevice(_)
                    | Q::Recover(_)
            ),
            Self::Pair(_) => matches!(question, Q::Refresh(_) | Q::LoginFinish(_)),
            Self::LoginAnswer(_) => matches!(question, Q::LoginStart(_)),
            Self::PasswordAnswer(_) => {
                matches!(question, Q::PasswordStart(_) | Q::RegisterStart(_))
            }
            Self::Recovery(_) => matches!(question, Q::FindRecovery(_)),
            Self::Wait(_) => matches!(
                question,
                Q::Refresh(_) | Q::LoginStart(_) | Q::PasswordStart(_) | Q::RegisterStart(_)
            ),
            Self::Refused(NotKnown) => !matches!(
                question,
                Q::LoginFinish(_) | Q::RegisterStart(_) | Q::Enrol(_) | Q::AddDevice(_)
            ),
            Self::Refused(Spent | Reused) => {
                matches!(question, Q::FindRefresh(_) | Q::Refresh(_))
            }
            Self::Refused(Malformed) => matches!(
                question,
                Q::LoginStart(_)
                    | Q::PasswordStart(_)
                    | Q::PasswordFinish(_)
                    | Q::RegisterStart(_)
                    | Q::Enrol(_)
                    | Q::Recover(_)
            ),
            Self::Refused(LoginFailed) => matches!(question, Q::LoginFinish(_)),
            Self::Refused(NotFromLogin) => {
                matches!(question, Q::PasswordStart(_) | Q::PasswordFinish(_))
            }
            Self::Refused(AlreadyStored) => matches!(
                question,
                Q::RegisterStart(_) | Q::Enrol(_) | Q::AddDevice(_) | Q::Recover(_)
            ),
            Self::Refused(Failed) => true,
        }
    }
}
