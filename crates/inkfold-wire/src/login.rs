//! The bodies of `/auth/*` (SCR-060, decision 5). `/auth/password/start` and its answer are
//! [`RegistrationStart`](crate::RegistrationStart) and
//! [`RegistrationStartAnswer`](crate::RegistrationStartAnswer); `/auth/logout` has no body. The
//! [`Budget`](crate::Budget) is the caller's.
//!
//! # What is not wiped
//!
//! A [`TokenText`] is wiped on drop, and nothing else here is. The input and output buffers are the caller's,
//! to hold as `Zeroizing`. [`FixedBytes`] is not wiped, and it is decoded through a `Vec` that is not wiped
//! either; `ke1`, `ke3` and `registration_upload` are fields that the caller wipes. No claim is made about
//! other copies made while a body is read or written.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::{DeviceId, FixedBytes, UnsignedInt};

/// The body of `/auth/login/start`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LoginStart {
    pub device_id: DeviceId,
    pub ke1: FixedBytes<96>,
}

/// The answer to a [`LoginStart`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LoginStartAnswer {
    pub ke2: FixedBytes<320>,
}

/// The body of `/auth/login/finish`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LoginFinish {
    pub device_id: DeviceId,
    pub ke3: FixedBytes<64>,
}

/// The body of `/auth/password/finish`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PasswordFinish {
    pub registration_upload: FixedBytes<192>,
}

/// The body of `/auth/refresh`. `refresh_token` keeps the spelling of RFC 9449.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshRequest {
    #[serde(rename = "deviceId")]
    pub device_id: DeviceId,
    pub refresh_token: TokenText,
}

/// The pair of tokens, with the members of RFC 9449, figure 6.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenPair {
    pub access_token: TokenText,
    pub token_type: Dpop,
    pub expires_in: UnsignedInt,
    pub refresh_token: TokenText,
}

/// The `token_type`: the string `"DPoP"` and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dpop {
    Dpop,
}

impl Serialize for Dpop {
    fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        output.serialize_str("DPoP")
    }
}

impl<'de> Deserialize<'de> for Dpop {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        if String::deserialize(input)? == "DPoP" {
            Ok(Self::Dpop)
        } else {
            // A text of its own: one of `serde` would quote the input (INV-7).
            Err(serde::de::Error::custom("not a name of the list"))
        }
    }
}

/// A token: the value of the JSON string, escapes resolved; not base64-decoded and not measured. Wiped on
/// drop. The vault hashes this text. It has no `Debug`, no `==` and no `Clone`.
pub struct TokenText(Zeroizing<String>);

impl TokenText {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<Zeroizing<String>> for TokenText {
    fn from(text: Zeroizing<String>) -> Self {
        Self(text)
    }
}

impl Serialize for TokenText {
    fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        output.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for TokenText {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        String::deserialize(input).map(|text| Self(Zeroizing::new(text)))
    }
}
