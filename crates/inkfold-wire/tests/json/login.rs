//! The bodies of `/auth` (SCR-060, decision 5). The texts and the lengths stand here as the SCR has them.

use std::fmt::Debug;
use std::marker::PhantomData;

use inkfold_wire::{
    DeviceId, Dpop, FixedBytes, LoginFinish, LoginStart, LoginStartAnswer, PasswordFinish,
    RefreshRequest, RegistrationStart, RegistrationStartAnswer, TokenPair, TokenText, UnsignedInt,
    write,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::part_2_members::May::Neither;
use crate::part_2_members::{Member, assert_members, assert_members_but, assert_wrong};
use crate::support::{assert_error_hides, assert_refused, assert_same_text, read_as};

const DEVICE: &str = r#""0f0e0d0c0b0a09080706050403020100""#;
const DEVICE_ID: DeviceId = DeviceId([15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]);

/// A JSON string of `length` letters `A`: the unpadded base64url of zero bytes.
fn zeros(length: usize) -> String {
    format!(r#""{}""#, "A".repeat(length))
}

const fn quoted<const N: usize>() -> [u8; N] {
    let mut text = [b'A'; N];
    text[0] = b'"';
    text[N - 1] = b'"';
    text
}

/// The value is written as `text`, and `text` is read into the value.
fn assert_both_ways<T>(value: &T, text: &str)
where
    T: Serialize + DeserializeOwned + PartialEq,
{
    assert_eq!(write(value).as_deref(), Ok(text.as_bytes()), "{text}");
    assert!(
        read_as::<T>(text).is_ok_and(|read| read == *value),
        "{text}"
    );
}

fn token(text: &str) -> TokenText {
    TokenText::from(Zeroizing::new(text.to_owned()))
}

#[test]
fn each_body_and_answer_as_whole_text_both_ways() {
    assert_both_ways(
        &LoginStart {
            device_id: DEVICE_ID,
            ke1: FixedBytes([0; 96]),
        },
        &format!(r#"{{"deviceId":{DEVICE},"ke1":{}}}"#, zeros(128)),
    );
    assert_both_ways(
        &LoginStartAnswer {
            ke2: FixedBytes([0; 320]),
        },
        &format!(r#"{{"ke2":{}}}"#, zeros(427)),
    );
    assert_both_ways(
        &LoginFinish {
            device_id: DEVICE_ID,
            ke3: FixedBytes([0; 64]),
        },
        &format!(r#"{{"deviceId":{DEVICE},"ke3":{}}}"#, zeros(86)),
    );
    assert_both_ways(
        &PasswordFinish {
            registration_upload: FixedBytes([0; 192]),
        },
        &format!(r#"{{"registrationUpload":{}}}"#, zeros(256)),
    );
    // `/auth/password/start` and its answer are the types of `/enrol`.
    assert_both_ways(
        &RegistrationStart {
            registration_request: FixedBytes([0; 32]),
        },
        &format!(r#"{{"registrationRequest":{}}}"#, zeros(43)),
    );
    assert_both_ways(
        &RegistrationStartAnswer {
            registration_response: FixedBytes([0; 64]),
        },
        &format!(r#"{{"registrationResponse":{}}}"#, zeros(86)),
    );

    let refresh = format!(r#"{{"deviceId":{DEVICE},"refresh_token":"example-refresh-token-1"}}"#);
    let written = write(&RefreshRequest {
        device_id: DEVICE_ID,
        refresh_token: token("example-refresh-token-1"),
    });
    assert_eq!(written.as_deref(), Ok(refresh.as_bytes()));
    let read = read_as::<RefreshRequest>(&refresh).ok();
    assert!(read.is_some_and(|read| {
        read.device_id == DEVICE_ID && read.refresh_token.as_str() == "example-refresh-token-1"
    }));

    let pair = r#"{"access_token":"example-access-token-2","token_type":"DPoP","expires_in":900,"refresh_token":"example-refresh-token-2"}"#;
    let written = write(&TokenPair {
        access_token: token("example-access-token-2"),
        token_type: Dpop::Dpop,
        expires_in: UnsignedInt::try_from(900_u64).unwrap(),
        refresh_token: token("example-refresh-token-2"),
    });
    assert_eq!(written.as_deref(), Ok(pair.as_bytes()));
    let read = read_as::<TokenPair>(pair).ok();
    assert!(read.is_some_and(|read| {
        read.access_token.as_str() == "example-access-token-2"
            && read.token_type == Dpop::Dpop
            && read.expires_in.get() == 900
            && read.refresh_token.as_str() == "example-refresh-token-2"
    }));
}

/// Unknown, missing, twice, `null` and an array for the object.
#[test]
fn each_member_is_there_once_and_nothing_else_is() {
    // A `Member` is `'static`. 128, 427, 86 and 256 letters, each in its quotes.
    const KE1: &[u8] = &quoted::<130>();
    const KE2: &[u8] = &quoted::<429>();
    const KE3: &[u8] = &quoted::<88>();
    const UPLOAD: &[u8] = &quoted::<258>();
    let device: Member = ("deviceId", Neither, DEVICE);
    let bytes = |name, value| (name, Neither, str::from_utf8(value).unwrap());
    assert_members::<LoginStart>(&[device, bytes("ke1", KE1)]);
    assert_members::<LoginStartAnswer>(&[bytes("ke2", KE2)]);
    assert_members::<LoginFinish>(&[device, bytes("ke3", KE3)]);
    assert_members::<PasswordFinish>(&[bytes("registrationUpload", UPLOAD)]);
    // A token may be empty: its length is not the type's to check.
    assert_members_but::<RefreshRequest>(
        &[device, ("refresh_token", Neither, r#""r""#)],
        &["refresh_token"],
    );
    assert_members_but::<TokenPair>(
        &[
            ("access_token", Neither, r#""a""#),
            ("token_type", Neither, r#""DPoP""#),
            ("expires_in", Neither, "900"),
            ("refresh_token", Neither, r#""r""#),
        ],
        &["access_token", "refresh_token"],
    );
}

#[test]
fn a_bytes_field_has_one_length() {
    /// `before` ends where the bytes stand, which close the object.
    fn check<T: Serialize + DeserializeOwned>(before: &str, bytes: usize) {
        let letters = |count: usize| "A".repeat((count * 4).div_ceil(3));
        let with = |text: String| format!(r#"{before}"{text}"}}"#);
        assert!(read_as::<T>(with(letters(bytes))).is_ok(), "{before}");
        assert_wrong::<T>(&with(letters(bytes - 1)));
        assert_wrong::<T>(&with(letters(bytes + 1)));
        // Padded to a multiple of four, or with one `=` where the length is one already.
        let text = letters(bytes);
        let padding = "=".repeat(((4 - text.len() % 4) % 4).max(1));
        assert_wrong::<T>(&with(format!("{text}{padding}")));
    }
    check::<LoginStart>(&format!(r#"{{"deviceId":{DEVICE},"ke1":"#), 96);
    check::<LoginStartAnswer>(r#"{"ke2":"#, 320);
    check::<LoginFinish>(&format!(r#"{{"deviceId":{DEVICE},"ke3":"#), 64);
    check::<PasswordFinish>(r#"{"registrationUpload":"#, 192);
}

/// The gate answers for a token of another length or alphabet: the type takes the text as sent.
#[test]
fn a_token_is_kept_as_sent() {
    let long = ["A".repeat(42), "A".repeat(43), "A".repeat(44)];
    for text in long
        .iter()
        .map(String::as_str)
        .chain(["", "+", "/", "=", "a+/="])
    {
        let quoted = format!(r#""{text}""#);
        assert_same_text::<TokenText>(&quoted);
        assert!(read_as::<TokenText>(&quoted).is_ok_and(|read| read.as_str() == text));
        assert_same_text::<RefreshRequest>(&format!(
            r#"{{"deviceId":{DEVICE},"refresh_token":{quoted}}}"#
        ));
        assert_same_text::<TokenPair>(&format!(
            r#"{{"access_token":{quoted},"token_type":"DPoP","expires_in":900,"refresh_token":{quoted}}}"#
        ));
    }
}

#[test]
fn a_token_is_a_string_and_nothing_else() {
    assert_refused::<TokenText>(&[r#"["a"]"#, "[]", "7", "null", "true", "{}", r#"{"a":null}"#]);
}

#[test]
fn the_token_type_is_that_text_and_no_other() {
    assert_same_text::<Dpop>(r#""DPoP""#);
    assert_refused::<Dpop>(&[
        r#""Bearer""#,
        r#""dpop""#,
        r#""DPoP ""#,
        r#"{"DPoP":null}"#,
        r#"["DPoP"]"#,
        "null",
    ]);
    assert_error_hides::<Dpop>("MARKER");
}

#[test]
fn expires_in_is_a_whole_number() {
    let pair = |expires_in: &str| {
        format!(
            r#"{{"access_token":"a","token_type":"DPoP","expires_in":{expires_in},"refresh_token":"r"}}"#
        )
    };
    assert_same_text::<TokenPair>(&pair("900"));
    for wrong in [r#""900""#, "900.0", "900.5", "-900"] {
        assert_wrong::<TokenPair>(&pair(wrong));
    }
}

#[test]
fn inv_7_no_token_type_has_a_debug() {
    struct Shown<T>(PhantomData<T>);
    impl<T: Debug> Shown<T> {
        const DEBUG: bool = true;
    }
    trait Otherwise {
        const DEBUG: bool = false;
    }
    impl<T> Otherwise for Shown<T> {}

    let shown = [
        Shown::<TokenText>::DEBUG,
        Shown::<RefreshRequest>::DEBUG,
        Shown::<TokenPair>::DEBUG,
    ];
    assert_eq!(shown, [false; 3]);
    // The search does see one where there is one.
    let seen = [Shown::<Dpop>::DEBUG, Shown::<UnsignedInt>::DEBUG];
    assert_eq!(seen, [true; 2]);
}

#[test]
fn inv_7_no_token_type_has_an_eq_or_a_clone() {
    struct Has<T>(PhantomData<T>);
    impl<T: PartialEq> Has<T> {
        const EQ: bool = true;
    }
    impl<T: Clone> Has<T> {
        const CLONE: bool = true;
    }
    trait NoEq {
        const EQ: bool = false;
    }
    impl<T> NoEq for Has<T> {}
    trait NoClone {
        const CLONE: bool = false;
    }
    impl<T> NoClone for Has<T> {}

    let eq = [
        Has::<TokenText>::EQ,
        Has::<RefreshRequest>::EQ,
        Has::<TokenPair>::EQ,
    ];
    assert_eq!(eq, [false; 3]);
    let clone = [
        Has::<TokenText>::CLONE,
        Has::<RefreshRequest>::CLONE,
        Has::<TokenPair>::CLONE,
    ];
    assert_eq!(clone, [false; 3]);
    // The search does see them where they are.
    assert_eq!([Has::<Dpop>::EQ, Has::<Dpop>::CLONE], [true; 2]);
}

/// What is kept is the value of the string, escapes resolved.
#[test]
fn a_token_is_the_value_of_the_string() {
    let read = read_as::<TokenText>(r#""\u0041BC""#).ok();
    assert!(read.is_some_and(|read| {
        read.as_str() == "ABC" && write(&read).as_deref() == Ok(br#""ABC""#.as_slice())
    }));
}
