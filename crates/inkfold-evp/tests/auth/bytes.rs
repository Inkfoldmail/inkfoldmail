//! What each frame looks like: the examples of SCR-064, the tables there and in SCR-070, and each frame at the ends of its `len`, both ways.

use inkfold_evp::{
    Access, AccessQuestion, AddDevice, AuthRefusal, AuthToCore, CoreToAuth, Device, Enrol,
    FrameError, LoginFinish, LoginStart, Pair, PasswordFinish, PasswordStart, Recover, Recovery,
    RefreshQuestion, RegisterStart, Uuid, Wait,
};
use zeroize::Zeroizing;

use crate::{
    ACCOUNT, DEVICE, LAST_BYTES, NOW, NOW_BYTES, TEXT_1, TEXT_2, TOKEN, answer_again, from_auth,
    from_core, question_again,
};

fn question(frame: &CoreToAuth, header: [u8; 5], body: &[&[u8]]) {
    let bytes = [&header, &*body.concat()].concat();
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert_eq!(written, bytes);
    assert_eq!(question_again(&bytes), Ok(Some((written, bytes.len()))));
}

fn answer(frame: &AuthToCore, header: [u8; 5], body: &[&[u8]]) {
    let bytes = [&header, &*body.concat()].concat();
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert_eq!(written, bytes);
    assert_eq!(answer_again(&bytes), Ok(Some((written, bytes.len()))));
}

/// A `now` with the bytes that it has, one, five and ten, and what they add to the last byte of `len`.
const TIMES: [(u64, &[u8], u8); 3] = [
    (0, &[0], 1),
    (NOW, NOW_BYTES, 5),
    (u64::MAX, LAST_BYTES, 10),
];

/// A question and its type.
type Kind<T> = (fn(T) -> CoreToAuth, u8);

#[test]
fn a_question_about_an_access_token_is_a_time_and_a_hash() {
    let kinds: [Kind<AccessQuestion>; 3] = [
        (CoreToAuth::FindAccess, 0x31),
        (CoreToAuth::Use, 0x34),
        (CoreToAuth::LogOut, 0x36),
    ];
    for (frame, kind) in kinds {
        for (now, bytes, more) in TIMES {
            let token = Zeroizing::new(TOKEN);
            question(
                &frame(AccessQuestion { now, token }),
                [0, 0, 0, 33 + more, kind],
                &[bytes, &TOKEN],
            );
        }
    }
}

/// With [`NOW`] and `0x35` it is the example `Refresh`: `len` is `36` in hexadecimal.
#[test]
fn a_question_about_a_refresh_token_has_the_device_in_the_middle() {
    let kinds: [Kind<RefreshQuestion>; 2] =
        [(CoreToAuth::FindRefresh, 0x33), (CoreToAuth::Refresh, 0x35)];
    for (frame, kind) in kinds {
        for (now, bytes, more) in TIMES {
            let asked = RefreshQuestion {
                now,
                device: Uuid(DEVICE),
                token: Zeroizing::new(TOKEN),
            };
            question(
                &frame(asked),
                [0, 0, 0, 49 + more, kind],
                &[bytes, &DEVICE, &TOKEN],
            );
        }
    }
}

#[test]
fn find_device_is_16_bytes_without_a_length() {
    question(
        &CoreToAuth::FindDevice(Uuid(DEVICE)),
        [0, 0, 0, 17, 0x32],
        &[&DEVICE],
    );
}

/// The parts of each message differ, so that their order shows.
#[test]
fn a_login_carries_its_messages_without_a_length() {
    question(
        &CoreToAuth::LoginStart(LoginStart {
            device: Uuid(DEVICE),
            ke1: [[1; 32], [2; 32], [3; 32]],
        }),
        [0, 0, 0, 113, 0x37],
        &[&DEVICE, &[1; 32], &[2; 32], &[3; 32]],
    );
    for (now, bytes, more) in TIMES {
        question(
            &CoreToAuth::LoginFinish(LoginFinish {
                now,
                device: Uuid(DEVICE),
                ke3: Zeroizing::new([[1; 32], [2; 32]]),
            }),
            [0, 0, 0, 81 + more, 0x38],
            &[bytes, &DEVICE, &[1; 32], &[2; 32]],
        );
    }
}

#[test]
fn a_new_password_carries_the_token_and_its_message() {
    for (now, bytes, more) in TIMES {
        question(
            &CoreToAuth::PasswordStart(PasswordStart {
                now,
                token: Zeroizing::new(TOKEN),
                request: [1; 32],
            }),
            [0, 0, 0, 65 + more, 0x39],
            &[bytes, &TOKEN, &[1; 32]],
        );
        let upload = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32], [6; 32]];
        question(
            &CoreToAuth::PasswordFinish(PasswordFinish {
                now,
                token: Zeroizing::new(TOKEN),
                upload: Zeroizing::new(upload),
            }),
            [0, 0, 0, 225 + more, 0x3a],
            &[bytes, &TOKEN, &upload.concat()],
        );
    }
}

/// The parts of the messages below differ, so that their order shows. An upload has six.
const UPLOAD: [[u8; 32]; 6] = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32], [6; 32]];

#[test]
fn register_start_says_whether_it_is_an_enrolment() {
    for (first, byte) in [(false, 0), (true, 1)] {
        question(
            &CoreToAuth::RegisterStart(RegisterStart {
                account: Uuid(ACCOUNT),
                request: [1; 32],
                first,
            }),
            [0, 0, 0, 50, 0x3b],
            &[&ACCOUNT, &[1; 32], &[byte]],
        );
    }
}

#[test]
fn enrol_is_the_ids_the_key_the_upload_and_the_recovery_key() {
    question(
        &CoreToAuth::Enrol(Enrol {
            account: Uuid(ACCOUNT),
            device: Uuid(DEVICE),
            pubkey: TOKEN,
            upload: Zeroizing::new(UPLOAD),
            recovery: [7; 32],
        }),
        [0, 0, 1, 0x21, 0x3c],
        &[&ACCOUNT, &DEVICE, &TOKEN, &UPLOAD.concat(), &[7; 32]],
    );
}

#[test]
fn add_device_is_the_ids_and_the_key() {
    question(
        &CoreToAuth::AddDevice(AddDevice {
            account: Uuid(ACCOUNT),
            device: Uuid(DEVICE),
            pubkey: TOKEN,
        }),
        [0, 0, 0, 65, 0x3d],
        &[&ACCOUNT, &DEVICE, &TOKEN],
    );
}

#[test]
fn find_recovery_is_a_key_alone() {
    question(
        &CoreToAuth::FindRecovery(TOKEN),
        [0, 0, 0, 33, 0x3e],
        &[&TOKEN],
    );
}

#[test]
fn recover_ends_with_the_hash_of_the_body() {
    question(
        &CoreToAuth::Recover(Recover {
            account: Uuid(ACCOUNT),
            device: Uuid(DEVICE),
            pubkey: TOKEN,
            upload: Zeroizing::new(UPLOAD),
            body: [7; 32],
        }),
        [0, 0, 1, 0x21, 0x3f],
        &[&ACCOUNT, &DEVICE, &TOKEN, &UPLOAD.concat(), &[7; 32]],
    );
}

/// 48 zero bytes are "none yet" (SCR-070). They pass as they are.
#[test]
fn a_recovery_is_its_account_its_device_and_the_hash_of_its_body() {
    for (device, body) in [(DEVICE, TOKEN), ([0; 16], [0; 32])] {
        answer(
            &AuthToCore::Recovery(Recovery {
                account: Uuid(ACCOUNT),
                device: Uuid(device),
                body,
            }),
            [0, 0, 0, 65, 0xb7],
            &[&ACCOUNT, &device, &body],
        );
    }
}

#[test]
fn access_says_whose_the_token_is_and_what_it_may_do() {
    let access = |expires, from_login, first_use| {
        AuthToCore::Access(Access {
            account: Uuid(ACCOUNT),
            device: Uuid(DEVICE),
            jkt: &[b'x'; 43],
            expires,
            from_login,
            first_use,
        })
    };
    let ids = [ACCOUNT, DEVICE].concat();
    let jkt = [&[0x2b][..], &[0x78; 43]].concat();
    // The example.
    answer(
        &access(NOW + 900, true, false),
        [0, 0, 0, 0x54, 0xb1],
        &[&ids, &jkt, &[0x84, 0xf7, 0xcb, 0xd9, 0x06, 1, 0]],
    );
    answer(
        &access(0, false, true),
        [0, 0, 0, 80, 0xb1],
        &[&ids, &jkt, &[0, 0, 1]],
    );
    answer(
        &access(u64::MAX, false, false),
        [0, 0, 0, 89, 0xb1],
        &[&ids, &jkt, LAST_BYTES, &[0, 0]],
    );
}

#[test]
fn a_device_is_its_account_and_its_key() {
    answer(
        &AuthToCore::Device(Device {
            account: Uuid(ACCOUNT),
            pubkey: TOKEN,
        }),
        [0, 0, 0, 49, 0xb2],
        &[&ACCOUNT, &TOKEN],
    );
}

#[test]
fn done_is_a_type_alone() {
    answer(&AuthToCore::Done, [0, 0, 0, 1, 0xb3], &[]);
}

#[test]
fn a_pair_is_two_texts_and_the_seconds() {
    let pair = |expires_in| {
        AuthToCore::Pair(Pair {
            access: TEXT_1,
            refresh: TEXT_2,
            expires_in,
        })
    };
    let texts = [&[0x2b], &TEXT_1[..], &[0x2b], TEXT_2].concat();
    // The example.
    answer(&pair(900), [0, 0, 0, 0x5b, 0xb4], &[&texts, &[0x84, 7]]);
    answer(&pair(1), [0, 0, 0, 90, 0xb4], &[&texts, &[1]]);
}

#[test]
fn the_answers_of_opaque_have_no_length() {
    let ke2 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map(|part| [part; 32]);
    answer(
        &AuthToCore::LoginAnswer(ke2),
        [0, 0, 1, 0x41, 0xb5],
        &[&ke2.concat()],
    );
    answer(
        &AuthToCore::PasswordAnswer([[1; 32], [2; 32]]),
        [0, 0, 0, 65, 0xb6],
        &[&[1; 32], &[2; 32]],
    );
}

#[test]
fn a_wait_is_its_seconds() {
    let wait = |seconds| AuthToCore::Wait(Wait { seconds });
    answer(&wait(900), [0, 0, 0, 3, 0xbe], &[&[0x84, 7]]);
    answer(&wait(1), [0, 0, 0, 2, 0xbe], &[&[1]]);
}

#[test]
fn a_refusal_is_its_code() {
    for (code, byte) in [
        (AuthRefusal::NotKnown, 1),
        (AuthRefusal::Spent, 2),
        (AuthRefusal::Reused, 3),
        (AuthRefusal::Malformed, 4),
        (AuthRefusal::LoginFailed, 5),
        (AuthRefusal::NotFromLogin, 6),
        (AuthRefusal::AlreadyStored, 7),
        (AuthRefusal::Failed, 9),
    ] {
        answer(&AuthToCore::Refused(code), [0, 0, 0, 2, 0xbf], &[&[byte]]);
    }
}

/// No other type has a value outside its limits.
#[test]
fn inv_5_seconds_outside_1_to_900_are_not_written() {
    let mut written = vec![1, 2, 3];
    for seconds in [0, 901, 16_383, u16::MAX] {
        let wait = AuthToCore::Wait(Wait { seconds });
        assert_eq!(wait.write(&mut written), Err(FrameError::Body), "{seconds}");
        let pair = AuthToCore::Pair(Pair {
            access: TEXT_1,
            refresh: TEXT_2,
            expires_in: seconds,
        });
        assert_eq!(pair.write(&mut written), Err(FrameError::Body), "{seconds}");
    }
    assert_eq!(written, [1, 2, 3]);
}

#[test]
fn a_frame_is_written_behind_what_the_buffer_holds() {
    let mut written = vec![0xee];
    AuthToCore::Done.write(&mut written).unwrap();
    AuthToCore::Refused(AuthRefusal::Spent)
        .write(&mut written)
        .unwrap();
    assert_eq!(written, [0xee, 0, 0, 0, 1, 0xb3, 0, 0, 0, 2, 0xbf, 2]);
    // The reader takes one frame and says where the next one starts.
    assert!(matches!(
        from_auth(&written[1..]),
        Ok(Some((AuthToCore::Done, 5)))
    ));
}

/// `out` with room for the largest frame does not move, so that the caller can wipe all of it.
#[test]
fn a_buffer_with_room_for_the_largest_frame_does_not_grow() {
    let mut out = Vec::with_capacity(CoreToAuth::LARGEST_FRAME);
    let before = (out.as_ptr(), out.capacity());
    let largest = CoreToAuth::Enrol(Enrol {
        account: Uuid(ACCOUNT),
        device: Uuid(DEVICE),
        pubkey: TOKEN,
        upload: Zeroizing::new([[1; 32]; 6]),
        recovery: [2; 32],
    });
    largest.write(&mut out).unwrap();
    assert_eq!((out.as_ptr(), out.capacity()), before);
    assert_eq!(out.len(), 293);
    assert!(from_core(&out).is_ok_and(|frame| frame.is_some()));
}
