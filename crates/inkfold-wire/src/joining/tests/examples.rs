//! The examples of SCR-101, byte for byte. `<xx*n>` stands for the text of n bytes that are all `xx`. The number beside
//! each is the length that SCR-101 gives.

use super::*;
use crate::{
    AuditEntry, Bytes, ENROL_ACCOUNT_BODY, Empty, LINK_APPROVE_BODY, LINK_BODY, Problem,
    RECOVERY_DEVICE_BODY, RECOVERY_WRAP_ANSWER, SMALL_BODY,
};

/// The example with each `<…>` written out.
fn whole(example: &str) -> String {
    let mut parts = example.split('<');
    let mut text = parts.next().unwrap().to_owned();
    for part in parts {
        let (bytes, rest) = part.split_once('>').unwrap();
        let (byte, count) = bytes.split_once('*').unwrap();
        let byte = u8::from_str_radix(byte, 16).unwrap();
        text.push_str(&Bytes([byte].repeat(count.parse().unwrap())).to_text());
        text.push_str(rest);
    }
    text
}

macro_rules! assert_example {
    ($type:ty, $budget:expr, $length:literal, $example:expr) => {
        let text = whole($example);
        assert_eq!(text.len(), $length, "{text}");
        assert_same::<$type>(&text);
        assert!(read::<$type>(text.as_bytes(), &mut $budget.clone()).is_ok());
    };
}

#[test]
fn the_examples_of_an_enrolment() {
    assert_example!(
        RegistrationStart,
        SMALL_BODY,
        69,
        r#"{"registrationRequest":"<a3*32>"}"#
    );
    assert_example!(
        RegistrationStartAnswer,
        AMPLE,
        113,
        r#"{"registrationResponse":"<a4*64>"}"#
    );
    assert_example!(
        EnrolAccount,
        ENROL_ACCOUNT_BODY,
        2_173,
        r#"{"deviceId":"202122232425262728292a2b2c2d2e2f","devicePublicKey":"<a1*32>","registrationUpload":"<a5*192>","recoveryPublicKey":"<a6*32>","wrappedArks":"<c1*213>","wrappedOpenpgp":"<c2*97>","wrappedMek":"<c3*126>","wrappedThreadHmac":"<c4*132>","wrappedAik":"<c5*124>","signedDeviceList":"<c6*247>","enrolmentBinding":"<c7*244>"}"#
    );
    assert_example!(Empty, SMALL_BODY, 2, "{}");
}

#[test]
fn the_examples_of_a_link() {
    assert_example!(LinkCreate, LINK_BODY, 57, r#"{"linkKey":"<b1*32>"}"#);
    assert_example!(LinkPending, LINK_BODY, 57, r#"{"linkKey":"<b1*32>"}"#);
    assert_example!(LinkCreateAnswer, AMPLE, 22, r#"{"expires":1798503300}"#);
    assert_example!(LinkDevice, SMALL_BODY, 1_925, r#"{"handover":"<b2*1432>"}"#);
    assert_example!(
        LinkPendingAnswer,
        AMPLE,
        1_925,
        r#"{"handover":"<b2*1432>"}"#
    );
    assert_example!(LinkPendingAnswer, AMPLE, 17, r#"{"handover":null}"#);
    assert_example!(
        LinkReveal,
        LINK_BODY,
        107,
        r#"{"linkKey":"<b1*32>","r":"<b3*32>"}"#
    );
    assert_example!(LinkCollected, AMPLE, 19, r#"{"state":"waiting"}"#);
    assert_example!(
        LinkCollected,
        AMPLE,
        69,
        r#"{"state":"waiting","r":"<b3*32>"}"#
    );
    assert_example!(
        LinkCollected,
        AMPLE,
        2_602,
        r#"{"state":"approved","sealed":"<b4*1268>","approval":"<b5*264>","signedDeviceList":"<b6*368>"}"#
    );
    assert_example!(
        LinkApprove,
        LINK_APPROVE_BODY,
        2_699,
        r#"{"linkKey":"<b1*32>","sealed":"<b4*1268>","approval":"<b5*264>","signedDeviceList":"<b6*368>","ifUnchanged":"uufoXiQp9u0w9tLjlYxPZ0DLur7-KBvZkkvlysdJ3r8"}"#
    );
}

#[test]
fn the_examples_of_a_recovery() {
    assert_example!(
        RecoveryWrapAnswer,
        RECOVERY_WRAP_ANSWER,
        2_165,
        r#"{"wrappedArks":"<c1*213>","wrappedOpenpgp":"<c2*97>","wrappedMek":"<c3*126>","wrappedThreadHmac":"<c4*132>","wrappedAik":"<c5*124>","signedDeviceList":"<c6*247>","enrolmentBinding":"<c7*244>","hashes":{"wrappedArks":"XbBsMcGFwety15D2SJmyPsK2WJavbdWmMdoiG4yKc-Q","wrappedOpenpgp":"FxdzCSgtNzAMgPECY4mbosy_DQBSnk_8xDnSAedze_E","wrappedMek":"3TOqmMyIhoJgePhTelNdoStytGwnpjKgeO0ZOT7Krhw","wrappedThreadHmac":"d-w58hNYJAieeX7yuPzDQ2daXlfczDKWsthTD1V5RuM","wrappedAik":"TekBjYMTjX3wOpoUMXCBOKKuHtt46aGJG7Gmx2fnQkA","signedDeviceList":"uufoXiQp9u0w9tLjlYxPZ0DLur7-KBvZkkvlysdJ3r8","enrolmentBinding":"SldwY-YFpTgTanSO28bp-KDBNfu9Hr4rSg4J0kwYurg"}}"#
    );
    assert_example!(
        RecoveryDevice,
        RECOVERY_DEVICE_BODY,
        1_010,
        r#"{"deviceId":"303132333435363738393a3b3c3d3e3f","devicePublicKey":"<a2*32>","registrationUpload":"<a7*192>","signedDeviceList":"<b6*368>","revoke":["202122232425262728292a2b2c2d2e2f"],"ifUnchanged":"uufoXiQp9u0w9tLjlYxPZ0DLur7-KBvZkkvlysdJ3r8"}"#
    );
}

/// The name of the method, its arguments or its answer, and the id of the call.
type Call<T> = (String, T, String);

#[test]
fn the_examples_of_the_administration() {
    assert_example!(
        Call<InviteSet>,
        AMPLE,
        315,
        r#"["Invite/set",{"accountId":"install","create":{"k1":{"accountUuid":"10111213-1415-1617-1819-1a1b1c1d1e1f","inviteKey":"<d1*32>","login":"b","role":"member","quotaBytes":10737418240,"outboundPerDay":200,"expiresIn":86400}},"destroy":["20212223-2425-2627-2829-2a2b2c2d2e2f"]},"a0"]"#
    );
    assert_example!(
        Call<InviteSetAnswer>,
        AMPLE,
        214,
        r#"["Invite/set",{"accountId":"install","created":{"k1":{"id":"10111213-1415-1617-1819-1a1b1c1d1e1f","expires":1798588800}},"notCreated":{},"destroyed":["20212223-2425-2627-2829-2a2b2c2d2e2f"],"notDestroyed":{}},"a0"]"#
    );
    assert_example!(
        AuditEntry,
        AMPLE,
        191,
        r#"{"seq":1,"at":1798502400,"actor":"00010203-0405-0607-0809-0a0b0c0d0e0f","action":"inviteMade","account":"10111213-1415-1617-1819-1a1b1c1d1e1f","role":"member","quotaBytes":null,"domain":null}"#
    );
    assert_example!(
        AuditEntry,
        AMPLE,
        192,
        r#"{"seq":2,"at":1798502460,"actor":"00010203-0405-0607-0809-0a0b0c0d0e0f","action":"inviteWithdrawn","account":"10111213-1415-1617-1819-1a1b1c1d1e1f","role":null,"quotaBytes":null,"domain":null}"#
    );
}

#[test]
fn the_three_refusals() {
    assert_example!(
        Problem,
        AMPLE,
        56,
        r#"{"type":"urn:x-inkfoldmail:error:linkUsed","status":403}"#
    );
    assert_example!(
        Problem,
        AMPLE,
        75,
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":429,"limit":"maxLinks"}"#
    );
    assert_example!(
        Problem,
        AMPLE,
        81,
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxSizeRequest"}"#
    );
}

/// SCR-070, decision 6, SCR-071, decisions 5 and 6, and SCR-101, point 9.
#[test]
fn each_body_has_its_limit_and_one_byte_more_is_refused() {
    fn assert_limit<T: DeserializeOwned>(budget: Budget, bytes: u32, body: &str) {
        let used = u32::try_from(body.len()).unwrap();
        let spaces: String = (used..bytes).map(|_| ' ').collect();
        let full = format!("{body}{spaces}");
        assert!(read::<T>(full.as_bytes(), &mut budget.clone()).is_ok());
        let more = read::<T>(format!("{full} ").as_bytes(), &mut budget.clone());
        assert_eq!(more.err(), Some(Error::BytesSpent));
        // A member twice, or an unknown one, is said to be that and not to be too much.
        if let Some(start) = body.strip_suffix('}').filter(|start| *start != "{") {
            let name = body.split(':').next().unwrap().trim_start_matches('{');
            let twice = read::<T>(
                format!("{start},{name}:0}}").as_bytes(),
                &mut budget.clone(),
            );
            assert_eq!(twice.err(), Some(Error::DuplicateKey));
            let unknown = read::<T>(
                format!("{start},\"x\":[[]]}}").as_bytes(),
                &mut budget.clone(),
            );
            assert_eq!(unknown.err(), Some(Error::WrongShape));
        }
    }
    let start = whole(r#"{"registrationRequest":"<a3*32>"}"#);
    let handover = whole(r#"{"handover":"<b2*1432>"}"#);
    let approve = whole(
        r#"{"linkKey":"<b1*32>","sealed":"<b4*1268>","approval":"<b5*264>","signedDeviceList":"<b6*7846>","ifUnchanged":"<b7*32>"}"#,
    );
    // The most ids, and the longest list.
    let ids: Vec<_> = (0..16).map(|id| format!(r#""{id:032x}""#)).collect();
    let device = whole(
        r#"{"deviceId":"303132333435363738393a3b3c3d3e3f","devicePublicKey":"<a2*32>","registrationUpload":"<a7*192>","signedDeviceList":"<b6*16384>","revoke":[IDS],"ifUnchanged":"<b7*32>"}"#,
    )
    .replace("IDS", &ids.join(","));
    assert_limit::<RegistrationStart>(SMALL_BODY, 4_096, &start);
    assert_limit::<Empty>(SMALL_BODY, 4_096, "{}");
    assert_limit::<LinkDevice>(SMALL_BODY, 4_096, &handover);
    assert_limit::<EnrolAccount>(ENROL_ACCOUNT_BODY, 98_304, &account(65_632));
    let key = whole(r#"{"linkKey":"<b1*32>"}"#);
    let reveal = whole(r#"{"linkKey":"<b1*32>","r":"<b3*32>"}"#);
    assert_limit::<LinkCreate>(LINK_BODY, 1_048_576, &key);
    assert_limit::<LinkPending>(LINK_BODY, 1_048_576, &key);
    assert_limit::<LinkReveal>(LINK_BODY, 1_048_576, &reveal);
    assert_limit::<LinkApprove>(LINK_APPROVE_BODY, 16_384, &approve);
    assert_limit::<RecoveryDevice>(RECOVERY_DEVICE_BODY, 32_768, &device);
    // The most items and levels that a body here has.
    let with = |items, depth| {
        let mut budget = Budget {
            items,
            depth,
            ..RECOVERY_DEVICE_BODY
        };
        read::<RecoveryDevice>(device.as_bytes(), &mut budget).err()
    };
    assert_eq!(with(22, 2), None);
    assert_eq!(with(21, 2), Some(Error::ItemsSpent));
    assert_eq!(with(22, 1), Some(Error::DepthSpent));

    let hashes: Vec<_> = HASHES.iter().map(|(name, _)| (*name, zeros(32))).collect();
    let largest = object(&[
        ("wrappedArks", zeros(213)),
        ("wrappedOpenpgp", zeros(65_632)),
        ("wrappedMek", zeros(126)),
        ("wrappedThreadHmac", zeros(132)),
        ("wrappedAik", zeros(124)),
        ("signedDeviceList", zeros(16_384)),
        ("enrolmentBinding", zeros(244)),
        ("hashes", object(&hashes)),
    ]);
    // The number of SCR-101.
    assert_eq!(largest.len(), 111_061);
    assert_limit::<RecoveryWrapAnswer>(RECOVERY_WRAP_ANSWER, 131_072, &largest);
}
