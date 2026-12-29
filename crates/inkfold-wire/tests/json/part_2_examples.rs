//! Every example of SCR-061, Part 2, as its text stands there. None has white space in it.

use inkfold_wire::{
    AliasGet, AliasGetAnswer, AliasSet, AliasSetAnswer, DeviceGet, DeviceGetAnswer,
    DeviceRenewCert, DeviceRenewCertAnswer, DeviceRevoke, DeviceRevokeAnswer, DeviceSet,
    DeviceSetAnswer, KeyLookupAnswer, KeyLookupQuery, KeySet, KeySetAnswer, PushGet, PushGetAnswer,
    PushSet, PushSetAnswer, QuotaGet, QuotaGetAnswer,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::support::assert_same_text;

/// A call or its answer comes back byte for byte.
fn assert_example<T: Serialize + DeserializeOwned>(example: &str) {
    assert_same_text::<(String, T, String)>(example);
}

#[test]
fn the_examples_of_storage_come_back_byte_for_byte() {
    assert_example::<QuotaGet>(
        r#"["Quota/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null},"c0"]"#,
    );
    assert_example::<QuotaGetAnswer>(
        r#"["Quota/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"singleton","used":67109478,"hardLimit":5368709120}],"notFound":[]},"c0"]"#,
    );
}

#[test]
fn the_examples_of_keys_come_back_byte_for_byte() {
    assert_example::<KeySet>(
        r#"["Key/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ifUnchanged":{"keyBundle":null},"update":{"singleton":{"keyBundle":"AQID"}}},"c0"]"#,
    );
    assert_example::<KeySetAnswer>(
        r#"["Key/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","updated":{"singleton":null},"notUpdated":{}},"c0"]"#,
    );
}

#[test]
fn the_examples_of_devices_come_back_byte_for_byte() {
    assert_example::<DeviceGet>(
        r#"["Device/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["encName","created","revoked"]},"c0"]"#,
    );
    assert_example::<DeviceGetAnswer>(
        r#"["Device/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"dddab0c5fe1ec70989d926c1d6e988d2","encName":"AQID","created":1778803200,"revoked":false}],"notFound":[]},"c0"]"#,
    );
    assert_example::<DeviceSet>(
        r#"["Device/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","update":{"dddab0c5fe1ec70989d926c1d6e988d2":{"encName":"BAUG"}}},"c1"]"#,
    );
    assert_example::<DeviceSetAnswer>(
        r#"["Device/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","updated":{"dddab0c5fe1ec70989d926c1d6e988d2":null},"notUpdated":{}},"c1"]"#,
    );
    assert_example::<DeviceRevoke>(
        r#"["Device/revoke",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["dddab0c5fe1ec70989d926c1d6e988d2"]},"c2"]"#,
    );
    assert_example::<DeviceRevokeAnswer>(
        r#"["Device/revoke",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","revoked":["dddab0c5fe1ec70989d926c1d6e988d2"],"notRevoked":{}},"c2"]"#,
    );
    assert_example::<DeviceRenewCert>(
        r#"["Device/renewCert",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f"},"c3"]"#,
    );
    assert_example::<DeviceRenewCertAnswer>(
        r#"["Device/renewCert",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","cert":"MIIB"},"c3"]"#,
    );
}

#[test]
fn the_examples_of_push_subscriptions_come_back_byte_for_byte() {
    assert_example::<PushSet>(
        r#"["PushSubscription/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","create":{"k1":{"handle":"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g"}}},"c0"]"#,
    );
    assert_example::<PushSetAnswer>(
        r#"["PushSubscription/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","created":{"k1":{"id":"dddab0c5fe1ec70989d926c1d6e988d2"}},"notCreated":{},"destroyed":[],"notDestroyed":{}},"c0"]"#,
    );
    assert_example::<PushGet>(
        r#"["PushSubscription/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null},"c1"]"#,
    );
    assert_example::<PushGetAnswer>(
        r#"["PushSubscription/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"dddab0c5fe1ec70989d926c1d6e988d2"}],"notFound":[]},"c1"]"#,
    );
}

#[test]
fn the_examples_of_aliases_come_back_byte_for_byte() {
    assert_example::<AliasGet>(
        r#"["Alias/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null},"c0"]"#,
    );
    assert_example::<AliasGetAnswer>(
        r#"["Alias/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g","state":"active","encLabel":"AQID"}],"notFound":[]},"c0"]"#,
    );
    assert_example::<AliasSet>(
        r#"["Alias/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","update":{"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g":{"state":"killed"}}},"c1"]"#,
    );
    assert_example::<AliasSetAnswer>(
        r#"["Alias/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","updated":{"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g":null},"notUpdated":{}},"c1"]"#,
    );
}

#[test]
fn the_examples_of_a_key_lookup_come_back_byte_for_byte() {
    assert_example::<KeyLookupQuery>(
        r#"["KeyLookup/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","address":"someone@example.org"},"c0"]"#,
    );
    assert_example::<KeyLookupAnswer>(
        r#"["KeyLookup/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","address":"someone@example.org","keys":["xsBN"]},"c0"]"#,
    );
}
