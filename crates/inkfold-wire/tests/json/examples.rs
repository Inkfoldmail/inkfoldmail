//! Every example of SCR-061, Part 1, as its text stands there. `EncryptedEmail/import` is not among them: it has
//! no type, and its answer belongs to card T18a2.

use inkfold_wire::{
    Changes, ChangesArgs, EmailGet, EmailGetAnswer, EmailId, EmailQuery, EmailQueryAnswer,
    EmailSet, EmailSetAnswer, KeyGet, KeyGetAnswer, MailboxGet, MailboxGetAnswer, MailboxId,
    MailboxSet, MailboxSetAnswer, MethodError, SubmissionGet, SubmissionGetAnswer, SubmissionSet,
    SubmissionSetAnswer, ThreadGet, ThreadGetAnswer,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::support::assert_same_text;

/// No text of the examples has white space in it.
fn without_space(example: &str) -> String {
    example.split_whitespace().collect()
}

/// A call or its answer comes back byte for byte.
fn assert_example<T: Serialize + DeserializeOwned>(example: &str) {
    assert_same_text::<(String, T, String)>(&without_space(example));
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WholeRequest {
    using: Vec<String>,
    method_calls: Vec<(String, EmailGet, String)>,
}

#[test]
fn the_request_for_messages_comes_back_byte_for_byte() {
    assert_same_text::<WholeRequest>(&without_space(
        r#"{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],
 "methodCalls":[["EncryptedEmail/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["e7Q","e9"],
   "properties":["blobId","pkesk","envelope","routing","edgeSig","sealEpoch","mailboxIds","keywords","receivedHour","sizeBucket","threadHint"]},"c0"]]}"#,
    ));
}

/// The call of B5.6, with ids of SCR-053's form. It names neither `routing` nor `sealEpoch`.
#[test]
fn the_example_of_the_spec_is_still_read() {
    assert_example::<EmailGet>(
        r#"["EncryptedEmail/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["e7Q"],
   "properties":["blobId","envelope","pkesk","mailboxIds","keywords","receivedHour","sizeBucket","edgeSig"]},"c0"]"#,
    );
}

#[test]
fn the_examples_of_mailboxes_come_back_byte_for_byte() {
    assert_example::<MailboxGet>(
        r#"["Mailbox/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["role","encName","parentId","sort"]},"c0"]"#,
    );
    assert_example::<MailboxGetAnswer>(
        r#"["Mailbox/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","state":"s2","list":[
  {"id":"m1","role":"inbox","encName":"AQID","parentId":null,"sort":0},
  {"id":"m2","role":"junk","encName":"BAUG","parentId":null,"sort":1}],"notFound":[]},"c0"]"#,
    );
    assert_example::<ChangesArgs>(
        r#"["Mailbox/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","sinceState":"s0"},"c1"]"#,
    );
    assert_example::<Changes<MailboxId>>(
        r#"["Mailbox/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s0","newState":"s2","hasMoreChanges":false,"created":["m1","m2"],"updated":[],"destroyed":[]},"c1"]"#,
    );
    assert_example::<MailboxSet>(
        r#"["Mailbox/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ifInState":"s2","create":{"k1":{"role":"sent","encName":"BwgJ","sort":2}},"update":{"m2":{"sort":9}},"destroy":["m1"]},"c2"]"#,
    );
    assert_example::<MailboxSetAnswer>(
        r#"["Mailbox/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s2","newState":"s4","created":{"k1":{"id":"m3","parentId":null}},"notCreated":{},
  "updated":{"m2":null},"notUpdated":{},"destroyed":[],"notDestroyed":{"m1":{"type":"forbidden"}}},"c2"]"#,
    );
}

#[test]
fn the_examples_of_messages_come_back_byte_for_byte() {
    assert_example::<EmailGetAnswer>(
        r#"["EncryptedEmail/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","state":"s4K2","list":[{"id":"e7Q","blobId":"b9f00102030405060708090a0b0c0d0e","pkesk":"wcFM","envelope":"VkUB",
  "routing":"AQABAgMEBQYHCAkKCwwNDg8AAAeKIALi_LSZE8oCrTOf_QyyEpri",
  "edgeSig":"GlvssnGiaIQ0aPMrDr4u7pSm_qbwuIMuHQPHhFThF2JVwpLO9kuyzHNljQobdxlQbm98BvsaAmYQE7yy-eWp9A","sealEpoch":1,
  "mailboxIds":{"m1":true},"keywords":{"$seen":true},"receivedHour":494112,"sizeBucket":2,"threadHint":null}],"notFound":["e9"]},"c0"]"#,
    );
    assert_example::<EmailQuery>(
        r#"["EncryptedEmail/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","filter":{"inMailbox":"m1","notKeyword":"$seen"},"limit":0,"calculateTotal":true},"c0"]"#,
    );
    assert_example::<EmailQueryAnswer>(
        r#"["EncryptedEmail/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","queryState":"s4K2","canCalculateChanges":false,"position":0,"ids":[],"total":17},"c0"]"#,
    );
    assert_example::<ChangesArgs>(
        r#"["EncryptedEmail/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","sinceState":"s4K0","maxChanges":100},"c0"]"#,
    );
    assert_example::<Changes<EmailId>>(
        r#"["EncryptedEmail/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s4K0","newState":"s4K2","hasMoreChanges":false,"created":[],"updated":["e7Q"],"destroyed":["e9"]},"c0"]"#,
    );
    assert_example::<EmailSet>(
        r#"["EncryptedEmail/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","update":{"e7Q":{"keywords/$flagged":true,"mailboxIds/m1":null,"mailboxIds/m3":true}},"destroy":["e8","e9"]},"c0"]"#,
    );
    assert_example::<EmailSetAnswer>(
        r#"["EncryptedEmail/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s4K2","newState":"s4K3","updated":{"e7Q":null},"notUpdated":{},"destroyed":[],"notDestroyed":{"e8":{"type":"forbidden"},"e9":{"type":"notFound"}}},"c0"]"#,
    );
}

#[test]
fn the_example_of_an_unknown_method_comes_back_byte_for_byte() {
    assert_example::<MethodError>(r#"["error",{"type":"unknownMethod"},"c0"]"#);
}

#[test]
fn the_examples_of_threads_come_back_byte_for_byte() {
    assert_example::<ThreadGet>(
        r#"["Thread/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g"]},"c0"]"#,
    );
    assert_example::<ThreadGetAnswer>(
        r#"["Thread/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g","emailIds":["e7Q","e7S"]}],"notFound":[]},"c0"]"#,
    );
}

#[test]
fn the_examples_of_submissions_come_back_byte_for_byte() {
    assert_example::<SubmissionSet>(
        r#"["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","create":{"k1":{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","blobId":"b9f00102030405060708090a0b0c0d0e",
  "keyId":"aHubLHClxmXOsn-yl2Hu2RaIZQhROP1uEsEzYtcR_0E","recipientCount":2,"holdUntil":1778803210}}},"c0"]"#,
    );
    assert_example::<SubmissionSetAnswer>(
        r#"["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","created":{"k1":{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","state":"held","failure":null,"updated":1778803200}},"notCreated":{},"updated":{},"notUpdated":{}},"c0"]"#,
    );
    assert_example::<SubmissionSet>(
        r#"["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","update":{"d24d31ffb4ef5d15fba115260bc3c0e0":{"state":"canceled"}}},"c1"]"#,
    );
    assert_example::<SubmissionSetAnswer>(
        r#"["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","created":{},"notCreated":{},"updated":{},"notUpdated":{"d24d31ffb4ef5d15fba115260bc3c0e0":{"type":"cannotUnsend"}}},"c1"]"#,
    );
    assert_example::<SubmissionGet>(
        r#"["EmailSubmission/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["recipientCount","holdUntil","state","failure","updated"]},"c0"]"#,
    );
    assert_example::<SubmissionGetAnswer>(
        r#"["EmailSubmission/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","recipientCount":2,"holdUntil":1778803210,"state":"held","failure":null,"updated":1778803200}],"notFound":[]},"c0"]"#,
    );
}

#[test]
fn the_examples_of_the_submission_key_come_back_byte_for_byte() {
    assert_example::<KeyGet>(
        r#"["Key/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["submissionKey"]},"c0"]"#,
    );
    assert_example::<KeyGetAnswer>(
        r#"["Key/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"singleton","submissionKey":"AQID"}],"notFound":[]},"c0"]"#,
    );
}
