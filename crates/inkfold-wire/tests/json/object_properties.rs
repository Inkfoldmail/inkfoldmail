//! Whatever a type of SCR-061, Part 1, can hold is written and read again as the same value.

use std::collections::BTreeMap;
use std::fmt::Debug;

use inkfold_wire::{
    AccountId, AnyId, Between, BlobId, Bytes, BytesBetween, Cancel, CreationId, EmailFilter,
    EmailGet, EmailGetAnswer, EmailId, EmailObject, EmailPatch, EmailProperty, EmailQuery,
    EmailQueryAnswer, EmailSet, EmailSetAnswer, EmailSort, EmailSortProperty, False, FixedBytes,
    Given, KeyBundle, KeyGet, KeyGetAnswer, KeyObject, KeyProperty, Keyword, MailboxCreate,
    MailboxGet, MailboxGetAnswer, MailboxId, MailboxObject, MailboxPatch, MailboxProperty,
    MailboxRole, MailboxSet, MailboxSetAnswer, SetError, SetErrorName, SignedDeviceList, Singleton,
    State, SubmissionCreate, SubmissionFailure, SubmissionGet, SubmissionGetAnswer, SubmissionId,
    SubmissionObject, SubmissionPatch, SubmissionProperty, SubmissionSet, SubmissionSetAnswer,
    SubmissionState, ThreadGet, ThreadGetAnswer, ThreadObject, ThreadProperty, True, UnsignedInt,
    Updated, WrappedAik, WrappedArks, WrappedMek, WrappedOpenpgp, WrappedThreadHmac, write,
};
use proptest::array::uniform32;
use proptest::collection::{btree_map, vec};
use proptest::option;
use proptest::prelude::*;
use proptest::sample::select;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::support::read_as;

/// The values that a type takes, out of those of a wider one.
fn of<A: Debug + Clone, B: TryFrom<A> + Debug>(
    wide: impl Strategy<Value = A>,
) -> impl Strategy<Value = B> {
    wide.prop_filter_map("out of its limits", |value| B::try_from(value).ok())
}

fn given<T: Debug + Clone>(value: impl Strategy<Value = T>) -> impl Strategy<Value = Given<T>> {
    prop_oneof![
        Just(Given::Absent),
        Just(Given::Null),
        value.prop_map(Given::Value)
    ]
}

fn map<K: Debug + Ord, V: Debug>(
    key: impl Strategy<Value = K>,
    value: impl Strategy<Value = V>,
) -> impl Strategy<Value = BTreeMap<K, V>> {
    btree_map(key, value, 0..4)
}

fn account() -> impl Strategy<Value = AccountId> {
    any::<[u8; 16]>().prop_map(AccountId)
}

fn mailbox() -> impl Strategy<Value = MailboxId> {
    of(1..=i64::MAX)
}

fn email() -> impl Strategy<Value = EmailId> {
    of(1..=i64::MAX)
}

fn submission() -> impl Strategy<Value = SubmissionId> {
    any::<[u8; 16]>().prop_map(SubmissionId)
}

fn state() -> impl Strategy<Value = State> {
    of(0..=i64::MAX)
}

fn number() -> impl Strategy<Value = UnsignedInt> {
    of(0..1_u64 << 53)
}

fn between<const MIN: i64, const MAX: i64>() -> impl Strategy<Value = Between<MIN, MAX>> {
    of(MIN..=MAX)
}

fn hash() -> impl Strategy<Value = FixedBytes<32>> {
    uniform32(any::<u8>()).prop_map(FixedBytes)
}

fn bytes() -> impl Strategy<Value = Bytes> {
    vec(any::<u8>(), 1..40).prop_map(Bytes)
}

fn creation() -> impl Strategy<Value = CreationId> {
    "[A-Za-z0-9_-]{1,9}".prop_filter_map("an id", |id| read_as(format!("\"{id}\"")).ok())
}

fn any_id() -> impl Strategy<Value = AnyId> {
    "[A-Za-z0-9_-]{1,9}".prop_filter_map("an id", |id| read_as(format!("\"{id}\"")).ok())
}

fn set_error() -> impl Strategy<Value = SetError> {
    prop_oneof![
        select(vec![SetErrorName::Forbidden, SetErrorName::NotFound]).prop_map(SetError::Only),
        Just(SetError::InvalidProperties {
            properties: vec!["parentId".to_owned()]
        }),
        submission().prop_map(|existing_id| SetError::AlreadyExists { existing_id }),
    ]
}

fn role() -> impl Strategy<Value = MailboxRole> {
    select(vec![
        MailboxRole::Inbox,
        MailboxRole::Drafts,
        MailboxRole::Archive,
    ])
}

fn keyword() -> impl Strategy<Value = Keyword> {
    select(vec![
        Keyword::Seen,
        Keyword::Flagged,
        Keyword::Answered,
        Keyword::Forwarded,
        Keyword::Draft,
    ])
}

prop_compose! {
    fn mailbox_object()(
        id in mailbox(),
        role in given(role()),
        enc_name in option::of(of(bytes())),
        parent_id in given(mailbox()),
        sort in option::of(between()),
    ) -> MailboxObject {
        MailboxObject { id, role, enc_name, parent_id, sort }
    }
}

prop_compose! {
    fn mailbox_create()(
        role in given(role()),
        enc_name in of(bytes()),
        parent_id in given(mailbox()),
        sort in option::of(between()),
    ) -> MailboxCreate {
        MailboxCreate { role, enc_name, parent_id, sort }
    }
}

prop_compose! {
    fn mailbox_patch()(
        enc_name in option::of(of(bytes())),
        parent_id in given(mailbox()),
        sort in option::of(between()),
    ) -> MailboxPatch {
        MailboxPatch { enc_name, parent_id, sort }
    }
}

prop_compose! {
    fn email_object()(
        id in email(),
        (blob_id, pkesk, envelope) in (
            option::of(any::<[u8; 16]>().prop_map(BlobId)),
            option::of(bytes()),
            option::of(bytes()),
        ),
        (routing, edge_sig) in (
            option::of(vec(any::<u8>(), 39).prop_filter_map("39", |b| b.try_into().ok().map(FixedBytes))),
            option::of(vec(any::<u8>(), 64).prop_filter_map("64", |b| b.try_into().ok().map(FixedBytes))),
        ),
        seal_epoch in option::of(any::<u32>()),
        mailbox_ids in option::of(btree_map(mailbox(), Just(True::Yes), 1..4)),
        keywords in option::of(map(keyword(), Just(True::Yes))),
        received_hour in option::of(number()),
        size_bucket in option::of(between()),
        thread_hint in given(hash()),
    ) -> EmailObject {
        EmailObject {
            id, blob_id, pkesk, envelope, routing, edge_sig, seal_epoch, mailbox_ids, keywords, received_hour,
            size_bucket, thread_hint,
        }
    }
}

prop_compose! {
    fn email_filter()(
        in_mailbox in option::of(mailbox()),
        has_keyword in option::of(keyword()),
        not_keyword in option::of(keyword()),
        after_hour in option::of(number()),
        before_hour in option::of(number()),
    ) -> EmailFilter {
        EmailFilter { in_mailbox, has_keyword, not_keyword, after_hour, before_hour }
    }
}

prop_compose! {
    fn email_patch()(
        keywords in map(keyword(), option::of(Just(True::Yes))),
        mailbox_ids in map(mailbox(), option::of(Just(True::Yes))),
        thread_hint in given(hash()),
    ) -> EmailPatch {
        EmailPatch { keywords, mailbox_ids, thread_hint }
    }
}

prop_compose! {
    fn submission_object()(
        id in submission(),
        recipient_count in option::of(between()),
        hold_until in given(number()),
        state in option::of(select(vec![SubmissionState::Held, SubmissionState::Failed])),
        failure in given(select(vec![SubmissionFailure::KeyExpired, SubmissionFailure::Refused])),
        updated in option::of(number()),
    ) -> SubmissionObject {
        SubmissionObject { id, recipient_count, hold_until, state, failure, updated }
    }
}

prop_compose! {
    fn submission_create()(
        id in submission(),
        blob_id in any::<[u8; 16]>().prop_map(BlobId),
        key_id in hash(),
        recipient_count in between(),
        hold_until in given(number()),
    ) -> SubmissionCreate {
        SubmissionCreate { id, blob_id, key_id, recipient_count, hold_until }
    }
}

prop_compose! {
    fn thread_object()(id in hash(), email_ids in option::of(vec(email(), 0..4))) -> ThreadObject {
        ThreadObject { id, email_ids }
    }
}

/// The members of a [`KeyObject`], which has no `Debug` for `proptest` to show.
type Keys = (
    Given<SubmissionKey>,
    Given<KeyBundle>,
    Given<SignedDeviceList>,
    Given<WrappedArks>,
    (
        Option<WrappedOpenpgp>,
        Option<WrappedMek>,
        Option<WrappedThreadHmac>,
        Option<WrappedAik>,
    ),
);
type SubmissionKey = BytesBetween<1, 1_048_572>;

fn keys() -> impl Strategy<Value = Keys> {
    fn fixed<const N: usize>() -> impl Strategy<Value = FixedBytes<N>> {
        vec(any::<u8>(), N).prop_filter_map("N", |b| b.try_into().ok().map(FixedBytes))
    }
    let openpgp = of(vec(any::<u8>(), 97..200).prop_map(Bytes));
    (
        given(of(bytes())),
        given(of(bytes())),
        given(of(bytes())),
        given(fixed()),
        (
            option::of(openpgp),
            option::of(fixed()),
            option::of(fixed()),
            option::of(fixed()),
        ),
    )
}

fn key_object(keys: Keys) -> KeyObject {
    let (submission_key, key_bundle, signed_device_list, wrapped_arks, further) = keys;
    let (wrapped_openpgp, wrapped_mek, wrapped_thread_hmac, wrapped_aik) = further;
    KeyObject {
        id: Singleton,
        submission_key,
        key_bundle,
        signed_device_list,
        wrapped_arks,
        wrapped_openpgp,
        wrapped_mek,
        wrapped_thread_hmac,
        wrapped_aik,
    }
}

fn assert_same<T: Serialize + DeserializeOwned + Debug + PartialEq>(
    value: &T,
) -> Result<(), TestCaseError> {
    let read = write(value).and_then(read_as::<T>);
    prop_assert_eq!(read.as_ref(), Ok(value));
    Ok(())
}

proptest! {
    #[test]
    fn a_get_and_its_answer_come_back(
        (account_id, state) in (account(), state()),
        (mailboxes, emails, threads, submissions, keys) in (
            option::of(vec(mailbox(), 0..4)),
            vec(email(), 0..4),
            vec(hash(), 0..4),
            option::of(vec(submission(), 0..4)),
            option::of(vec(any_id(), 0..4)),
        ),
        (of_mailbox, of_email, of_thread, of_submission, of_key) in (
            given(vec(select(vec![MailboxProperty::Id, MailboxProperty::EncName]), 0..3)),
            given(vec(select(vec![EmailProperty::Id, EmailProperty::Pkesk]), 0..3)),
            given(vec(select(vec![ThreadProperty::Id, ThreadProperty::EmailIds]), 0..3)),
            given(vec(select(vec![SubmissionProperty::Id, SubmissionProperty::Failure]), 0..3)),
            given(vec(select(vec![KeyProperty::Id, KeyProperty::SubmissionKey]), 0..3)),
        ),
        (mailbox_list, email_list, thread_list, submission_list, key_list) in (
            vec(mailbox_object(), 0..3),
            vec(email_object(), 0..3),
            vec(thread_object(), 0..3),
            vec(submission_object(), 0..3),
            vec(keys(), 0..3),
        ),
    ) {
        let not_found = mailboxes.clone().unwrap_or_default();
        assert_same(&MailboxGet { account_id, ids: mailboxes, properties: of_mailbox })?;
        assert_same(&MailboxGetAnswer { account_id, state, list: mailbox_list, not_found })?;
        let not_found = emails.clone();
        assert_same(&EmailGet { account_id, ids: emails, properties: of_email })?;
        assert_same(&EmailGetAnswer { account_id, state, list: email_list, not_found })?;
        let not_found = threads.clone();
        assert_same(&ThreadGet { account_id, ids: threads, properties: of_thread })?;
        assert_same(&ThreadGetAnswer { account_id, list: thread_list, not_found })?;
        let not_found = submissions.clone().unwrap_or_default();
        assert_same(&SubmissionGet { account_id, ids: submissions, properties: of_submission })?;
        assert_same(&SubmissionGetAnswer { account_id, list: submission_list, not_found })?;
        let not_found = keys.clone().unwrap_or_default();
        assert_same(&KeyGet { account_id, ids: keys, properties: of_key })?;
        let list = key_list.into_iter().map(key_object).collect();
        let answer = KeyGetAnswer { account_id, list, not_found };
        prop_assert!(write(&answer).and_then(read_as::<KeyGetAnswer>) == Ok(answer));
    }

    #[test]
    fn a_set_of_mailboxes_and_its_answer_come_back(
        (account_id, if_in_state, old_state, new_state) in (account(), given(state()), state(), state()),
        create in option::of(map(creation(), mailbox_create())),
        update in option::of(map(mailbox(), mailbox_patch())),
        destroy in option::of(vec(mailbox(), 0..4)),
        created in map(creation(), mailbox_object()),
        not_created in map(creation(), set_error()),
        updated in map(mailbox(), Just(Updated::AsAsked)),
        (not_updated, not_destroyed) in (map(mailbox(), set_error()), map(mailbox(), set_error())),
        destroyed in vec(mailbox(), 0..4),
    ) {
        assert_same(&MailboxSet { account_id, if_in_state, create, update, destroy })?;
        assert_same(&MailboxSetAnswer {
            account_id, old_state, new_state, created, not_created, updated, not_updated, destroyed, not_destroyed,
        })?;
    }

    #[test]
    fn a_set_of_messages_and_its_answer_come_back(
        (account_id, if_in_state, old_state, new_state) in (account(), given(state()), state(), state()),
        update in option::of(map(email(), email_patch())),
        destroy in option::of(vec(email(), 0..4)),
        updated in map(email(), Just(Updated::AsAsked)),
        (not_updated, not_destroyed) in (map(email(), set_error()), map(email(), set_error())),
        destroyed in vec(email(), 0..4),
    ) {
        assert_same(&EmailSet { account_id, if_in_state, update, destroy })?;
        assert_same(&EmailSetAnswer {
            account_id, old_state, new_state, updated, not_updated, destroyed, not_destroyed,
        })?;
    }

    #[test]
    fn a_query_and_its_answer_come_back(
        (account_id, query_state) in (account(), state()),
        filter in given(email_filter()),
        sort in given(any::<bool>()),
        (position, limit) in (option::of(number()), given(number())),
        calculate_total in option::of(any::<bool>()),
        ids in vec(email(), 0..4),
        (from, total, cut) in (number(), option::of(number()), option::of(number())),
    ) {
        let sort = match sort {
            Given::Absent => Given::Absent,
            Given::Null => Given::Null,
            Given::Value(is_ascending) => {
                let property = EmailSortProperty::ReceivedHour;
                Given::Value([EmailSort { property, is_ascending }])
            }
        };
        assert_same(&EmailQuery { account_id, filter, sort, position, limit, calculate_total })?;
        assert_same(&EmailQueryAnswer {
            account_id, query_state, can_calculate_changes: False::No, position: from, ids, total, limit: cut,
        })?;
    }

    #[test]
    fn a_set_of_submissions_and_its_answer_come_back(
        account_id in account(),
        create in option::of(map(creation(), submission_create())),
        update in option::of(map(submission(), Just(SubmissionPatch { state: Cancel::Canceled }))),
        created in map(creation(), submission_object()),
        not_created in map(creation(), set_error()),
        updated in map(submission(), Just(Updated::AsAsked)),
        not_updated in map(submission(), set_error()),
    ) {
        assert_same(&SubmissionSet { account_id, create, update })?;
        assert_same(&SubmissionSetAnswer { account_id, created, not_created, updated, not_updated })?;
    }
}
