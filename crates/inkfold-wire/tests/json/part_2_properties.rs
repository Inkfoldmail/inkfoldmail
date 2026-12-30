//! Whatever a type of SCR-061, Part 2, can hold is written and read again as the same value.
//! `Key/get` is in `object_properties.rs`.

use std::fmt::Debug;

use inkfold_wire::{
    AccountId, AliasGet, AliasGetAnswer, AliasObject, AliasPatch, AliasProperty, AliasSet,
    AliasSetAnswer, AliasState, AnyId, Bytes, CreationId, DeviceGet, DeviceGetAnswer, DeviceId,
    DeviceObject, DevicePatch, DeviceProperty, DeviceRenewCert, DeviceRenewCertAnswer,
    DeviceRevoke, DeviceRevokeAnswer, DeviceSet, DeviceSetAnswer, Error, FixedBytes, Given,
    KeyHashes, KeyLookupAnswer, KeyLookupQuery, KeyPatch, KeySet, KeySetAnswer, Kill,
    LookupAddress, PushCreate, PushGet, PushGetAnswer, PushObject, PushProperty, PushSet,
    PushSetAnswer, QuotaGet, QuotaGetAnswer, QuotaObject, QuotaProperty, SetError, SetErrorName,
    Singleton, UnsignedInt, Updated, WrappedOpenpgp, write,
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

fn account() -> impl Strategy<Value = AccountId> {
    any::<[u8; 16]>().prop_map(AccountId)
}

fn device() -> impl Strategy<Value = DeviceId> {
    any::<[u8; 16]>().prop_map(DeviceId)
}

fn number() -> impl Strategy<Value = UnsignedInt> {
    of(0..1_u64 << 53)
}

fn hash() -> impl Strategy<Value = FixedBytes<32>> {
    uniform32(any::<u8>()).prop_map(FixedBytes)
}

fn bytes() -> impl Strategy<Value = Bytes> {
    vec(any::<u8>(), 1..40).prop_map(Bytes)
}

fn fixed<const N: usize>() -> impl Strategy<Value = FixedBytes<N>> {
    vec(any::<u8>(), N).prop_filter_map("N", |b| b.try_into().ok().map(FixedBytes))
}

fn openpgp() -> impl Strategy<Value = WrappedOpenpgp> {
    of(vec(any::<u8>(), 97..200).prop_map(Bytes))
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
            properties: vec!["keyBundle".to_owned()]
        }),
    ]
}

fn done() -> impl Strategy<Value = Updated> {
    Just(Updated::AsAsked)
}

prop_compose! {
    fn quota_object()(used in option::of(number()), hard_limit in option::of(number())) -> QuotaObject {
        QuotaObject { id: Singleton, used, hard_limit }
    }
}

prop_compose! {
    fn device_object()(
        id in device(),
        enc_name in given(of(bytes())),
        created in option::of(number()),
        revoked in option::of(any::<bool>()),
        cert in given(bytes()),
    ) -> DeviceObject {
        DeviceObject { id, enc_name, created, revoked, cert }
    }
}

prop_compose! {
    fn alias_object()(
        id in hash(),
        state in option::of(select(vec![AliasState::Active, AliasState::Killed])),
        enc_label in given(of(bytes())),
    ) -> AliasObject {
        AliasObject { id, state, enc_label }
    }
}

prop_compose! {
    fn alias_patch()(
        state in option::of(Just(Kill::Killed)),
        enc_label in given(of(bytes())),
    ) -> AliasPatch {
        AliasPatch { state, enc_label }
    }
}

prop_compose! {
    fn key_hashes()(
        key_bundle in given(hash()),
        signed_device_list in given(hash()),
        wrapped_arks in given(hash()),
        wrapped_openpgp in given(hash()),
        wrapped_mek in given(hash()),
        wrapped_thread_hmac in given(hash()),
        wrapped_aik in given(hash()),
    ) -> KeyHashes {
        KeyHashes {
            key_bundle,
            signed_device_list,
            wrapped_arks,
            wrapped_openpgp,
            wrapped_mek,
            wrapped_thread_hmac,
            wrapped_aik,
        }
    }
}

/// Some of the types have no `Debug`, so a failure shows what they were made from.
fn assert_same<T: Serialize + DeserializeOwned + PartialEq>(
    value: &T,
) -> Result<(), TestCaseError> {
    let read = write(value).and_then(read_as::<T>);
    prop_assert!(read.is_ok_and(|read| read == *value));
    Ok(())
}

proptest! {
    #[test]
    fn a_key_lookup_and_its_answer_come_back(
        account_id in account(),
        address in any::<String>().prop_filter("3 to 254 bytes", |text| (3..=254).contains(&text.len())),
        keys in vec(bytes(), 0..=8),
    ) {
        let address = LookupAddress::try_from(address).unwrap();
        assert_same(&KeyLookupQuery { account_id, address: address.clone() })?;
        assert_same(&KeyLookupAnswer { account_id, address, keys })?;
    }

    #[test]
    fn a_get_and_its_answer_come_back(
        account_id in account(),
        (ones, devices, aliases) in (
            option::of(vec(any_id(), 0..4)),
            option::of(vec(device(), 0..4)),
            option::of(vec(hash(), 0..4)),
        ),
        (of_quota, of_device, of_push, of_alias) in (
            given(vec(select(vec![QuotaProperty::Id, QuotaProperty::HardLimit]), 0..3)),
            given(vec(select(vec![DeviceProperty::Id, DeviceProperty::Cert]), 0..3)),
            given(vec(Just(PushProperty::Id), 0..3)),
            given(vec(select(vec![AliasProperty::Id, AliasProperty::EncLabel]), 0..3)),
        ),
        (quota_list, device_list, push_list, alias_list) in (
            vec(quota_object(), 0..3),
            vec(device_object(), 0..3),
            vec(device().prop_map(|id| PushObject { id }), 0..3),
            vec(alias_object(), 0..3),
        ),
    ) {
        let not_found = ones.clone().unwrap_or_default();
        assert_same(&QuotaGet { account_id, ids: ones, properties: of_quota })?;
        assert_same(&QuotaGetAnswer { account_id, list: quota_list, not_found })?;
        let not_found = devices.clone().unwrap_or_default();
        assert_same(&DeviceGet { account_id, ids: devices.clone(), properties: of_device })?;
        assert_same(&DeviceGetAnswer { account_id, list: device_list, not_found: not_found.clone() })?;
        assert_same(&PushGet { account_id, ids: devices, properties: of_push })?;
        assert_same(&PushGetAnswer { account_id, list: push_list, not_found })?;
        let not_found = aliases.clone().unwrap_or_default();
        assert_same(&AliasGet { account_id, ids: aliases, properties: of_alias })?;
        assert_same(&AliasGetAnswer { account_id, list: alias_list, not_found })?;
    }

    #[test]
    fn a_set_of_keys_and_its_answer_come_back(
        account_id in account(),
        if_unchanged in key_hashes(),
        read_hash in vec(option::of(hash()), 7),
        patch in option::of((
            any_id(),
            (option::of(of(bytes())), option::of(of(bytes())), option::of(fixed::<213>())),
            (option::of(openpgp()), option::of(fixed()), option::of(fixed()), option::of(fixed())),
        )),
        updated in btree_map(Just(Singleton), done(), 0..2),
        not_updated in btree_map(any_id(), set_error(), 0..4),
    ) {
        let update = patch.into_iter().map(|(id, first, rest)| {
            let (key_bundle, signed_device_list, wrapped_arks) = first;
            let (wrapped_openpgp, wrapped_mek, wrapped_thread_hmac, wrapped_aik) = rest;
            (id, KeyPatch {
                key_bundle,
                signed_device_list,
                wrapped_arks,
                wrapped_openpgp,
                wrapped_mek,
                wrapped_thread_hmac,
                wrapped_aik,
            })
        });
        let mut set = KeySet { account_id, if_unchanged, update: update.collect() };
        // As it was made, the hashes mostly name something else than the patch.
        let patch = set.update.values().next();
        let replaced = [
            patch.is_some_and(|patch| patch.key_bundle.is_some()),
            patch.is_some_and(|patch| patch.signed_device_list.is_some()),
            patch.is_some_and(|patch| patch.wrapped_arks.is_some()),
            patch.is_some_and(|patch| patch.wrapped_openpgp.is_some()),
            patch.is_some_and(|patch| patch.wrapped_mek.is_some()),
            patch.is_some_and(|patch| patch.wrapped_thread_hmac.is_some()),
            patch.is_some_and(|patch| patch.wrapped_aik.is_some()),
        ];
        let named = &set.if_unchanged;
        let named = [
            &named.key_bundle,
            &named.signed_device_list,
            &named.wrapped_arks,
            &named.wrapped_openpgp,
            &named.wrapped_mek,
            &named.wrapped_thread_hmac,
            &named.wrapped_aik,
        ];
        if named.map(|hash| !hash.is_absent()) == replaced {
            assert_same(&set)?;
        } else {
            let read = write(&set).and_then(read_as::<KeySet>);
            prop_assert_eq!(read.err(), Some(Error::WrongShape));
        }
        let [
            key_bundle,
            signed_device_list,
            wrapped_arks,
            wrapped_openpgp,
            wrapped_mek,
            wrapped_thread_hmac,
            wrapped_aik,
        ] = [0, 1, 2, 3, 4, 5, 6].map(|place| {
            if replaced[place] { read_hash[place].clone().map_or(Given::Null, Given::Value) } else { Given::Absent }
        });
        set.if_unchanged = KeyHashes {
            key_bundle,
            signed_device_list,
            wrapped_arks,
            wrapped_openpgp,
            wrapped_mek,
            wrapped_thread_hmac,
            wrapped_aik,
        };
        assert_same(&set)?;
        assert_same(&KeySetAnswer { account_id, updated, not_updated })?;
    }

    #[test]
    fn a_change_of_devices_and_its_answer_come_back(
        account_id in account(),
        update in btree_map(device(), given(of(bytes())).prop_map(|enc_name| DevicePatch { enc_name }), 0..4),
        updated in btree_map(device(), done(), 0..4),
        refused in btree_map(device(), set_error(), 0..4),
        ids in vec(device(), 1..=16),
        cert in bytes(),
    ) {
        assert_same(&DeviceSet { account_id, update })?;
        assert_same(&DeviceSetAnswer { account_id, updated, not_updated: refused.clone() })?;
        assert_same(&DeviceRevoke { account_id, ids: ids.clone() })?;
        assert_same(&DeviceRevokeAnswer { account_id, revoked: ids, not_revoked: refused })?;
        assert_same(&DeviceRenewCert { account_id })?;
        assert_same(&DeviceRenewCertAnswer { account_id, cert })?;
    }

    #[test]
    fn a_set_of_subscriptions_and_its_answer_come_back(
        account_id in account(),
        create in option::of(btree_map(creation(), hash(), 0..2)),
        destroy in option::of(vec(device(), 0..4)),
        created in btree_map(creation(), device().prop_map(|id| PushObject { id }), 0..2),
        not_created in btree_map(creation(), set_error(), 0..2),
        destroyed in vec(device(), 0..4),
        not_destroyed in btree_map(device(), set_error(), 0..4),
    ) {
        let create = create.map(|create| {
            create.into_iter().map(|(id, handle)| (id, PushCreate { handle })).collect()
        });
        assert_same(&PushSet { account_id, create, destroy })?;
        assert_same(&PushSetAnswer { account_id, created, not_created, destroyed, not_destroyed })?;
    }

    #[test]
    fn a_set_of_aliases_and_its_answer_come_back(
        account_id in account(),
        update in btree_map(hash(), alias_patch(), 0..4),
        updated in btree_map(hash(), done(), 0..4),
        not_updated in btree_map(hash(), set_error(), 0..4),
    ) {
        assert_same(&AliasSet { account_id, update })?;
        assert_same(&AliasSetAnswer { account_id, updated, not_updated })?;
    }
}
