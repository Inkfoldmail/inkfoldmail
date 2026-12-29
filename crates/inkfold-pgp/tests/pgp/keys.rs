//! What a certificate and a secret key must be.

use inkfold_pgp::{Budget, Certificate, Error, SecretKey, Subkey, seal_message};
use pgp::composed::{KeyType, SignedPublicKey, SignedSecretKey};
use pgp::crypto::aead::AeadAlgorithm;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    PacketTrait, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData, UserId,
};
use pgp::ser::Serialize;
use pgp::types::{
    KeyDetails, PacketHeaderVersion, Password, S2kParams, StringToKey, Tag, Timestamp,
};

use crate::support::{MARKER, TEXT, account, budget, generate, open, random, secret};

fn parse(key: &SignedPublicKey) -> Result<Certificate, Error> {
    Certificate::from_bytes(&key.to_bytes().unwrap(), &mut budget())
}

fn seal_to(certificate: &Certificate) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut seipd = Vec::new();
    let pkesk = seal_message(certificate, false, TEXT, &mut seipd)?;
    Ok((pkesk, seipd))
}

/// A signature by the account's primary key over its first subkey.
fn sign_subkey(typ: SignatureType, created: u32, encrypts: bool) -> Signature {
    sign_subkey_of(account(), 0, typ, created, encrypts)
}

/// A signature by a primary key over one of its subkeys.
pub fn sign_subkey_of(
    key: &SignedSecretKey,
    index: usize,
    typ: SignatureType,
    created: u32,
    encrypts: bool,
) -> Signature {
    let mut flags = pgp::packet::KeyFlags::default();
    flags.set_encrypt_storage(encrypts);
    let mut config = SignatureConfig::from_key(&mut random(), &key.primary_key, typ).unwrap();
    config.hashed_subpackets = [
        SubpacketData::SignatureCreationTime(Timestamp::from_secs(created)),
        SubpacketData::IssuerFingerprint(key.fingerprint()),
        SubpacketData::KeyFlags(flags),
    ]
    .map(|data| Subpacket::regular(data).unwrap())
    .into();
    config
        .sign_subkey_binding(
            &key.primary_key,
            key.primary_key.public_key(),
            &Password::empty(),
            key.secret_subkeys[index].key.public_key(),
        )
        .unwrap()
}

/// A revocation of a primary key.
pub fn revoke_primary_key(key: &SignedSecretKey) -> Signature {
    let primary = &key.primary_key;
    SignatureConfig::from_key(&mut random(), primary, SignatureType::KeyRevocation)
        .unwrap()
        .sign_key(primary, &Password::empty(), primary.public_key())
        .unwrap()
}

#[test]
fn a_subkey_that_the_primary_key_did_not_sign_is_refused() {
    let mut key = account().to_public_key();
    let stranger = generate(&[KeyType::MlKem768X25519]).to_public_key();
    key.public_subkeys = stranger.public_subkeys;
    assert_eq!(parse(&key).unwrap_err(), Error::Certificate);
}

#[test]
fn a_revoked_certificate_is_refused() {
    let mut public = account().to_public_key();
    public
        .details
        .revocation_signatures
        .push(revoke_primary_key(account()));
    assert_eq!(parse(&public).unwrap_err(), Error::Certificate);
}

#[test]
fn a_revoked_subkey_is_not_used() {
    let mut key = account().to_public_key();
    // Older than the binding: a revocation is final all the same.
    let revocation = sign_subkey(SignatureType::SubkeyRevocation, 1, true);
    key.public_subkeys[0].signatures.push(revocation);
    let error = seal_to(&parse(&key).unwrap()).unwrap_err();
    assert_eq!(error, Error::NoSubkey(Subkey::MlKem768X25519));
}

pub fn with_header(packet: &impl PacketTrait) -> Vec<u8> {
    let mut bytes = Vec::new();
    packet.to_writer_with_header(&mut bytes).unwrap();
    bytes
}

/// A packet that a signature can stand after.
#[derive(Debug, Clone, Copy, PartialEq)]
enum After {
    PrimaryKey,
    UserId,
    Subkey,
}

/// A packet with this first byte, which holds the tag.
pub fn packet(first: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    [&[first, 0xFF], &length[..], body].concat()
}

/// Parses a certificate and seals to it, and parses a secret key.
fn use_both(certificate: &[u8], secret: &[u8]) -> [Result<(), Error>; 2] {
    [
        Certificate::from_bytes(certificate, &mut budget())
            .and_then(|certificate| seal_to(&certificate).map(|_| ())),
        SecretKey::from_bytes(secret, &mut budget()).map(|_| ()),
    ]
}

/// The account's certificate and secret key, each with one more signature packet.
fn with_signature(after: After, body: &[u8]) -> [Result<(), Error>; 2] {
    with_packet(after, &packet(0xC2, body))
}

/// The account's certificate and secret key, each with one more packet. The key has one subkey, and a
/// user id only where the packet is to follow one.
fn with_packet(after: After, more: &[u8]) -> [Result<(), Error>; 2] {
    let mut packet = Vec::new();
    if after == After::UserId {
        packet.extend([0xCD, 1, b'a']);
    }
    packet.extend(more);

    let mut key = account().clone();
    key.secret_subkeys.truncate(1);
    let mut no_subkey = key.clone();
    no_subkey.secret_subkeys.clear();
    let insert = |whole: Vec<u8>, no_subkey: Vec<u8>, primary: Vec<u8>| {
        let start = match after {
            After::PrimaryKey => primary,
            After::UserId => no_subkey,
            After::Subkey => whole.clone(),
        };
        let end = whole.strip_prefix(&start[..]).unwrap();
        [&start, &packet[..], end].concat()
    };
    let public = key.to_public_key();
    let certificate = insert(
        public.to_bytes().unwrap(),
        no_subkey.to_public_key().to_bytes().unwrap(),
        with_header(&public.primary_key),
    );
    let secret = insert(
        key.to_bytes().unwrap(),
        no_subkey.to_bytes().unwrap(),
        with_header(&key.primary_key),
    );
    use_both(&certificate, &secret)
}

/// The bytes of a signature with the byte at `index` replaced: 0 is the version, 1 the type, 2 the
/// public-key algorithm, 3 the hash algorithm, and 4 the first of the hashed length.
fn altered(signature: &Signature, index: usize, value: u8) -> Vec<u8> {
    let mut body = signature.to_bytes().unwrap();
    body[index] = value;
    body
}

#[test]
fn a_revocation_of_another_version_is_refused_and_not_dropped() {
    let subkey = sign_subkey(SignatureType::SubkeyRevocation, 1, true);
    let primary = revoke_primary_key(account());
    let refused = [Err(Error::SignatureVersion); 2];
    for version in [0, 2, 3, 4, 5, 7, 255] {
        let result = with_signature(After::Subkey, &altered(&subkey, 0, version));
        assert_eq!(result, refused, "subkey, version {version}");
        let result = with_signature(After::PrimaryKey, &altered(&primary, 0, version));
        assert_eq!(result, refused, "primary key, version {version}");
    }
    // The same packets as they were signed.
    let revoked = Err(Error::NoSubkey(Subkey::MlKem768X25519));
    let result = with_signature(After::Subkey, &altered(&subkey, 0, 6));
    assert_eq!(result, [revoked, Ok(())]);
    let result = with_signature(After::PrimaryKey, &altered(&primary, 0, 6));
    assert_eq!(result, [Err(Error::Certificate), Ok(())]);
}

#[test]
fn a_malformed_revocation_is_refused_and_not_dropped() {
    let revocation = sign_subkey(SignatureType::SubkeyRevocation, 1, true);
    let whole = revocation.to_bytes().unwrap();
    let refused = [Err(Error::Damaged); 2];
    assert_eq!(with_signature(After::Subkey, &[]), refused);
    assert_eq!(
        with_signature(After::Subkey, &[&whole[..], &[0]].concat()),
        refused
    );
    let cut_off = &whole[..whole.len() - 1];
    assert_eq!(with_signature(After::Subkey, cut_off), refused);
    // A hashed part that is longer than the packet, and an unknown hash algorithm.
    assert_eq!(
        with_signature(After::Subkey, &altered(&revocation, 4, 1)),
        refused
    );
    assert_eq!(
        with_signature(After::Subkey, &altered(&revocation, 3, 99)),
        refused
    );
}

/// The old form of the header with an indeterminate length, on the last packet: a good binding.
#[test]
fn a_signature_packet_without_a_length_is_refused() {
    let binding = sign_subkey(SignatureType::SubkeyBinding, 10, true);
    let body = binding.to_bytes().unwrap();
    let with_length = with_signature(After::Subkey, &body);
    assert_eq!(with_length, [Ok(()); 2]);
    let without = with_packet(After::Subkey, &[&[0x8B], &body[..]].concat());
    assert_eq!(without, [Err(Error::Damaged); 2]);
}

#[test]
fn a_signature_of_a_type_that_has_no_place_is_refused_and_not_dropped() {
    let refused = [Err(Error::UnexpectedPacket); 2];
    let subkey = sign_subkey(SignatureType::SubkeyRevocation, 1, true);
    for typ in [0x00, 0x10, 0x19, 0x1F, 0x29, 0x30, 0xFF] {
        let result = with_signature(After::Subkey, &altered(&subkey, 1, typ));
        assert_eq!(result, refused, "type {typ:#x}");
    }
    for typ in [0x18, 0x1F, 0x20, 0x28] {
        let result = with_signature(After::UserId, &altered(&subkey, 1, typ));
        assert_eq!(result, refused, "type {typ:#x} after a user id");
    }
    // These get to the library, and the signature is not good: self-certification and its revocation.
    for typ in [0x13, 0x30] {
        let result = with_signature(After::UserId, &altered(&subkey, 1, typ));
        assert_eq!(result, [Err(Error::Certificate), Ok(())], "type {typ:#x}");
    }
    // Both are good signatures. Each stands where the other belongs.
    let primary = revoke_primary_key(account()).to_bytes().unwrap();
    assert_eq!(with_signature(After::Subkey, &primary), refused);
    assert_eq!(
        with_signature(After::PrimaryKey, &subkey.to_bytes().unwrap()),
        refused
    );
}

#[test]
fn a_revocation_with_an_unknown_key_algorithm_is_not_dropped() {
    let revocation = sign_subkey(SignatureType::SubkeyRevocation, 1, true);
    let [certificate, _] = with_signature(After::Subkey, &altered(&revocation, 2, 99));
    assert_eq!(certificate, Err(Error::Certificate));
}

#[test]
fn the_newest_binding_says_whether_a_subkey_encrypts() {
    let missing = Err(Error::NoSubkey(Subkey::MlKem768X25519));
    for (bindings, expected) in [
        ([(10, false), (20, true)], Ok(())),
        ([(20, true), (10, false)], Ok(())),
        ([(10, true), (20, false)], missing),
        ([(20, false), (10, true)], missing),
        // Of the same second: the file order does not decide, "does not encrypt" does.
        ([(10, true), (10, false)], missing),
        ([(10, false), (10, true)], missing),
    ] {
        let mut key = account().to_public_key();
        key.public_subkeys[0].signatures = bindings
            .map(|(created, encrypts)| sign_subkey(SignatureType::SubkeyBinding, created, encrypts))
            .into();
        let sealed = seal_to(&parse(&key).unwrap()).map(|_| ());
        assert_eq!(sealed, expected, "{bindings:?}");
    }
}

#[test]
fn the_newest_subkey_is_used() {
    let key = rotated_key();
    let (old, new) = (&key.secret_subkeys[0], &key.secret_subkeys[1]);
    assert!(old.created_at() < new.created_at());
    for order in [[old, new], [new, old]] {
        let mut key = key.clone();
        key.secret_subkeys = order.map(Clone::clone).into();
        let (pkesk, seipd) = seal_to(&parse(&key.to_public_key()).unwrap()).unwrap();
        key.secret_subkeys = vec![old.clone()];
        assert_eq!(open(&pkesk, &seipd, &secret(&key)), Err(Error::WrongKey));
        key.secret_subkeys = vec![new.clone()];
        assert_eq!(open(&pkesk, &seipd, &secret(&key)).unwrap(), TEXT);
    }
}

pub fn both_forms(key: &SignedSecretKey) -> [Vec<u8>; 2] {
    [
        key.to_public_key().to_bytes().unwrap(),
        key.to_bytes().unwrap(),
    ]
}

#[test]
fn a_subkey_without_a_signature_is_refused_and_not_dropped() {
    // The newest of its kind and the last packet, then with the older one, which is signed, behind it.
    for newest in [1, 0] {
        let mut key = rotated_key();
        if newest == 0 {
            key.secret_subkeys.swap(0, 1);
        }
        let mut public = key.to_public_key();
        public.public_subkeys[newest].signatures.clear();
        key.secret_subkeys[newest].signatures.clear();
        let result = use_both(&public.to_bytes().unwrap(), &key.to_bytes().unwrap());
        assert_eq!(result, [Err(Error::Unsigned); 2], "subkey {newest}");
    }
}

#[test]
fn a_user_id_without_a_signature_is_refused_and_not_dropped() {
    let refused = [Err(Error::Unsigned); 2];
    assert_eq!(with_packet(After::UserId, &[]), refused);
    // Followed by another user id.
    assert_eq!(with_packet(After::UserId, &[0xCD, 1, b'b']), refused);
}

/// The library stops at a user id behind a subkey: it drops that and every subkey after it.
#[test]
fn a_user_id_behind_a_subkey_is_refused_and_nothing_after_it_dropped() {
    let key = rotated_key();
    let mut start = key.clone();
    let newest = start.secret_subkeys.pop().unwrap();
    let primary = &key.primary_key;
    let id = UserId::from_str(PacketHeaderVersion::New, "a").unwrap();
    let certification =
        SignatureConfig::from_key(&mut random(), primary, SignatureType::CertPositive)
            .unwrap()
            .sign_certification(
                primary,
                primary.public_key(),
                &Password::empty(),
                Tag::UserId,
                &id,
            )
            .unwrap();
    let user = [with_header(&id), with_header(&certification)].concat();
    let [certificate, secret] = both_forms(&start);
    let result = use_both(
        &[
            &certificate[..],
            &user,
            &newest.signed_public_key().to_bytes().unwrap(),
        ]
        .concat(),
        &[&secret[..], &user, &newest.to_bytes().unwrap()].concat(),
    );
    assert_eq!(result, [Err(Error::UnexpectedPacket); 2]);
}

#[test]
fn a_subkey_that_the_library_cannot_parse_is_refused_and_not_dropped() {
    /// The key with the packet of its newest subkey altered. The signature stays.
    fn alter(alteration: fn(&mut Vec<u8>)) -> [Result<(), Error>; 2] {
        let key = rotated_key();
        let newest = &key.secret_subkeys[1];
        let mut older = key.clone();
        older.secret_subkeys.truncate(1);
        let [certificate, secret] = both_forms(&older);
        let signature = with_header(&newest.signatures[0]);
        let mut public = newest.key.public_key().to_bytes().unwrap();
        let mut private = newest.key.to_bytes().unwrap();
        alteration(&mut public);
        alteration(&mut private);
        use_both(
            &[&certificate[..], &packet(0xCE, &public), &signature].concat(),
            &[&secret[..], &packet(0xC7, &private), &signature].concat(),
        )
    }
    let refused = [Err(Error::Damaged); 2];
    assert_eq!(alter(|_| {}), [Ok(()); 2]);
    assert_eq!(alter(|body| body.push(0)), refused, "a byte left over");
    assert_eq!(alter(|body| body.truncate(100)), refused, "cut off");
    assert_eq!(alter(|body| body.truncate(6)), refused, "header only");
    // Bytes 6 to 9 are the length of the public part, then come 32 bytes for X25519.
    assert_eq!(alter(|body| body[6..10].fill(0)), refused, "length 0");
    // Too large by one: the library takes it in a public key only, and reads the same key.
    let too_large = alter(|body| body[9] += 1);
    assert_eq!(too_large, [Ok(()), Err(Error::Damaged)]);
    assert_eq!(
        alter(|body| body[42..45].fill(0xFF)),
        refused,
        "a number that ML-KEM does not allow"
    );
}

/// Two subkeys of the same second: the greater fingerprint is used, whatever the file order.
#[test]
fn a_tie_between_two_subkeys_is_broken_by_the_fingerprint() {
    let key = key_with_subkeys_from([1_700_000_000; 2]);
    let mut subkeys = key.secret_subkeys.clone();
    subkeys.sort_by_key(|subkey| subkey.fingerprint().as_bytes().to_vec());
    let greatest = subkeys[1].fingerprint();
    for order in [[0, 1], [1, 0]] {
        let mut key = key.clone();
        key.secret_subkeys = order.map(|index| subkeys[index].clone()).into();
        let (pkesk, seipd) = seal_to(&parse(&key.to_public_key()).unwrap()).unwrap();
        key.secret_subkeys
            .retain(|subkey| subkey.fingerprint() == greatest);
        assert_eq!(open(&pkesk, &seipd, &secret(&key)).unwrap(), TEXT);
    }
}

/// A second copy of a subkey, with only its old binding, would undo what the first copy says.
#[test]
fn a_subkey_that_stands_twice_is_refused() {
    let key = rotated_key();
    let bind = |created, encrypts| {
        sign_subkey_of(&key, 1, SignatureType::SubkeyBinding, created, encrypts)
    };
    let revocation = sign_subkey_of(&key, 1, SignatureType::SubkeyRevocation, 1, true);
    let (on, off) = (bind(10, true), bind(20, false));
    let a = (0, key.secret_subkeys[0].signatures.clone());
    let b = |signatures: &[&Signature]| (1, signatures.iter().copied().cloned().collect());
    let missing = [Err(Error::NoSubkey(Subkey::MlKem768X25519)), Ok(())];
    let refused = [Err(Error::UnexpectedPacket); 2];
    let rows = [
        (vec![b(&[&on, &revocation])], missing),
        (vec![b(&[&on, &revocation]), b(&[&on])], refused),
        (vec![b(&[&on]), b(&[&on, &revocation])], refused),
        (vec![a.clone(), b(&[&on, &revocation])], [Ok(()); 2]),
        (vec![a, b(&[&on, &revocation]), b(&[&on])], refused),
        (vec![b(&[&on, &off])], missing),
        (vec![b(&[&on, &off]), b(&[&on])], refused),
    ];
    for (row, (subkeys, expected)) in rows.into_iter().enumerate() {
        // Put together from packets: the library's own conversion must not have a say in it.
        let mut start = key.clone();
        start.secret_subkeys.clear();
        let [mut certificate, mut secret] = both_forms(&start);
        for (index, signatures) in subkeys {
            let subkey = &key.secret_subkeys[index].key;
            certificate.extend(with_header(subkey.public_key()));
            secret.extend(with_header(subkey));
            for signature in &signatures {
                certificate.extend(with_header(signature));
                secret.extend(with_header(signature));
            }
        }
        assert_eq!(use_both(&certificate, &secret), expected, "row {}", row + 1);
    }
}

/// The library reads a key from the start of a secret key packet and passes over the rest, which can
/// be whole packets.
#[test]
fn a_secret_key_packet_that_holds_more_than_a_key_is_refused() {
    let key = rotated_key();
    let refused = |bytes: &[u8]| {
        assert_eq!(
            SecretKey::from_bytes(bytes, &mut budget()).map(|_| ()),
            Err(Error::Damaged)
        );
    };
    let whole = key.to_bytes().unwrap();
    let primary = key.primary_key.to_bytes().unwrap();
    let behind_primary = &whole[with_header(&key.primary_key).len()..];
    refused(&packet(0xC5, &[&primary[..], behind_primary].concat()));
    // The old form of the header with an indeterminate length: the packet goes on to the end.
    refused(&[&[0x97], &primary[..], behind_primary].concat());
    refused(&[&[0x97], &primary[..]].concat());

    let mut start = key.clone();
    let newest = start.secret_subkeys.pop().unwrap();
    let older = start.secret_subkeys.pop().unwrap();
    let start = start.to_bytes().unwrap();
    let signature = with_header(&older.signatures[0]);
    let body = older.key.to_bytes().unwrap();
    let swallowed = [&body[..], &signature, &newest.to_bytes().unwrap()].concat();
    refused(&[&start[..], &packet(0xC7, &swallowed), &signature].concat());

    for left_over in [1, 65] {
        let longer = |body: &[u8]| [body, &vec![0; left_over]].concat();
        refused(&[&packet(0xC5, &longer(&primary)), behind_primary].concat());
        refused(&[&start[..], &packet(0xC7, &longer(&body)), &signature].concat());
    }
}

#[test]
fn a_key_with_a_user_id_and_two_subkeys_of_each_kind_is_accepted() {
    use pgp::composed::{EncryptionCaps, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    use pgp::types::KeyVersion;
    let subkeys = [
        KeyType::MlKem768X25519,
        KeyType::X25519,
        KeyType::MlKem768X25519,
        KeyType::X25519,
    ]
    .map(|kind| {
        SubkeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(kind)
            .can_encrypt(EncryptionCaps::All)
            .build()
            .unwrap()
    })
    .into();
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .primary_user_id("a".into())
        .subkeys(subkeys)
        .build()
        .unwrap()
        .generate(&mut random())
        .unwrap();
    assert_eq!(key.details.users.len(), 1);
    let certificate = parse(&key.to_public_key()).unwrap();
    let mut seipd = Vec::new();
    let pkesk = seal_message(&certificate, true, TEXT, &mut seipd).unwrap();
    assert_eq!(open(&pkesk, &seipd, &secret(&key)).unwrap(), TEXT);
}

/// A key with a user id and two post-quantum subkeys, made at different times.
pub fn rotated_key() -> SignedSecretKey {
    key_with_subkeys_from([1_700_000_000, 1_750_000_000])
}

fn key_with_subkeys_from(times: [u32; 2]) -> SignedSecretKey {
    use pgp::composed::{EncryptionCaps, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    use pgp::types::KeyVersion;
    let subkeys = times
        .map(|created| {
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V6)
                .key_type(KeyType::MlKem768X25519)
                .can_encrypt(EncryptionCaps::All)
                .created_at(Timestamp::from_secs(created))
                .build()
                .unwrap()
        })
        .into();
    SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .primary_user_id("a".into())
        .subkeys(subkeys)
        .build()
        .unwrap()
        .generate(&mut random())
        .unwrap()
}

#[test]
fn the_input_is_exactly_one_key_of_the_right_kind() {
    let public = account().to_public_key().to_bytes().unwrap();
    let private = account().to_bytes().unwrap();
    let certificate = |bytes: &[u8]| Certificate::from_bytes(bytes, &mut budget()).map(|_| ());
    let secret = |bytes: &[u8]| SecretKey::from_bytes(bytes, &mut budget()).map(|_| ());

    assert_eq!(certificate(&public), Ok(()));
    assert_eq!(secret(&private), Ok(()));
    assert_eq!(certificate(&private), Err(Error::UnexpectedPacket));
    assert_eq!(secret(&public), Err(Error::UnexpectedPacket));
    assert_eq!(certificate(&[]), Err(Error::Damaged));
    assert_eq!(secret(&[]), Err(Error::Damaged));
    assert_eq!(
        certificate(&public[..public.len() - 1]),
        Err(Error::Damaged)
    );
    let with_marker = [&public[..], MARKER].concat();
    assert_eq!(certificate(&with_marker), Err(Error::UnexpectedPacket));
    // A key packet that ends before its algorithm.
    assert_eq!(certificate(&[0xC6, 2, 6, 0]), Err(Error::Damaged));
    let twice = [&public[..], &public].concat();
    assert_eq!(certificate(&twice), Err(Error::UnexpectedPacket));
    let after_marker = [MARKER, &public].concat();
    assert_eq!(certificate(&after_marker), Err(Error::UnexpectedPacket));
}

#[test]
fn inv_5_the_budget_holds_for_keys() {
    let public = account().to_public_key().to_bytes().unwrap();
    let length = public.len() as u64;
    let packets = u32::try_from(pgp::packet::PacketParser::new(&public[..]).count()).unwrap();
    let parse = |bytes, packets, depth| {
        let mut left = Budget {
            bytes,
            packets,
            depth,
        };
        Certificate::from_bytes(&public, &mut left).map(|_| left)
    };
    let nothing_left = Budget {
        bytes: 0,
        packets: 0,
        depth: 1,
    };
    assert_eq!(parse(length, packets, 1).unwrap(), nothing_left);
    assert_eq!(
        parse(length - 1, packets, 1).unwrap_err(),
        Error::BytesSpent
    );
    assert_eq!(
        parse(length, packets - 1, 1).unwrap_err(),
        Error::PacketsSpent
    );
    assert_eq!(parse(length, packets, 0).unwrap_err(), Error::DepthSpent);
}

#[test]
fn a_secret_key_prints_no_key_material() {
    assert_eq!(format!("{:?}", secret(account())), "SecretKey(..)");
}

#[test]
fn a_secret_key_with_a_locked_part_is_refused() {
    let password = Password::from("passphrase");
    // The cheapest key derivation, so that locking the key here is fast.
    let cheap = || S2kParams::Aead {
        sym_alg: SymmetricKeyAlgorithm::AES256,
        aead_mode: AeadAlgorithm::Ocb,
        s2k: StringToKey::new_iterated(&mut random(), HashAlgorithm::Sha256, 0),
        nonce: vec![0; 15].into(),
    };
    let refused = |key: &SignedSecretKey| {
        SecretKey::from_bytes(&key.to_bytes().unwrap(), &mut budget()).map(|_| ())
    };

    let mut primary = account().clone();
    primary
        .primary_key
        .set_password_with_s2k(&password, cheap())
        .unwrap();
    assert_eq!(refused(&primary), Err(Error::LockedKey));

    for index in 0..2 {
        let mut subkey = account().clone();
        subkey.secret_subkeys[index]
            .key
            .set_password_with_s2k(&password, cheap())
            .unwrap();
        assert_eq!(refused(&subkey), Err(Error::LockedKey), "subkey {index}");
    }
}

/// Found by the fuzz target `pgp_import`: a DSA key whose numbers do not fit together makes the
/// library panic while it parses.
const DSA_THAT_PANICS: &[u8] = &[
    0x9B, 0x06, 0xFF, 0x30, 0xA0, 0xA3, 0x11, 0xD4, 0x96, 0xDC, 0xE2, 0x01, 0xD4, 0x96, 0xDC, 0x1F,
    0x00, 0x10, 0xA0, 0x0B, 0x00, 0x0A, 0x00, 0x3A, 0xF6, 0x16, 0x00, 0x22, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x28, 0x00, 0x10, 0x0B, 0x00, 0x0A, 0x00, 0x3A, 0xF6, 0x16, 0x00, 0x22, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x10, 0xA0, 0x0B, 0xA0, 0x0B, 0x00, 0x0A, 0x00,
    0x30, 0xA0, 0xA3, 0x11, 0xD4, 0x96, 0xDC, 0x1F, 0x00, 0xD4, 0x96, 0xDC, 0x8B, 0x02, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x3A, 0xF6, 0x16, 0x00, 0x22, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x28, 0x00, 0x10, 0xA0, 0x0B, 0x00, 0x0A, 0x00, 0x3A, 0x00, 0x16, 0x00, 0x22, 0x01, 0x3A, 0x00,
    0x16, 0x00, 0x22, 0x01, 0x00, 0x00, 0x00, 0x00, 0x90,
];

#[test]
fn a_key_of_another_algorithm_or_version_is_refused_before_it_is_parsed() {
    let certificate = |bytes: &[u8]| Certificate::from_bytes(bytes, &mut budget()).map(|_| ());
    assert_eq!(certificate(DSA_THAT_PANICS), Err(Error::KeyAlgorithm));

    // The same packet as a subkey: the tag is 14 instead of 6.
    let mut subkey = account().to_public_key().to_bytes().unwrap();
    subkey.push(0xBB);
    subkey.extend(&DSA_THAT_PANICS[1..]);
    assert_eq!(certificate(&subkey), Err(Error::KeyAlgorithm));

    let mut version_4 = account().to_public_key().to_bytes().unwrap();
    assert_eq!(version_4[2], 6);
    version_4[2] = 4;
    assert_eq!(certificate(&version_4), Err(Error::KeyVersion));

    for tag in [5, 7] {
        let secret_dsa = [&[0x83 | tag << 2], &DSA_THAT_PANICS[1..]].concat();
        let bytes = if tag == 5 {
            secret_dsa
        } else {
            [account().to_bytes().unwrap(), secret_dsa].concat()
        };
        let refused = SecretKey::from_bytes(&bytes, &mut budget()).unwrap_err();
        assert_eq!(refused, Error::KeyAlgorithm);
    }
}
