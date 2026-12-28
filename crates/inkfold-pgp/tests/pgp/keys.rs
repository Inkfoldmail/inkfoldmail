//! What a certificate and a secret key must be.

use inkfold_pgp::{Budget, Certificate, Error, SecretKey, Subkey, seal_message};
use pgp::composed::{KeyType, SignedPublicKey};
use pgp::crypto::aead::AeadAlgorithm;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, Password, S2kParams, StringToKey, Timestamp};

use crate::support::{MARKER, TEXT, account, budget, generate, open, random, secret};

fn parse(key: &SignedPublicKey) -> Result<Certificate, Error> {
    Certificate::from_bytes(&key.to_bytes().unwrap(), &mut budget())
}

fn seal_to(certificate: &Certificate) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut seipd = Vec::new();
    let pkesk = seal_message(certificate, false, TEXT, &mut seipd)?;
    Ok((pkesk, seipd))
}

/// A signature by the account's primary key over a subkey.
fn sign_subkey(typ: SignatureType, created: u32, encrypts: bool) -> pgp::packet::Signature {
    let key = account();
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
            key.secret_subkeys[0].key.public_key(),
        )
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
    let key = account();
    let config = SignatureConfig::from_key(
        &mut random(),
        &key.primary_key,
        SignatureType::KeyRevocation,
    )
    .unwrap();
    let primary = &key.primary_key;
    let revocation = config
        .sign_key(primary, &Password::empty(), primary.public_key())
        .unwrap();
    let mut public = key.to_public_key();
    public.details.revocation_signatures.push(revocation);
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

#[test]
fn the_newest_binding_says_whether_a_subkey_encrypts() {
    let missing = Err(Error::NoSubkey(Subkey::MlKem768X25519));
    for (bindings, expected) in [
        ([(10, false), (20, true)], Ok(())),
        ([(20, true), (10, false)], Ok(())),
        ([(10, true), (20, false)], missing),
        ([(20, false), (10, true)], missing),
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

/// A key with two post-quantum subkeys, made at different times.
fn rotated_key() -> pgp::composed::SignedSecretKey {
    use pgp::composed::{EncryptionCaps, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    use pgp::types::KeyVersion;
    let subkeys = [1_700_000_000, 1_750_000_000]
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
    let refused = |key: &pgp::composed::SignedSecretKey| {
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
