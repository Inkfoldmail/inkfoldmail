use super::*;
use crate::labels::KEYBUNDLE;

const RFC_8032: &str = include_str!("../../../../vectors/third-party/dpop/rfc8032.txt");

struct Vector {
    name: String,
    seed: [u8; 32],
    public: [u8; 32],
    message: Vec<u8>,
    signature: [u8; 64],
}

/// The five vectors of RFC 8032, section 7.1.
fn vectors() -> Vec<Vector> {
    let section = RFC_8032
        .split("\n7.1.  Test Vectors for Ed25519\n")
        .nth(1)
        .unwrap();
    let section = section.split("\n7.2.  ").next().unwrap();
    let vectors: Vec<_> = section
        .split("-----TEST ")
        .skip(1)
        .map(|text| Vector {
            name: text.lines().next().unwrap().into(),
            seed: hex(text, "SECRET KEY:").try_into().unwrap(),
            public: hex(text, "PUBLIC KEY:").try_into().unwrap(),
            message: hex(text, "MESSAGE (length "),
            signature: hex(text, "SIGNATURE:").try_into().unwrap(),
        })
        .collect();
    let lengths: Vec<_> = vectors.iter().map(|v| v.message.len()).collect();
    assert_eq!(lengths, [0, 1, 2, 1023, 64]);
    vectors
}

/// The lines of hex behind the line that starts with `name`, without the page breaks between them.
fn hex(text: &str, name: &str) -> Vec<u8> {
    let digits: String = text
        .lines()
        .skip_while(|line| !line.trim().starts_with(name))
        .skip(1)
        .map(str::trim)
        .take_while(|line| !line.ends_with(':'))
        .filter(|line| line.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn the_published_signatures_hold_and_not_with_one_bit_changed() {
    for v in vectors() {
        assert!(holds(&v.public, &v.message, &v.signature), "{}", v.name);
        let mut changed = v.signature;
        changed[0] ^= 1;
        assert!(!holds(&v.public, &v.message, &changed), "{}", v.name);
    }
}

#[test]
fn signing_gives_the_published_signatures() {
    for v in vectors() {
        let key = SigningKey::from_seed(&v.seed);
        assert_eq!(key.sign_bytes(&v.message), v.signature, "{}", v.name);
    }
}

#[test]
fn the_public_half_is_the_published_one() {
    for v in vectors() {
        let key = SigningKey::from_seed(&v.seed);
        assert_eq!(key.public_half(), v.public, "{}", v.name);
    }
}

#[test]
fn only_bytes_that_start_with_the_label_are_signed_or_checked() {
    let [v, ..] = &vectors()[..] else {
        panic!("no vector");
    };
    let key = SigningKey::from_seed(&v.seed);
    let label = KEYBUNDLE.as_bytes();
    let mut other = label.to_vec();
    other[0] ^= 1;
    for message in [&[][..], &label[1..], &label[..label.len() - 1], &other] {
        assert_eq!(sign(KEYBUNDLE, &key, message), Err(Refusal::WrongLabel));
        // The signature is a good one, so the label is all that is wrong.
        let signature = key.sign_bytes(message);
        assert!(holds(&v.public, message, &signature));
        assert_eq!(
            verify(KEYBUNDLE, &v.public, message, &signature),
            Err(Refusal::WrongLabel)
        );
    }
}

#[test]
fn a_labelled_message_is_signed_and_checked_with_the_same_key_only() {
    let vectors = vectors();
    let message = [KEYBUNDLE.as_bytes(), b"and more"].concat();
    let key = SigningKey::from_seed(&vectors[0].seed);
    let signature = sign(KEYBUNDLE, &key, &message).unwrap();
    assert_eq!(
        verify(KEYBUNDLE, &vectors[0].public, &message, &signature),
        Ok(())
    );
    assert_eq!(
        verify(KEYBUNDLE, &vectors[1].public, &message, &signature),
        Err(Refusal::NotSigned)
    );
}

/// With the neutral point as the key and as `R`, and 0 as `S`, the equation holds for every message.
#[test]
fn a_key_of_small_order_is_refused_though_the_equation_holds() {
    let mut public = [0; 32];
    public[0] = 1;
    let mut signature = [0; 64];
    signature[0] = 1;
    let message = KEYBUNDLE.as_bytes();
    let key = VerifyingKey::from_bytes(&public).unwrap();
    let loose = ed25519_dalek::Verifier::verify(&key, message, &Signature::from_bytes(&signature));
    assert!(loose.is_ok());
    assert!(!usable(&public));
    assert_eq!(
        verify(KEYBUNDLE, &public, message, &signature),
        Err(Refusal::NotSigned)
    );
}

/// The points of order 1, 2 and 4 with the simplest bytes, and a number that belongs to no point.
#[test]
fn a_key_that_is_no_point_or_has_small_order_cannot_be_used() {
    let mut neutral = [0; 32];
    neutral[0] = 1;
    let mut order_2 = [0xff; 32];
    (order_2[0], order_2[31]) = (0xec, 0x7f);
    let mut no_point = [0; 32];
    no_point[0] = 2;
    assert!(VerifyingKey::from_bytes(&no_point).is_err());
    for small in [neutral, order_2, [0; 32]] {
        assert!(VerifyingKey::from_bytes(&small).is_ok());
        assert!(!usable(&small), "{small:?}");
    }
    assert!(!usable(&no_point));
}

#[test]
fn the_published_keys_can_be_used() {
    for v in vectors() {
        assert!(usable(&v.public), "{}", v.name);
    }
}

#[test]
fn the_refusals_have_texts_of_their_own() {
    assert_eq!(
        Refusal::WrongLabel.to_string(),
        "the bytes do not start with the expected label"
    );
    assert_eq!(
        Refusal::NotSigned.to_string(),
        "the key did not sign the bytes"
    );
}
