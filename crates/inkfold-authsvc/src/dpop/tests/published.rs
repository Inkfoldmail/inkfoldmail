//! The published examples, read where they are pinned, and the worked example of SCR-045.

use super::fixture::*;
use super::*;

const RFC_8037: &str = include_str!("../../../../../vectors/third-party/dpop/rfc8037.txt");
const RFC_9449: &str = include_str!("../../../../../vectors/third-party/dpop/rfc9449.txt");

/// The signature of the worked example with the key of RFC 8037, A.1. Made by a script that does not use this
/// crate's libraries.
const SIGNATURE: &str =
    "055MnI-hEc43KgNKFx4C-p0f_JRQ441l0sK101X6b12AwThR6Z79eYOF-i-QdGrDiC_Hyb-lrEJVw7J68o2IAw";
/// The same with the order of the group added to `s`.
const SIGNATURE_S_NOT_REDUCED: &str =
    "055MnI-hEc43KgNKFx4C-p0f_JRQ441l0sK101X6b11tlS6uAwIQ0lki8tJubknYiC_Hyb-lrEJVw7J68o2IEw";
/// By the same key over the same bytes, with the neutral point as `R`.
const SIGNATURE_SMALL_R: &str =
    "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC1ZaDvAQBPTbCHRi6P7ZOFfEYWlTTlr2_AO6tIREcaDQ";

/// The text between two marks, with its line breaks and indentation taken out.
fn joined(text: &str, from: &str, to: &str) -> String {
    let (_, text) = text.split_once(from).unwrap();
    let (text, _) = text.split_once(to).unwrap();
    text.split_whitespace().collect()
}

/// The claims that figure 14 shows.
fn figure_14() -> String {
    let (_, text) = RFC_9449.split_once("Figure 13: ").unwrap();
    joined(text, "\n   .\n", "Figure 14:")
}

fn signature(text: &str) -> [u8; 64] {
    decode(text.as_bytes()).unwrap().try_into().unwrap()
}

// 1
#[test]
fn rfc_8037_a_4_passes_the_strict_check_and_not_with_one_bit_changed() {
    let jws = joined(
        RFC_8037,
        "is (a concatenation of\n   signing input, a dot, and base64url encoding of the signature):",
        "Liusvaara",
    );
    let (input, text) = jws.rsplit_once('.').unwrap();
    assert_eq!(
        input,
        "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"
    );
    let key = published_key().verifying_key();
    let mut signature = signature(text);
    assert!(verifies(&key, input.as_bytes(), &signature));
    for byte in 0..64 {
        signature[byte] ^= 1;
        assert!(!verifies(&key, input.as_bytes(), &signature), "{byte}");
        signature[byte] ^= 1;
    }
}

// 1
#[test]
fn rfc_8037_a_3_gives_our_thumbprint() {
    assert_eq!(base64url(published_key().verifying_key().as_bytes()), X);
    let published = joined(
        RFC_8037,
        "base64url encoded JWK Thumbprint representation\n   of \"",
        "\"",
    );
    assert_eq!(published, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    assert_eq!(thumbprint(X), published);
}

// 2
#[test]
fn rfc_9449_proofs_are_refused_for_their_algorithm() {
    let proofs: Vec<String> = RFC_9449
        .split("\n   DPoP: ")
        .skip(1)
        .map(|text| {
            let end = text.find("\n\n").unwrap();
            text[..end].split(['\\', '\n', ' ']).collect()
        })
        .filter(|proof: &String| proof.starts_with("eyJ"))
        .collect();
    assert_eq!(proofs.len(), 4);
    for proof in &proofs {
        assert_eq!(proof.matches('.').count(), 2);
        assert_eq!(Case::good().refusal_of_text(proof), Some(Algorithm));
    }
    // Figure 13 is the last one, and figure 14 shows what is in it.
    let claims = proofs[3].split('.').nth(1).unwrap();
    let claims = String::from_utf8(decode(claims.as_bytes()).unwrap()).unwrap();
    let figure = figure_14();
    assert_eq!(claims, figure);
}

// 2
#[test]
fn rfc_9449_figures_13_and_14_fit_our_hash_of_the_token_and_our_urls() {
    let token = joined(
        RFC_9449,
        "Host: resource.example.org\n   Authorization: DPoP ",
        "\n",
    );
    let figure = figure_14();
    let hash = base64url(&sha256(token.as_bytes()));
    assert!(figure.contains(&format!("\"ath\":\"{hash}\"")));
    assert!(figure.contains("\"htm\":\"GET\""));
    let htu = joined(&figure, "\"htu\":\"", "\"");
    assert!(same_url(
        &htu,
        "https://resource.example.org/protectedresource"
    ));
}

// 3
#[test]
fn the_worked_example_is_accepted() {
    let case = Case::good();
    assert_eq!((HEADER.len(), CLAIMS.len()), (118, 224));
    assert_eq!(
        (case.header().as_str(), object(&case.claims).as_str()),
        (HEADER, CLAIMS)
    );
    let input = parts(HEADER, CLAIMS);
    assert_eq!(input.len(), 458);
    let hash = [
        0x459b_bd69_1dbb_66e9_26c2_2433_576e_9758_u128,
        0x8f51_6a63_9812_9e22_928b_7daa_4210_67d2,
    ];
    assert_eq!(
        sha256(input.as_bytes()),
        hash.map(u128::to_be_bytes).concat()[..]
    );
    let proof = format!("{input}.{SIGNATURE}");
    assert_eq!(proof.len(), 545);
    assert_eq!(case.proof(), proof);

    let checked = case.check_text(
        proof.as_bytes(),
        &mut case.budget.clone(),
        &mut case.cache(),
    );
    let accepted: Result<Accepted, _> = checked.unwrap().finish(case.device, &sha256(BODY));
    assert_eq!(accepted.err(), None);
}

// 3
#[test]
fn the_worked_example_without_a_body_is_accepted() {
    let mut case = Case::good();
    set(
        &mut case.claims,
        "bh",
        text("47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"),
    );
    let finish = |body: &[u8]| {
        let checked = case.check(&mut case.cache()).unwrap();
        checked.finish(case.device, &sha256(body)).err()
    };
    assert_eq!(finish(b""), None);
    assert_eq!(finish(BODY), Some(Body));
}

// 6
#[test]
fn inv_4_only_the_strict_form_of_a_signature_is_accepted() {
    let case = Case::good();
    let input = parts(HEADER, CLAIMS);
    for text in [SIGNATURE_S_NOT_REDUCED, SIGNATURE_SMALL_R] {
        assert_eq!(
            case.refusal_of_text(format!("{input}.{text}")),
            Some(Refusal::Signature)
        );
    }
    // The second would pass a lax check, so it is a real one.
    let lax = Signature::from_bytes(&signature(SIGNATURE_SMALL_R));
    assert!(
        published_key()
            .verifying_key()
            .verify(input.as_bytes(), &lax)
            .is_ok()
    );
}

// 9: RFC 4648, 10, without the padding, and two values with the letters that only base64url has.
#[test]
fn base64url_is_that_of_rfc_4648() {
    let pairs: [(&[u8], &str); 9] = [
        (b"", ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (b"fooba", "Zm9vYmE"),
        (b"foobar", "Zm9vYmFy"),
        (&[0xfb, 0xff], "-_8"),
        (&[0x00, 0x10, 0x83, 0x10, 0x51, 0x87], "ABCDEFGH"),
    ];
    for (bytes, text) in pairs {
        assert_eq!(base64url(bytes), text);
        assert_eq!(decode(text.as_bytes()).as_deref(), Some(bytes), "{text}");
    }
    // A letter too many, also where all its bits are zero.
    for text in ["A", "AAAAA", "ABCDA"] {
        assert_eq!(decode(text.as_bytes()), None, "{text}");
    }
    // The 64 letters and no other byte.
    let letters: Vec<u8> = (0..=u8::MAX)
        .filter(|&byte| decode(&[byte, b'A']).is_some())
        .collect();
    assert_eq!(
        letters,
        b"-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
    );
}
