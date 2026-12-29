use super::*;
use crate::platform::NoSignature;
use crate::testing::{BASE, NOW, OddKey, TOKEN, published_key, run};

/// The base64url of the bytes `00` to `0b`.
const JTI: &str = "AAECAwQFBgcICQoL";

/// The signing input of SCR-045, "A worked example", and the signature that the tests of `inkfold-authsvc` have for it.
const WITH_TOKEN: &str = concat!(
    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVkRFNBIiwiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiMTFxWUFZS3hDcmZWU183VHlXUUhPZzdoY3ZQYXBpTWxyd0lhYVBjSFVSbyJ9fQ",
    ".",
    "eyJqdGkiOiJBQUVDQXdRRkJnY0lDUW9MIiwiaHRtIjoiUE9TVCIsImh0dSI6Imh0dHBzOi8vdmF1bHQuZXhhbXBsZS5vcmcvam1hcCIsImlhdCI6MTc5ODUwMjQwMCwiYXRoIjoidFRmdEpFRGlwa3B1RHlKWjBZS1ZTaXlpUXFfZ3l5NkVYVHFkLXpZTW9ucyIsIm5vbmNlIjoiZXhhbXBsZS1ub25jZS0xIiwiYmgiOiJ4MVFETjdGNnN4T2c2RUY1b2pWWWlmdG1QSFlXOU1kSDRCU1VyMHI0Z2JFIn0",
    ".",
    "055MnI-hEc43KgNKFx4C-p0f_JRQ441l0sK101X6b12AwThR6Z79eYOF-i-QdGrDiC_Hyb-lrEJVw7J68o2IAw",
);

fn with_token() -> Claims<'static> {
    Claims {
        method: Method::Post,
        url: "https://vault.example.org/jmap",
        now: NOW,
        token: Some(TOKEN),
        nonce: Some("example-nonce-1"),
        body: br#"{"using":[],"methodCalls":[]}"#,
    }
}

#[test]
fn the_worked_example_of_scr_045_byte_for_byte() {
    let proof = run(with_jti(&published_key(), &with_token(), JTI)).unwrap();
    assert_eq!(*proof, WITH_TOKEN);
    assert_eq!(proof.len(), 545);
}

#[test]
fn the_worked_refresh_of_scr_060_byte_for_byte() {
    let claims = Claims {
        url: &format!("{BASE}/auth/refresh"),
        token: None,
        body: br#"{"deviceId":"0f0e0d0c0b0a09080706050403020100","refresh_token":"example-refresh-token-1"}"#,
        ..with_token()
    };
    let proof = run(with_jti(&published_key(), &claims, JTI)).unwrap();
    let text = r#"{"jti":"AAECAwQFBgcICQoL","htm":"POST","htu":"https://vault.example.org/auth/refresh","iat":1798502400,"nonce":"example-nonce-1","bh":"SmDuvdSh331D5x2pwOCkej3FLCQ4uZCvQ33UI5edx3A"}"#;
    let header = WITH_TOKEN.split('.').next().unwrap();
    let payload = Bytes(text.into()).to_text();
    let signature =
        "7eDwrRVwL3wTFxpKZvyr_uZddniUKr82SS6qJ8sBqJKcIUo13DBmJSukVHEaeGelEHE0OJVlrbTQsIPamRySAQ";
    assert_eq!(*proof, format!("{header}.{payload}.{signature}"));
    assert_eq!(proof.len(), 486);
}

#[test]
fn a_jti_is_16_random_bytes() {
    let jti = fresh_jti(|bytes| {
        bytes.copy_from_slice(&[0xff; 16]);
        Ok::<_, ()>(())
    });
    assert_eq!(jti.as_deref(), Ok("_____________________w"));
    assert_ne!(fresh_jti(getrandom::fill), fresh_jti(getrandom::fill));
}

#[test]
fn no_randomness_is_an_error() {
    assert_eq!(fresh_jti(|_| Err(())), Err(NotSent::NoRandomness));
}

#[test]
fn a_signature_that_is_missing_or_not_64_bytes_long_is_an_error() {
    for (signature, expected) in [
        (Err(NoSignature), NotSent::NoSignature),
        (Ok(vec![0; 63]), NotSent::WrongSignature),
        (Ok(vec![0; 65]), NotSent::WrongSignature),
        (Ok(Vec::new()), NotSent::WrongSignature),
    ] {
        let made = run(make(&OddKey(signature), &with_token()));
        assert_eq!(made, Err(expected));
    }
    assert!(run(make(&OddKey(Ok(vec![0; 64])), &with_token())).is_ok());
}

#[test]
fn each_error_has_its_text() {
    for (error, text) in [
        (NotSent::NoRandomness, "the system gives no randomness"),
        (NotSent::NoSignature, "the device key did not sign"),
        (
            NotSent::WrongSignature,
            "the device key gave no Ed25519 signature",
        ),
        (NotSent::Unwritable, "the proof could not be written"),
        (NotSent::Query, "the address has a query or a fragment"),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

/// The server's words go into the proof as JSON strings.
#[test]
fn a_nonce_cannot_add_a_member() {
    let claims = Claims {
        nonce: Some(r#"a","bh":"b\"#),
        ..with_token()
    };
    let proof = run(with_jti(&published_key(), &claims, JTI)).unwrap();
    let expected = r#"{"jti":"AAECAwQFBgcICQoL","htm":"POST","htu":"https://vault.example.org/jmap","iat":1798502400,"ath":"tTftJEDipkpuDyJZ0YKVSiyiQq_gyy6EXTqd-zYMons","nonce":"a\",\"bh\":\"b\\","bh":"x1QDN7F6sxOg6EF5ojVYiftmPHYW9MdH4BSUr0r4gbE"}"#;
    let payload = proof.split('.').nth(1).unwrap();
    assert_eq!(payload, Bytes(expected.into()).to_text());
}
