//! Published test keys only: the Ed25519 key of RFC 8463, A.1, and the RSA-2048 key of RFC 7515, A.2.1.

use std::time::Duration;

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rsa::{KeyPair, KeyPairComponents, KeySize, PublicKeyComponents};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;

use super::*;
use crate::key::tests::{ED25519, P256};

const RFC_7515: &str = include_str!("../../../../vectors/third-party/dpop/rfc7515.txt");
const RFC_8463: &str = include_str!("../../../../vectors/third-party/authcheck/rfc8463.txt");

pub const DOMAIN: &str = "football.example.com";
/// The time of the example in SCR-057.
pub const T: u64 = 1_528_637_909;
/// The SHA-256 of the body in RFC 8463, A.3, in the relaxed form.
pub const BODY_HASH: [u8; 32] = [
    0xda, 0x35, 0x12, 0x38, 0x7f, 0x4d, 0x86, 0xd5, 0x46, 0x09, 0x05, 0x8d, 0xaf, 0xd0, 0x6b, 0x20,
    0x03, 0xeb, 0x78, 0xa4, 0x23, 0x3b, 0xa4, 0xa7, 0xed, 0x72, 0x24, 0x7c, 0x95, 0x4e, 0xce, 0xff,
];
/// The two texts of SCR-057, "Worked example", copied from it.
pub const FIELDS: &str = concat!(
    "from:Joe SixPack <joe@football.example.com>\r\n",
    "to:Suzie Q <suzie@shopping.example.net>\r\n",
    "subject:Is dinner ready?\r\n",
    "date:Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n",
    "message-id:<20030712040037.46341.5F8J@football.example.com>\r\n",
);
pub const ANSWER: &str = concat!(
    "DKIM-Signature: v=1;\r\n",
    " a=ed25519-sha256;\r\n",
    " c=relaxed/relaxed;\r\n",
    " d=football.example.com;\r\n",
    " s=brisbane;\r\n",
    " t=1528637909;\r\n",
    " x=1529069909;\r\n",
    " h=from:from:to:to:cc:cc:subject:subject:date:date:message-id:message-id:reply-to:reply-to:in-reply-to:in-reply-to:references:references:mime-version:mime-version:content-type:content-type:content-transfer-encoding:content-transfer-encoding;\r\n",
    " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n",
    " b=nb6ITcnOqLpDfb+hd0sWW7FWNr/fRpA7pi55kM8BF5YPkg0L0DJItryeR3VzE8GReySF/ct/Yx7LHxjVYQfpAw==\r\n",
    "DKIM-Signature: v=1;\r\n",
    " a=rsa-sha256;\r\n",
    " c=relaxed/relaxed;\r\n",
    " d=football.example.com;\r\n",
    " s=test;\r\n",
    " t=1528637909;\r\n",
    " x=1529069909;\r\n",
    " h=from:from:to:to:cc:cc:subject:subject:date:date:message-id:message-id:reply-to:reply-to:in-reply-to:in-reply-to:references:references:mime-version:mime-version:content-type:content-type:content-transfer-encoding:content-transfer-encoding;\r\n",
    " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n",
    " b=LdNVPzB1wZPhL5b99fE01JneAxLdWNrFJBkzhPXfMUww2+GOwSnFLLq6ieO6WZvCrh0x08EsSm9dFIoKU6mAaVRrhTpw5EhGJFhEBbE6Z4Z/eNmXlZ04Mt0E+E0XneNJO9wLo7gHKW1GmveQgUyni0+BacySMbH+LoY6kv/wSUsbQfBJp/1emCjOY5K+G+uAGnlef1B39kGYoptA3ZhNtetTFiGmRdclyrIDScI1QJHDe1LPJ6l5bE9OY+m6pmvCfUJ/brDjzFTOtbm0GOBkxtEPn9oT7whhwooWYiPPgFgX8xshG+BVtShjK8lRs74cxVOqRNaQ8xCLeCWPd2pHsg==\r\n",
);
/// With one CRLF at the end it is refused by the name of its second field (SCR-057, decision 3).
pub const FORGERY: &str = "from:ceo@football.example.com\r\ndkim-signature:v=1; l=4; foo=";

/// Base64 or base64url, with or without padding, and with line ends in it.
fn unbase64(text: &str) -> Vec<u8> {
    let (mut bits, mut count, mut bytes) = (0_u32, 0, Vec::new());
    for letter in text.bytes().filter(|byte| !b" \r\n=".contains(byte)) {
        let value = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'a'..=b'z' => letter - b'a' + 26,
            b'0'..=b'9' => letter - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => panic!("not base64: {letter}"),
        };
        bits = bits << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push(u8::try_from(bits >> count & 0xff).unwrap());
        }
    }
    bytes
}

pub fn encoded(bytes: &[u8]) -> String {
    base64(bytes)
}

/// The text between `start` and the next `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let (_, rest) = text.split_once(start).unwrap();
    rest.split_once(end).unwrap().0
}

/// The Ed25519 key of RFC 8463, A.1, in PKCS #8.
pub fn ed25519_key() -> Vec<u8> {
    let start = "Section 7.1, Test 1, converted from hex to base64.";
    let key = unbase64(between(RFC_8463, start, "RSA secret key"));
    assert_eq!(key.len(), 32);
    ED25519.pkcs8_of(&key)
}

/// The RSA key of RFC 7515, A.2.1, in PKCS #8.
pub fn rsa_key() -> Vec<u8> {
    let part = |name| unbase64(between(RFC_7515, &format!("\"{name}\":\""), "\""));
    let key = KeyPair::from_components(&KeyPairComponents {
        public_key: PublicKeyComponents {
            n: part("n"),
            e: part("e"),
        },
        d: part("d"),
        p: part("p"),
        q: part("q"),
        dP: part("dp"),
        dQ: part("dq"),
        qInv: part("qi"),
    });
    let key: Pkcs8V1Der = key.unwrap().as_der().unwrap();
    key.as_ref().to_vec()
}

/// The RSA key of RFC 8463, A.1, in PKCS #8. It has 1,024 bits.
fn short_rsa_key() -> Vec<u8> {
    let start = "-----BEGIN RSA PRIVATE KEY-----";
    let key = unbase64(between(RFC_8463, start, "-----END"));
    let long = |tag, bytes: &[u8]| {
        let [.., high, low] = bytes.len().to_be_bytes();
        [&[tag, 0x82, high, low], bytes].concat()
    };
    let algorithm = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    let body = [b"\x02\x01\x00", &algorithm[..], &long(4, &key)].concat();
    let whole = long(0x30, &body);
    // The same container as that of the key that is taken, so only the key can be what is refused.
    assert_eq!(whole[4..24], rsa_key()[4..24]);
    whole
}

/// The `SubjectPublicKeyInfo` of [`rsa_key`].
pub fn rsa_public() -> Vec<u8> {
    signer(rsa_key(), SignatureScheme::RSA_PKCS1_SHA256)
        .unwrap()
        .1
}

fn load(
    name: &str,
    ed25519: (&str, Vec<u8>),
    rsa: (&str, Vec<u8>),
) -> Result<Domain, DomainRefused> {
    Domain::load(
        name.into(),
        (ed25519.0.into(), ed25519.1),
        (rsa.0.into(), rsa.1),
    )
}

/// The keys and selectors of the example.
pub fn example_domain(name: &str) -> Domain {
    load(name, ("brisbane", ed25519_key()), ("test", rsa_key()))
        .ok()
        .unwrap()
}

fn refused(result: Result<Domain, DomainRefused>) -> DomainRefused {
    result.err().unwrap()
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn domains() -> Domains {
    Domains::new(vec![
        example_domain("other.example"),
        example_domain(DOMAIN),
    ])
    .unwrap()
}

#[test]
fn the_example_of_scr_057() {
    let signed = domains().sign(at(T), DOMAIN.as_bytes(), &BODY_HASH, FIELDS.as_bytes());
    let signed = signed.unwrap().expose_redacted().clone();
    assert_eq!(String::from_utf8(signed).unwrap(), ANSWER);
}

/// The hash input of the first signature there, written by hand: its `h=` names five fields that are there, and
/// three that have no second one.
#[test]
fn the_printed_ed25519_signature_of_rfc_8463() {
    let input = FIELDS.to_owned()
        + "dkim-signature:v=1; a=ed25519-sha256; c=relaxed/relaxed; d=football.example.com; \
           i=@football.example.com; q=dns/txt; s=brisbane; t=1528637909; h=from : to : subject : date : \
           message-id : from : subject : date; bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=; b=";
    let signer = ed25519_signer(ed25519_key()).unwrap();
    let signature = sign_ed25519(&*signer, input.as_bytes()).unwrap();
    let printed =
        "/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11BusFa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==";
    assert_eq!(base64(&signature), printed);
}

/// RFC 4648, 10.
#[test]
fn base64_has_padding() {
    for (bytes, text) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64(bytes.as_bytes()), text);
    }
    assert_eq!(base64(&[0xfb, 0xff, 0xbf]), "+/+/");
}

#[test]
fn the_longest_answer_has_1880_bytes() {
    let label = |letter: &str, count| letter.repeat(count);
    let name = [
        label("a", 63),
        label("b", 63),
        label("c", 63),
        label("d", 61),
    ]
    .join(".");
    assert_eq!(name.len(), 253);
    let (one, two) = (label("e", 63), label("f", 63));
    let domain = load(&name, (&one, ed25519_key()), (&two, rsa_key()))
        .ok()
        .unwrap();
    let domains = Domains::new(vec![domain]).unwrap();
    let sign = |time| domains.sign(at(time), name.as_bytes(), &BODY_HASH, FIELDS.as_bytes());
    let last = 999_999_999_999 - 432_000;
    assert_eq!(sign(last).unwrap().expose_redacted().len(), 1_880);
    assert_eq!(sign(last + 1).err(), Some(SignRefused::Failed));
}

#[test]
fn a_clock_before_1970_signs_nothing() {
    let clock = UNIX_EPOCH - Duration::from_secs(1);
    let signed = domains().sign(clock, DOMAIN.as_bytes(), &BODY_HASH, FIELDS.as_bytes());
    assert_eq!(signed.err(), Some(SignRefused::Failed));
}

/// Each breaks one rule of SCR-057, decision 3.
pub const BROKEN: [&str; 34] = [
    // `from`: missing, not first, twice.
    "to:x\r\n",
    "to:x\r\nfrom:x\r\n",
    "from:x\r\nfrom:y\r\n",
    "from:x\r\nto:x\r\nfrom:y\r\n",
    // Two others twice, or exchanged.
    "from:x\r\nsubject:x\r\nsubject:x\r\n",
    "from:x\r\ncc:x\r\nto:x\r\n",
    "from:x\r\ncontent-transfer-encoding:x\r\ncontent-type:x\r\n",
    // Names that are not in the list.
    "From:x\r\n",
    "from:x\r\nTo:x\r\n",
    "from:x\r\nx-mailer:x\r\n",
    "from :x\r\n",
    "from:x\r\nto :x\r\n",
    "from:x\r\nsender:x\r\n",
    "from:x\r\ndkim-signature:x\r\n",
    "from:x\r\n:x\r\n",
    "from:x\r\nto\r\n",
    // The last CRLF, and empty lines.
    "from:x",
    "from:x\r",
    "from:x\n",
    "from:x\r\nto:y",
    "from:x\r\n\r\n",
    "\r\nfrom:x\r\n",
    "from:x\r\n\r\nto:x\r\n",
    // Bytes that a value may not have.
    "from:x\ry\r\n",
    "from:x\r\r\n",
    "from:x\ny\r\n",
    "from:x\nto:y\r\n",
    "from:x\0y\r\n",
    "from:x\ty\r\n",
    "from:x  y\r\n",
    "from: x\r\n",
    "from:x \r\n",
    "from: \r\n",
    "",
];

#[test]
fn fields_that_break_a_rule_are_not_signed() {
    for fields in BROKEN {
        assert!(!may_be_signed(fields.as_bytes()), "{fields:?}");
    }
    assert!(!may_be_signed(FORGERY.as_bytes()));
    assert!(!may_be_signed((FORGERY.to_owned() + "\r\n").as_bytes()));
}

#[test]
fn fields_that_obey_the_rules_may_be_signed() {
    let all = "from:x\r\nto:x\r\ncc:x\r\nsubject:x\r\ndate:x\r\nmessage-id:x\r\nreply-to:x\r\nin-reply-to:x\r\n\
               references:x\r\nmime-version:x\r\ncontent-type:x\r\ncontent-transfer-encoding:x\r\n";
    let good = [
        all,
        FIELDS,
        "from:x\r\n",
        "from:\r\n",
        "from:x\r\nsubject:\r\n",
        "from:x\r\ncontent-transfer-encoding:x\r\n",
        "from:a b: c;d \u{e9}\r\n",
    ];
    for fields in good {
        assert!(may_be_signed(fields.as_bytes()), "{fields:?}");
    }
    assert!(may_be_signed(b"from:\x80\xff\x7f\x01\r\n"));
    // A thirteenth line.
    assert!(!may_be_signed((all.to_owned() + "to:x\r\n").as_bytes()));
}

/// The rules of SCR-057, decision 3, a second time: it takes one byte after the other, and every one of them.
fn slowly(fields: &[u8]) -> bool {
    const LIST: &str = "from to cc subject date message-id reply-to in-reply-to references mime-version content-type \
                        content-transfer-encoding";
    let (mut rest, mut seen) = (fields.to_vec(), Vec::new());
    while !rest.is_empty() {
        let Some(end) = (1..rest.len()).find(|end| rest[end - 1] == 13 && rest[*end] == 10) else {
            return false;
        };
        let line: Vec<u8> = rest.drain(..=end).take(end - 1).collect();
        let Some(colon) = line.iter().position(|byte| *byte == 58) else {
            return false;
        };
        let place = LIST
            .split(' ')
            .position(|name| name.as_bytes() == &line[..colon]);
        let Some(place) = place else {
            return false;
        };
        let value = &line[colon + 1..];
        for (at, byte) in value.iter().enumerate() {
            let edge = at == 0 || at + 1 == value.len();
            if [0, 9, 10, 13].contains(byte) || *byte == 32 && (edge || value[at - 1] == 32) {
                return false;
            }
        }
        seen.push(place);
    }
    seen.first() == Some(&0) && seen.windows(2).all(|pair| pair[0] < pair[1])
}

/// Text that is often right, with one piece that is often wrong.
fn text() -> impl Strategy<Value = Vec<u8>> {
    let field = (
        select(&NAMES[..]),
        select(&["", "x", "x y", "\u{e9}", "a:b"][..]),
    )
        .prop_map(|(name, value)| format!("{name}:{value}\r\n"));
    let odd = select(
        &[
            "",
            "",
            "\r\n",
            "\r",
            "\n",
            " ",
            "\t",
            "\0",
            ":",
            "to",
            "sender:x\r\n",
        ][..],
    );
    let fields = (
        vec(field, 0..5),
        odd,
        any::<prop::sample::Index>(),
        any::<bool>(),
    );
    let fields = fields.prop_map(|(mut fields, odd, at, sorted)| {
        if sorted {
            let place = |field: &String| {
                let name = field.split(':').next().unwrap();
                NAMES.iter().position(|known| *known == name)
            };
            fields.sort_by_key(place);
            fields.dedup_by_key(|field| place(field));
        }
        let mut bytes = ("from:x\r\n".to_owned() + &fields.concat()).into_bytes();
        let at = at.index(bytes.len() + 1);
        bytes.splice(at..at, odd.bytes());
        bytes
    });
    let letters = vec(select(&b"from:to \r\n\t\0x"[..]), 0..30);
    prop_oneof![4 => fields, 1 => letters, 1 => vec(any::<u8>(), 0..60)]
}

proptest! {
    #[test]
    fn inv_5_any_fields_get_the_answer_of_a_second_slow_check(fields in text()) {
        prop_assert_eq!(may_be_signed(&fields), slowly(&fields));
    }
}

#[test]
fn an_rsa_key_has_2048_bits_and_the_exponent_65537() {
    let public = rsa_public();
    assert_eq!(public.len(), 294);
    assert!(is_rsa_2048(&public));
    let changed = |at: usize, byte| {
        let mut changed = public.clone();
        changed[at] = byte;
        changed
    };
    // 2,049 bits; the exponent 65,539; one byte more, one less.
    assert_eq!(public[32], 0);
    assert!(!is_rsa_2048(&changed(32, 1)));
    assert!(!is_rsa_2048(&changed(293, 3)));
    assert!(!is_rsa_2048(&[&public[..], &[1]].concat()));
    let inside = [&public[..100], &[1], &public[100..]].concat();
    assert!(!is_rsa_2048(&inside));
    assert!(!is_rsa_2048(&public[..293]));
    assert!(!is_rsa_2048(&[&public[..100], &public[101..]].concat()));
}

#[test]
fn a_key_of_another_kind_is_refused() {
    for other in [rsa_key(), P256.pkcs8(7), Vec::new()] {
        let refusal = refused(load(DOMAIN, ("a", other), ("b", rsa_key())));
        assert_eq!(refusal, DomainRefused::Ed25519Key);
    }
    for other in [ed25519_key(), P256.pkcs8(7), short_rsa_key(), Vec::new()] {
        let refusal = refused(load(DOMAIN, ("a", ed25519_key()), ("b", other)));
        assert_eq!(refusal, DomainRefused::RsaKey);
    }
}

/// Made here and kept nowhere. The library takes it, so the refusal is ours.
#[test]
fn an_rsa_key_of_3072_bits_is_refused_by_the_loader() {
    let key: Pkcs8V1Der = KeyPair::generate(KeySize::Rsa3072)
        .unwrap()
        .as_der()
        .unwrap();
    let key = key.as_ref().to_vec();
    assert!(signer(key.clone(), SignatureScheme::RSA_PKCS1_SHA256).is_some());
    let refusal = refused(load(DOMAIN, ("a", ed25519_key()), ("b", key)));
    assert_eq!(refusal, DomainRefused::RsaKey);
}

#[test]
fn a_domain_has_a_dot_and_lower_case_labels() {
    let long = |last| {
        [
            &*"a".repeat(63),
            &"b".repeat(63),
            &"c".repeat(63),
            &"d".repeat(last),
        ]
        .join(".")
    };
    let with = |name: &str| load(name, ("a", ed25519_key()), ("b", rsa_key())).err();
    for good in ["a.b", "a-1.2b.example", "xn--bcher-kva.example", &long(61)] {
        assert_eq!(with(good), None, "{good}");
    }
    let long_label = "a".repeat(64) + ".example";
    for bad in [
        "",
        ".",
        "example",
        "example.",
        ".example",
        "a..b",
        "A.example",
        "a.exAmple",
        "-a.example",
        "a-.example",
        "a_b.example",
        "a b.example",
        "a;b.example",
        "b\u{fc}cher.example",
        "a.example\r\n",
        &long_label,
        &long(62),
    ] {
        assert_eq!(with(bad), Some(DomainRefused::Name), "{bad:?}");
    }
}

#[test]
fn a_selector_is_one_label_and_each_key_has_its_own() {
    let with = |one: &str, two: &str| load(DOMAIN, (one, ed25519_key()), (two, rsa_key())).err();
    let longest = "a".repeat(63);
    for good in ["a", "2026-12", &longest] {
        assert_eq!(with(good, "x"), None, "{good}");
        assert_eq!(with("x", good), None, "{good}");
    }
    let long = "a".repeat(64);
    for bad in ["", "a.b", "A", "-a", "a-", "a b", "a;", "a_b", &long] {
        assert_eq!(with(bad, "x"), Some(DomainRefused::Selector), "{bad:?}");
        assert_eq!(with("x", bad), Some(DomainRefused::Selector), "{bad:?}");
    }
    assert_eq!(with("x", "x"), Some(DomainRefused::SameSelector));
}

#[test]
fn a_domain_is_there_once() {
    let new =
        |names: &[&str]| Domains::new(names.iter().map(|name| example_domain(name)).collect());
    assert!(new(&["a.example", "b.example"]).is_ok());
    let twice = new(&["a.example", "b.example", "a.example"]);
    assert_eq!(twice.err(), Some(DomainRefused::Twice));
}

/// Compiles only for a type without a `Debug`: with one, both implementations fit and `_` has no one answer.
trait NoDebug<Marker> {
    fn has_none() {}
}
struct WithDebug;
impl<T> NoDebug<()> for T {}
impl<T: std::fmt::Debug> NoDebug<WithDebug> for T {}

#[test]
fn inv_7_the_keys_have_no_debug() {
    <Domains as NoDebug<_>>::has_none();
    <Domain as NoDebug<_>>::has_none();
    <Key as NoDebug<_>>::has_none();
}
