//! One proof: its form, its members, the order of the checks, and step 2.

use super::fixture::*;
use super::*;

const LARGEST: u64 = u64::MAX;

fn spoiled(lines: &[Refusal]) -> Case {
    let mut case = Case::good();
    for &line in lines {
        spoil(&mut case, line);
    }
    case
}

// 4
#[test]
fn inv_4_each_line_of_the_table_is_refused_with_its_reason() {
    assert_eq!(Case::good().refusal(), None);
    for line in STEP_1 {
        assert_eq!(spoiled(&[line]).refusal(), Some(line));
    }
}

/// Each member left out, given twice, and of another type: the reasons.
fn check_members(
    of: fn(&mut Case) -> &mut Members,
    reasons: impl Fn(&str) -> [Option<Refusal>; 3],
) {
    for at in 0..of(&mut Case::good()).len() {
        let name = of(&mut Case::good())[at].0;
        let [left_out, twice, other_type] = reasons(name);

        let mut case = Case::good();
        of(&mut case).remove(at);
        assert_eq!(case.refusal(), left_out, "{name} left out");

        let mut case = Case::good();
        let again = match name {
            "jwk" => ("jwk", object(&case.jwk)),
            _ => of(&mut case)[at].clone(),
        };
        of(&mut case).push(again);
        assert_eq!(case.refusal(), twice, "{name} twice");

        for value in ["true", "[]", "{\"a\":1}", "7.5"] {
            let mut case = Case::good();
            of(&mut case)[at].1 = value.into();
            assert_eq!(case.refusal(), other_type, "{name} as {value}");
        }
    }
}

// 4
#[test]
fn inv_4_each_member_of_the_header_is_there_once_and_of_its_type() {
    check_members(
        |case| &mut case.header,
        |_| [Some(HeaderShape), Some(HeaderJson), Some(HeaderShape)],
    );
    check_members(
        |case| &mut case.jwk,
        |_| [Some(KeyForm), Some(HeaderJson), Some(HeaderShape)],
    );
}

// 4
#[test]
fn inv_4_each_claim_is_there_once_and_of_its_type() {
    check_members(
        |case| &mut case.claims,
        |name| {
            let left_out = if name == "nonce" {
                FreshNonce
            } else {
                ClaimsShape
            };
            [Some(left_out), Some(ClaimsJson), Some(ClaimsShape)]
        },
    );
    for name in ["jti", "htm", "htu", "iat", "ath", "bh"] {
        let mut case = Case::good();
        set(&mut case.claims, name, "null");
        assert_eq!(case.refusal(), Some(ClaimsShape), "{name}");
    }
    let mut case = Case::good();
    set(&mut case.claims, "nonce", "null");
    assert_eq!(case.refusal(), Some(FreshNonce));
}

// 4
#[test]
fn inv_4_unknown_members_are_refused() {
    for (name, value) in [("crit", "[\"b64\"]"), ("kid", "\"1\""), ("d", "\"AA\"")] {
        let mut case = Case::good();
        case.header.push((name, value.into()));
        assert_eq!(case.refusal(), Some(HeaderShape), "{name}");
        let mut case = Case::good();
        case.claims.push((name, value.into()));
        assert_eq!(case.refusal(), Some(ClaimsShape), "{name}");
    }
    for name in ["d", "kid", "use", "alg"] {
        let mut case = Case::good();
        case.jwk.push((name, text("AA")));
        assert_eq!(case.refusal(), Some(KeyForm), "{name}");
    }
    let mut case = Case::good();
    set(&mut case.jwk, "crv", text("X25519"));
    assert_eq!(case.refusal(), Some(KeyForm));
}

// 5
#[test]
fn inv_4_of_two_faults_the_earlier_line_is_named() {
    let mut pairs = 0;
    for pair in STEP_1.windows(2) {
        // One standing, one time, or two faults inside one read of JSON.
        let apart = [
            [RevokedDevice, UnknownDevice],
            [TooOld, TooFarAhead],
            [HeaderJson, HeaderShape],
            [ClaimsJson, ClaimsShape],
        ];
        if apart.iter().any(|two| two == pair) {
            continue;
        }
        assert_eq!(spoiled(pair).refusal(), Some(pair[0]), "{pair:?}");
        pairs += 1;
    }
    assert_eq!(pairs, 18);
    // The neighbours of the pairs that cannot be.
    for pair in [
        [RevokedDevice, TooLarge],
        [CompactForm, HeaderShape],
        [HeaderJson, Type],
        [Refusal::Signature, ClaimsShape],
        [ClaimsJson, Method],
        [TokenHash, TooFarAhead],
        [TooOld, Jti],
    ] {
        assert_eq!(spoiled(&pair).refusal(), Some(pair[0]), "{pair:?}");
    }
}

// 5
#[test]
fn a_p_256_key_with_es256_is_refused_for_its_algorithm() {
    let mut case = Case::good();
    set(&mut case.header, "alg", text("ES256"));
    set(&mut case.jwk, "kty", text("EC"));
    set(&mut case.jwk, "crv", text("P-256"));
    case.jwk.push(("y", text(X)));
    assert_eq!(case.refusal(), Some(Algorithm));
}

/// The proof with one bit of the byte at `at` changed.
fn flipped(proof: &str, at: usize, bit: u8) -> Vec<u8> {
    let mut proof = proof.as_bytes().to_vec();
    proof[at] ^= bit;
    proof
}

// 6
#[test]
fn inv_4_one_bit_changed_in_any_part_is_refused() {
    let case = Case::good();
    let proof = case.proof();
    for at in 0..proof.len() {
        let changed = flipped(&proof, at, 1 << (at % 8));
        assert!(case.refusal_of_text(changed).is_some(), "{at}");
    }
    // Changes that leave the meaning as it was, so that only the signature can notice: the case of one
    // letter of an escape. Both texts are the key type `OKP` and the method `POST`.
    let header = [r#""\u004fKP""#, r#""\u004FKP""#].map(|kty| HEADER.replace("\"OKP\"", kty));
    let claims = [r#""P\u004fST""#, r#""P\u004FST""#].map(|htm| CLAIMS.replace("\"POST\"", htm));
    assert_eq!(case.refusal_of(&header[0], &claims[0]), None);
    let signed = case.proof_of(&header[0], &claims[0]);
    let (_, signature) = signed.rsplit_once('.').unwrap();
    for (header, claims) in [(&header[1], &claims[0]), (&header[0], &claims[1])] {
        let proof = format!("{}.{signature}", parts(header, claims));
        assert_eq!(case.refusal_of_text(proof), Some(Refusal::Signature));
    }
}

// 6
#[test]
fn a_stored_key_that_cannot_be_used_is_no_refusal() {
    // The neutral point, two points of order 4, and a `y` that is on no point.
    let mut unusable = [[0; 32]; 4];
    unusable[0][0] = 1;
    unusable[2][31] = 0x80;
    unusable[3][0] = 2;
    for key in unusable {
        let mut case = Case::good();
        case.device = Standing::Registered(key);
        let error = case.check(&mut case.cache()).err();
        assert_eq!(error, Some(Error::UnusableStoredKey), "{key:?}");
        // It is found before the proof is looked at.
        spoil(&mut case, TooLarge);
        let error = case.check(&mut case.cache()).err();
        assert_eq!(error, Some(Error::UnusableStoredKey), "{key:?}");
    }
}

// 7
#[test]
fn inv_4_one_spelling_of_typ_and_one_of_alg() {
    for alg in ["none", "eddsa", "Ed25519", "ES256", "HS256", ""] {
        let mut case = Case::good();
        set(&mut case.header, "alg", text(alg));
        assert_eq!(case.refusal(), Some(Algorithm), "{alg}");
    }
    for typ in ["JWT", "DPOP+JWT", "application/dpop+jwt", ""] {
        let mut case = Case::good();
        set(&mut case.header, "typ", text(typ));
        assert_eq!(case.refusal(), Some(Type), "{typ}");
    }
    let mut case = Case::good();
    set(&mut case.header, "alg", text("none"));
    let unsigned = format!("{}.", parts(&case.header(), CLAIMS));
    assert_eq!(case.refusal_of_text(unsigned), Some(CompactForm));

    set(&mut case.header, "alg", text("\\u0045dDSA"));
    assert_eq!(case.refusal(), None);
}

// 8
#[test]
fn inv_4_an_array_is_no_object() {
    let case = Case::good();
    let mut header = case.header.clone();
    set(&mut header, "jwk", object(&case.jwk));
    assert_eq!(case.refusal_of(&array(&header), CLAIMS), Some(HeaderShape));
    assert_eq!(
        case.refusal_of(&format!(" \n{}", array(&header)), CLAIMS),
        Some(HeaderShape)
    );
    assert_eq!(
        case.refusal_of(HEADER, &array(&case.claims)),
        Some(ClaimsShape)
    );
    let pairs = format!("[[\"kty\",\"OKP\"],[\"crv\",\"Ed25519\"],[\"x\",\"{X}\"]]");
    for jwk in [array(&case.jwk), pairs] {
        set(&mut header, "jwk", jwk);
        assert_eq!(case.refusal_of(&object(&header), CLAIMS), Some(HeaderShape));
    }
    for other in ["null", "1", "\"a\""] {
        assert_eq!(case.refusal_of(other, CLAIMS), Some(HeaderShape), "{other}");
        assert_eq!(case.refusal_of(HEADER, other), Some(ClaimsShape), "{other}");
    }
}

// 8, the other side: order and white space are free.
#[test]
fn order_and_white_space_are_free() {
    let mut case = Case::good();
    case.header.reverse();
    case.jwk.reverse();
    case.claims.reverse();
    let [header, claims] = [case.header(), object(&case.claims)].map(|json| {
        format!(
            " \t\r\n{} \n",
            json.replace("\":", "\" :\n").replace(",\"", " ,\t\"")
        )
    });
    assert_eq!(case.refusal_of(&header, &claims), None);
}

// 9
#[test]
fn inv_4_and_inv_5_one_spelling_of_base64url() {
    let case = Case::good();
    let proof = case.proof();
    let good: Vec<&str> = proof.split('.').collect();
    for part in 0..3 {
        let text = good[part];
        let mut wrong: Vec<String> = ["+", "/", " ", "\n", "=", "\0", "\u{e9}"]
            .map(|letter| format!("{}{letter}{}", &text[..4], &text[5..]))
            .into();
        wrong.extend(["=", "==", " ", "\n"].map(|end| format!("{text}{end}")));
        // Down to a length of 1 more than a multiple of 4.
        wrong.push(text[..=(text.len() - 2) / 4 * 4].into());
        // The last letter of each part has bits left over, and they are zero. The next letter sets one.
        let last = text.as_bytes()[text.len() - 1];
        wrong.push(format!(
            "{}{}",
            &text[..text.len() - 1],
            char::from(last + 1)
        ));
        for wrong in wrong {
            let mut parts = good.clone();
            parts[part] = &wrong;
            assert_eq!(
                case.refusal_of_text(parts.join(".")),
                Some(CompactForm),
                "{part} {wrong}"
            );
        }
    }
}

// 9
#[test]
fn inv_5_a_proof_has_exactly_three_parts_and_a_whole_signature() {
    let case = Case::good();
    let proof = case.proof();
    let input = parts(HEADER, CLAIMS);
    let signature = |length: usize| format!("{input}.{}", base64url(&vec![0; length]));
    for wrong in [
        String::new(),
        "..".into(),
        ".".into(),
        input.clone(),
        format!("{proof}.AAAA"),
        format!(".{proof}"),
        format!("{proof},{proof}"),
        signature(63),
        signature(65),
    ] {
        assert_eq!(case.refusal_of_text(&wrong), Some(CompactForm), "{wrong}");
    }
    assert_eq!(
        case.refusal_of_text(signature(64)),
        Some(Refusal::Signature)
    );
    // An empty part is the text of no bytes.
    assert_eq!(case.refusal_of("", CLAIMS), Some(HeaderJson));
    assert_eq!(case.refusal_of(HEADER, ""), Some(ClaimsJson));
}

// 10
#[test]
fn iat_is_a_whole_number() {
    for (iat, line) in [
        ("1.0", ClaimsShape),
        ("1798502400.0", ClaimsShape),
        ("1e9", ClaimsShape),
        ("-1", ClaimsShape),
        ("\"1798502400\"", ClaimsShape),
        ("18446744073709551616", ClaimsShape),
        ("18446744073709551615", TooFarAhead),
        ("0", TooOld),
    ] {
        let mut case = Case::good();
        set(&mut case.claims, "iat", iat);
        assert_eq!(case.refusal(), Some(line), "{iat}");
    }
    // The ends of the clock.
    assert_eq!(Case::at(JTI, 0, LARGEST).refusal(), Some(TooOld));
    assert_eq!(Case::at(JTI, LARGEST, 0).refusal(), Some(TooFarAhead));
    assert_eq!(Case::at(JTI, LARGEST, LARGEST).refusal(), None);
    assert_eq!(Case::at(JTI, 0, 0).refusal(), None);
}

// 4, line 20
#[test]
fn inv_5_the_jti_has_a_limit_in_bytes() {
    let mut case = Case::good();
    case.limits = Limits::new(60, 60, 4).unwrap();
    for (jti, line) in [
        ("a", None),
        ("abcd", None),
        ("abcde", Some(Jti)),
        ("\u{e9}\u{e9}", None),
        ("\u{e9}\u{e9}a", Some(Jti)),
    ] {
        set(&mut case.claims, "jti", text(jti));
        assert_eq!(case.refusal(), line, "{jti}");
    }
}

// 16
#[test]
fn inv_4_the_nonce_is_one_of_those_that_are_valid_now() {
    let good = "example-nonce-1";
    for (nonces, line) in [
        (vec![], Some(FreshNonce)),
        (vec![good], None),
        (vec![good, "b", "c"], None),
        (vec!["a", good, "c"], None),
        (vec!["a", "b", good], None),
        (vec![good, good], None),
        (vec!["a", "b"], Some(FreshNonce)),
        (vec!["example-nonce-12"], Some(FreshNonce)),
        (vec!["example-nonce-"], Some(FreshNonce)),
        (vec![""], Some(FreshNonce)),
    ] {
        let mut case = Case::good();
        case.nonces.clone_from(&nonces);
        assert_eq!(case.refusal(), line, "{nonces:?}");
    }
}

// 17
#[test]
fn inv_4_the_url_is_compared_as_bytes_up_to_its_query() {
    let url = "https://vault.example.org/a/b%2Fc/";
    let same = ["", "?q=1", "#part", "?q=1#part", "#part?q"];
    for (ours, theirs) in same.iter().flat_map(|a| same.map(|b| (a, b))) {
        assert!(
            same_url(&format!("{url}{ours}"), &format!("{url}{theirs}")),
            "{ours} {theirs}"
        );
    }
    let mut case = Case::good();
    case.url = "https://vault.example.org/a/b%2Fc/";
    for (htu, line) in [
        ("https://vault.example.org/a/b%2Fc/", None),
        ("https://vault.example.org/a/b%2Fc/?q=1", None),
        ("https://vault.example.org/a/b%2Fc/#part", None),
        ("https://Vault.example.org/a/b%2Fc/", Some(Url)),
        ("https://vault.example.org/a/b%2Fc", Some(Url)),
        ("https://vault.example.org:443/a/b%2Fc/", Some(Url)),
        ("https://vault.example.org/a/b/c/", Some(Url)),
        ("https://vault.example.org/a/b%2fc/", Some(Url)),
        ("", Some(Url)),
    ] {
        set(&mut case.claims, "htu", text(htu));
        assert_eq!(case.refusal(), line, "{htu}");
    }
}

// 4, line 15
#[test]
fn inv_4_the_method_is_compared_as_bytes() {
    for htm in ["post", "POST ", "", "POS"] {
        let mut case = Case::good();
        set(&mut case.claims, "htm", text(htm));
        assert_eq!(case.refusal(), Some(Method), "{htm}");
    }
}

// 18
#[test]
fn inv_4_only_the_registered_key_of_a_known_device_is_accepted() {
    for (device, line) in [
        (Standing::Revoked, RevokedDevice),
        (Standing::Unknown, UnknownDevice),
        // The proof is perfect, but for another device than the one the token names.
        (registered(&other_key()), OtherKey),
    ] {
        let mut case = Case::good();
        case.device = device;
        assert_eq!(case.refusal(), Some(line));
    }
    // Another device's key, with its own correct header.
    let x = base64url(other_key().verifying_key().as_bytes());
    let mut case = Case::good();
    case.signer = other_key();
    set(&mut case.jwk, "x", text(&x));
    assert_eq!(case.refusal(), Some(OtherKey));
    // The right key with another device's token, and that device with its own token.
    case.device = registered(&other_key());
    assert_eq!(case.refusal(), Some(TokenKey));
    case.token_jkt = thumbprint(&x);
    assert_eq!(case.refusal(), None);
    // A header with the registered key, signed by another.
    let mut case = Case::good();
    case.signer = other_key();
    assert_eq!(case.refusal(), Some(Refusal::Signature));
}

// 15 and 19
#[test]
fn inv_4_step_2_wants_the_body_and_the_device_as_it_is_then() {
    let case = Case::good();
    let good = sha256(BODY);
    for (device, body, line) in [
        (case.device, good, None),
        (case.device, sha256(b"another body"), Some(Body)),
        (case.device, sha256(b""), Some(Body)),
        // Registered again with another key: the store no longer knows the device that signed.
        (registered(&other_key()), good, Some(UnknownDevice)),
        (registered(&other_key()), sha256(b""), Some(UnknownDevice)),
        // The keys are compared as bytes: one that cannot be used is another key like any other.
        (Standing::Registered([0; 32]), good, Some(UnknownDevice)),
        (Standing::Revoked, good, Some(RevokedDevice)),
        (Standing::Unknown, good, Some(UnknownDevice)),
        // 5: the order of the lines of step 2.
        (Standing::Revoked, sha256(b""), Some(RevokedDevice)),
        (Standing::Unknown, sha256(b""), Some(UnknownDevice)),
    ] {
        let mut cache = case.cache();
        let checked = case.check(&mut cache).unwrap();
        assert_eq!(checked.finish(device, &body).err(), line);
        // The `jti` stays used, whatever step 2 says.
        assert_eq!(refusal(case.check(&mut cache)), Some(Replay));
    }
}

// 19: `bh` is one text.
#[test]
fn inv_4_bh_in_another_text_form_is_refused() {
    for bh in [
        "",
        "x1QDN7F6sxOg6EF5ojVYiftmPHYW9MdH4BSUr0r4gbE=",
        "c7540337b17ab313a0e84179a2355889fb663c7616f4c747e01494af4af881b1",
    ] {
        let mut case = Case::good();
        set(&mut case.claims, "bh", text(bh));
        let checked = case.check(&mut case.cache()).unwrap();
        assert_eq!(
            checked.finish(case.device, &sha256(BODY)).err(),
            Some(Body),
            "{bh}"
        );
    }
}

// 20
#[test]
fn inv_5_the_budget_covers_the_whole_proof() {
    let exact = Budget {
        bytes: 887,
        items: 13,
        depth: 2,
    };
    let run = |mut budget: Budget| {
        let case = Case::good();
        let result = case.check_text(case.proof().as_bytes(), &mut budget, &mut case.cache());
        (refusal(result), budget)
    };
    assert_eq!(
        run(exact),
        (
            None,
            Budget {
                bytes: 0,
                items: 0,
                depth: 2
            }
        )
    );
    // Too little for the claims, for the header, and for the text.
    for bytes in [886, 545 + 118, 545 + 117, 545, 544, 0] {
        assert_eq!(run(Budget { bytes, ..exact }).0, Some(TooLarge), "{bytes}");
    }
    for items in [12, 6, 5, 0] {
        assert_eq!(run(Budget { items, ..exact }).0, Some(TooLarge), "{items}");
    }
    for depth in [1, 0] {
        assert_eq!(run(Budget { depth, ..exact }).0, Some(TooLarge), "{depth}");
    }
    // Line 13: too little for the claims is noticed only after the signature.
    let mut case = spoiled(&[Refusal::Signature]);
    case.budget = Budget {
        bytes: 886,
        ..exact
    };
    assert_eq!(case.refusal(), Some(Refusal::Signature));
}

// 21
#[test]
fn inv_7_no_refusal_carries_text_of_the_proof() {
    const MARKER: &str = "MARKER";
    let mut errors: Vec<Error> = Vec::new();
    let mut note = |case: &Case| {
        if let Err(error) = case.check(&mut case.cache()) {
            errors.push(error);
        }
    };
    for line in STEP_1 {
        let mut case = Case::good();
        case.url = "https://MARKER.example/";
        case.token = MARKER;
        case.nonces = vec![MARKER];
        set(&mut case.claims, "jti", text(MARKER));
        set(&mut case.claims, "htu", text(case.url));
        set(
            &mut case.claims,
            "ath",
            text(&base64url(&sha256(MARKER.as_bytes()))),
        );
        set(&mut case.claims, "nonce", text(MARKER));
        assert_eq!(case.refusal(), None);
        spoil(&mut case, line);
        if line == Replay {
            case.used = vec![MARKER];
        }
        assert_eq!(case.refusal(), Some(line));
        note(&case);
    }
    let mut case = Case::good();
    case.header.push((MARKER, text(MARKER)));
    note(&case);
    let mut case = Case::good();
    case.claims.push((MARKER, text(MARKER)));
    note(&case);
    case.device = Standing::Registered([0; 32]);
    note(&case);
    errors.push(Body.into());

    let mut texts = std::collections::BTreeSet::new();
    for error in errors {
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains(MARKER), "{shown}");
        texts.insert(error.to_string());
    }
    // Each reason has a text of its own: the 24 names and the store's error.
    assert_eq!(texts.len(), 25);
}
