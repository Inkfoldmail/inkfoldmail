//! One good proof, the worked example of SCR-045, and one fault for each line of its table.

use super::*;

pub const HEADER: &str = r#"{"typ":"dpop+jwt","alg":"EdDSA","jwk":{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}"#;
pub const CLAIMS: &str = r#"{"jti":"AAECAwQFBgcICQoL","htm":"POST","htu":"https://vault.example.org/jmap","iat":1798502400,"ath":"tTftJEDipkpuDyJZ0YKVSiyiQq_gyy6EXTqd-zYMons","nonce":"example-nonce-1","bh":"x1QDN7F6sxOg6EF5ojVYiftmPHYW9MdH4BSUr0r4gbE"}"#;
pub const X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
pub const JTI: &str = "AAECAwQFBgcICQoL";
pub const BODY: &[u8] = br#"{"using":[],"methodCalls":[]}"#;
pub const NOW: u64 = 1_798_502_400;

/// The published test key of RFC 8037, A.1. It protects nothing.
pub fn published_key() -> SigningKey {
    let seed = decode(b"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A").unwrap();
    SigningKey::from_bytes(&seed.try_into().unwrap())
}

/// Another device's key, made from the published one.
pub fn other_key() -> SigningKey {
    SigningKey::from_bytes(&sha256(&published_key().to_bytes()))
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn registered(key: &SigningKey) -> Standing {
    Standing::Registered(key.verifying_key().to_bytes())
}

/// The members of an object, each with its value as JSON.
pub type Members = Vec<(&'static str, String)>;

pub fn text(value: &str) -> String {
    format!("\"{value}\"")
}

pub fn set(members: &mut Members, name: &str, value: impl Into<String>) {
    members.iter_mut().find(|m| m.0 == name).unwrap().1 = value.into();
}

pub fn object(members: &Members) -> String {
    let members: Vec<_> = members
        .iter()
        .map(|(n, v)| format!("\"{n}\":{v}"))
        .collect();
    format!("{{{}}}", members.join(","))
}

pub fn array(members: &Members) -> String {
    let values: Vec<_> = members.iter().map(|m| m.1.as_str()).collect();
    format!("[{}]", values.join(","))
}

pub fn parts(header: &str, claims: &str) -> String {
    let (header, claims) = (base64url(header.as_bytes()), base64url(claims.as_bytes()));
    format!("{header}.{claims}")
}

pub fn signed(header: &str, claims: &str, key: &SigningKey) -> String {
    let input = parts(header, claims);
    let signature = base64url(&key.sign(input.as_bytes()).to_bytes());
    format!("{input}.{signature}")
}

pub struct Case {
    /// The value of `jwk` is taken from the field of that name.
    pub header: Members,
    pub jwk: Members,
    pub claims: Members,
    pub signer: SigningKey,
    pub break_signature: bool,
    /// Put behind the proof.
    pub tail: &'static str,
    pub budget: Budget,
    pub device: Standing,
    pub url: &'static str,
    pub token: &'static str,
    pub token_jkt: String,
    pub now: u64,
    /// Of the cache that [`Case::cache`] makes.
    pub limits: Limits,
    pub nonces: Vec<&'static str>,
    /// The `jti`s that the cache has seen, and for how many more it has room.
    pub used: Vec<&'static str>,
    pub room: usize,
}

impl Case {
    pub fn good() -> Self {
        Self {
            header: vec![
                ("typ", text("dpop+jwt")),
                ("alg", text("EdDSA")),
                ("jwk", String::new()),
            ],
            jwk: vec![
                ("kty", text("OKP")),
                ("crv", text("Ed25519")),
                ("x", text(X)),
            ],
            claims: vec![
                ("jti", text(JTI)),
                ("htm", text("POST")),
                ("htu", text("https://vault.example.org/jmap")),
                ("iat", NOW.to_string()),
                ("ath", text("tTftJEDipkpuDyJZ0YKVSiyiQq_gyy6EXTqd-zYMons")),
                ("nonce", text("example-nonce-1")),
                ("bh", text("x1QDN7F6sxOg6EF5ojVYiftmPHYW9MdH4BSUr0r4gbE")),
            ],
            signer: published_key(),
            break_signature: false,
            tail: "",
            // More than a good proof needs, so that one item too many is not `TooLarge`.
            budget: Budget {
                bytes: 4096,
                items: 32,
                depth: 4,
            },
            device: registered(&published_key()),
            url: "https://vault.example.org/jmap",
            token: "example-access-token-1",
            token_jkt: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k".into(),
            now: NOW,
            limits: Limits::new(60, 60, 64).unwrap(),
            nonces: vec!["example-nonce-1"],
            used: vec![],
            room: 1,
        }
    }

    /// A good proof with this `jti` and `iat`, checked at `now`.
    pub fn at(jti: &str, iat: u64, now: u64) -> Self {
        let mut case = Self::good();
        set(&mut case.claims, "jti", text(jti));
        set(&mut case.claims, "iat", iat.to_string());
        case.now = now;
        case
    }

    pub fn header(&self) -> String {
        let mut header = self.header.clone();
        for (name, value) in &mut header {
            if *name == "jwk" && value.is_empty() {
                *value = object(&self.jwk);
            }
        }
        object(&header)
    }

    pub fn proof(&self) -> String {
        self.proof_of(&self.header(), &object(&self.claims))
    }

    /// The proof with these texts in place of the case's own.
    pub fn proof_of(&self, header: &str, claims: &str) -> String {
        let mut proof = signed(header, claims, &self.signer);
        if self.break_signature {
            // The first letter of the signature, so the text stays base64url.
            let at = proof.rfind('.').unwrap() + 1;
            let letter = if &proof[at..=at] == "A" { "B" } else { "A" };
            proof.replace_range(at..=at, letter);
        }
        proof + self.tail
    }

    pub fn cache(&self) -> ReplayCache {
        self.cache_at(self.now)
    }

    /// The cache of this case, with its used `jti`s used at `now`.
    pub fn cache_at(&self, now: u64) -> ReplayCache {
        let mut cache = ReplayCache::new(self.used.len() + self.room, self.limits);
        for jti in &self.used {
            let earlier = Self::at(jti, now, now);
            assert_eq!(earlier.check(&mut cache).err(), None);
        }
        cache
    }

    pub fn check_text(
        &self,
        proof: &[u8],
        budget: &mut Budget,
        cache: &mut ReplayCache,
    ) -> Result<Checked, Error> {
        let request = Request {
            method: "POST",
            url: self.url,
            token_sha256: sha256(self.token.as_bytes()),
            token_jkt: &self.token_jkt,
        };
        let freshness = Freshness {
            now: self.now,
            nonces: &self.nonces,
        };
        check(proof, budget, self.device, &request, &freshness, cache)
    }

    pub fn check(&self, cache: &mut ReplayCache) -> Result<Checked, Error> {
        self.check_text(self.proof().as_bytes(), &mut self.budget.clone(), cache)
    }

    /// Why this case is not accepted, or none if step 1 accepts it.
    pub fn refusal(&self) -> Option<Refusal> {
        refusal(self.check(&mut self.cache()))
    }

    pub fn refusal_of_text(&self, proof: impl AsRef<[u8]>) -> Option<Refusal> {
        let budget = &mut self.budget.clone();
        refusal(self.check_text(proof.as_ref(), budget, &mut self.cache()))
    }

    pub fn refusal_of(&self, header: &str, claims: &str) -> Option<Refusal> {
        self.refusal_of_text(self.proof_of(header, claims))
    }
}

pub fn refusal(result: Result<Checked, Error>) -> Option<Refusal> {
    result.err().map(|error| match error {
        Error::Refused(refusal) => refusal,
        Error::UnusableStoredKey => panic!("the store is blamed"),
    })
}

/// The lines of step 1, in the order of the table.
pub const STEP_1: [Refusal; 23] = [
    RevokedDevice,
    UnknownDevice,
    TooLarge,
    CompactForm,
    HeaderJson,
    HeaderShape,
    Type,
    Algorithm,
    KeyForm,
    OtherKey,
    TokenKey,
    Signature,
    ClaimsJson,
    ClaimsShape,
    Method,
    Url,
    TokenHash,
    TooOld,
    TooFarAhead,
    Jti,
    FreshNonce,
    Replay,
    CacheFull,
];

/// Gives the case the one fault of this line. Faults add up.
pub fn spoil(case: &mut Case, line: Refusal) {
    match line {
        RevokedDevice => case.device = Standing::Revoked,
        UnknownDevice => case.device = Standing::Unknown,
        TooLarge => case.budget.bytes = 100,
        CompactForm => case.tail = ".",
        HeaderJson => case.header.push(("typ", text("dpop+jwt"))),
        HeaderShape => case.header.push(("kid", text("1"))),
        Type => set(&mut case.header, "typ", text("JWT")),
        Algorithm => set(&mut case.header, "alg", text("ES256")),
        KeyForm => set(&mut case.jwk, "kty", text("EC")),
        OtherKey => {
            let other = base64url(other_key().verifying_key().as_bytes());
            set(&mut case.jwk, "x", text(&other));
        }
        TokenKey => case.token_jkt = thumbprint("another key"),
        Refusal::Signature => case.break_signature = true,
        ClaimsJson => case.claims.push(("htm", text("POST"))),
        ClaimsShape => case.claims.push(("extra", "1".into())),
        Method => set(&mut case.claims, "htm", text("GET")),
        Url => case.url = "https://vault.example.org/upload",
        TokenHash => case.token = "example-access-token-2",
        TooOld => set(&mut case.claims, "iat", (case.now - 61).to_string()),
        TooFarAhead => set(&mut case.claims, "iat", (case.now + 61).to_string()),
        Jti => set(&mut case.claims, "jti", text("")),
        FreshNonce => set(&mut case.claims, "nonce", text("example-nonce-0")),
        Replay => case.used = vec![JTI],
        CacheFull => case.room = 0,
        Body => unreachable!("a line of step 2"),
    }
}
