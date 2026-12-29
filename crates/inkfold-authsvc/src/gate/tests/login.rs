//! Logins, with a real OPAQUE client and the real rules of `login`.

use opaque_ke::ksf::Identity;
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    Ristretto255, TripleDh,
};
use rand_core::OsRng;
use sha2::Sha512;

use super::fixture::Asked::{LoginFinish, LoginStart};
use super::fixture::*;
use super::*;

/// The client's side of the suite, as in the tests of `opaque`, with no stretching of the password.
struct Client;

impl CipherSuite for Client {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = Identity;
}

pub const OLD: &[u8] = b"throwaway-1";
pub const NEW: &[u8] = b"throwaway-2";

/// The client's half of a password change: the request, then the upload.
pub struct Change {
    client: ClientRegistration<Client>,
    password: &'static [u8],
    pub request: [u8; 32],
}

impl Change {
    pub fn new(password: &'static [u8]) -> Self {
        let started = ClientRegistration::<Client>::start(&mut OsRng, password).unwrap();
        Self {
            client: started.state,
            password,
            request: started.message.serialize()[..].try_into().unwrap(),
        }
    }

    pub fn upload(self, response: &[u8; 64]) -> [u8; 192] {
        let settings = ClientRegistrationFinishParameters::new(Identifiers::default(), None);
        let response = RegistrationResponse::deserialize(response).unwrap();
        let done = self
            .client
            .finish(&mut OsRng, self.password, response, settings)
            .unwrap();
        done.message.serialize()[..].try_into().unwrap()
    }
}

/// The client's half of a login: KE1 goes out, and KE3 comes out of the answer.
struct Attempt {
    client: ClientLogin<Client>,
    password: &'static [u8],
    ke1: [u8; 96],
}

impl Attempt {
    fn new(password: &'static [u8]) -> Self {
        let started = ClientLogin::<Client>::start(&mut OsRng, password).unwrap();
        Self {
            client: started.state,
            password,
            ke1: started.message.serialize()[..].try_into().unwrap(),
        }
    }

    fn ke3(self, ke2: &[u8; 320]) -> [u8; 64] {
        let context = Some(&b"inkfoldmail/opaque/v1"[..]);
        let settings = ClientLoginFinishParameters::new(context, Identifiers::default(), None);
        let ke2 = CredentialResponse::deserialize(ke2).unwrap();
        let done = self
            .client
            .finish(&mut OsRng, self.password, ke2, settings)
            .unwrap();
        done.message.serialize()[..].try_into().unwrap()
    }
}

impl Vault {
    fn start(&self, proof: &Proof, ke1: &[u8; 96], now: u64) -> Result<[u8; 320], Refused> {
        let (text, url) = (proof.text(), url("/auth/login/start"));
        let answer = run(self.gate.login_start(PHONE, ke1, &signed(&text, &url), now));
        answer.map(|answer| answer.value)
    }

    fn finish(&self, proof: &Proof, ke3: &[u8; 64], now: u64) -> Result<Pair, Refused> {
        let (text, url) = (proof.text(), url("/auth/login/finish"));
        let answer = run(self
            .gate
            .login_finish(PHONE, ke3, &signed(&text, &url), now));
        answer.map(|answer| answer.value)
    }

    /// The first half of a login of the phone. Gives KE3.
    fn open(&self, password: &'static [u8], now: u64) -> [u8; 64] {
        let attempt = Attempt::new(password);
        let proof = self.proof(None, "/auth/login/start", now);
        let ke2 = good(self.start(&proof, &attempt.ke1, now));
        attempt.ke3(&ke2)
    }

    fn close(&self, ke3: &[u8; 64], now: u64) -> Result<Pair, Refused> {
        self.finish(&self.proof(None, "/auth/login/finish", now), ke3, now)
    }

    /// A vault that has a record of [`OLD`]. The change has counted as one start of the phone, and the wait after
    /// it is over.
    pub fn with_password() -> Self {
        let vault = Self::new();
        let pair = vault.state().log_in(PHONE, NOW);
        vault.set_password(&pair.access_token, OLD, NOW);
        vault.state().monotonic = 10;
        vault.log();
        vault
    }

    pub fn log_in_with(&self, password: &'static [u8], now: u64) -> Pair {
        good(self.close(&self.open(password, now), now))
    }

    /// Both halves of a password change, through the gate.
    pub fn set_password(&self, access: &str, password: &'static [u8], now: u64) {
        let change = Change::new(password);
        let caller = good(self.request(access, Purpose::NewPassword, now));
        let response = good(run(self.gate.password_start(caller, &change.request)));
        let caller = good(self.request(access, Purpose::NewPassword, now));
        let upload = change.upload(&response.value);
        let _done = good(run(self.gate.password_finish(caller, &upload)));
    }
}

#[test]
fn a_login_gives_a_pair_from_a_login() {
    let vault = Vault::with_password();
    // The account has seen a later time than the clock says.
    assert_eq!(vault.gate.proofs.account(ALICE).time(NOW + 30), NOW + 30);
    let pair = vault.log_in_with(OLD, NOW);
    let asked = [
        (Asked::Device, None),
        // `vault-auth` measures the wait by itself.
        (LoginStart, None),
        (Asked::Device, None),
        (LoginFinish, Some(NOW + 30)),
    ];
    assert_eq!(vault.log_with_times(), asked);
    let caller = good(vault.request(&pair.access_token, Purpose::NewPassword, NOW + 30));
    assert_eq!(caller.origin(), Origin::Login);
}

#[test]
fn inv_4_a_login_that_a_password_change_crosses_gives_no_tokens() {
    // A store that forgets to compare the record gives tokens for the old password. So the test can tell.
    for forgets_the_record in [false, true] {
        let vault = Vault::with_password();
        let ke3 = vault.open(OLD, NOW);
        // Another device changes the password.
        vault.state().change_record(&[9; 192]);
        vault.state().forgets_the_record = forgets_the_record;
        let stored = vault.stored();
        let finished = refusal(vault.close(&ke3, NOW));
        if forgets_the_record {
            assert_eq!(finished, None);
            assert_ne!(vault.stored(), stored);
        } else {
            assert_eq!(finished, Some((Refusal::LoginFailed, true)));
            assert_eq!(vault.stored(), stored);
        }
    }
}

#[test]
fn inv_4_a_replayed_login_is_refused_and_asks_nothing() {
    let vault = Vault::with_password();
    let attempt = Attempt::new(OLD);
    let ke1 = attempt.ke1;
    let start = vault.proof(None, "/auth/login/start", NOW);
    let ke3 = attempt.ke3(&good(vault.start(&start, &ke1, NOW)));
    let finish = vault.proof(None, "/auth/login/finish", NOW);
    good(vault.finish(&finish, &ke3, NOW));
    let stored = vault.stored();
    vault.log();
    let bad = Some((Refusal::BadProof, false));
    assert_eq!(refusal(vault.start(&start, &ke1, NOW)), bad);
    assert_eq!(refusal(vault.finish(&finish, &ke3, NOW)), bad);
    // The proof of one call is none for the other.
    let other = vault.proof(None, "/auth/login/start", NOW);
    assert_eq!(refusal(vault.finish(&other, &ke3, NOW)), bad);
    assert_eq!(vault.log(), [Asked::Device; 3]);
    assert_eq!(vault.stored(), stored);
}

#[test]
fn inv_4_a_login_does_not_tell_a_bad_device_from_a_wrong_signature() {
    type Spoil = fn(&mut State);
    let spoils: [(&str, Spoil, bool); 4] = [
        ("registered", |_| {}, false),
        ("unknown", |state| state.devices.clear(), false),
        ("revoked", |state| state.device(PHONE).revoked = true, false),
        // A point of small order.
        (
            "a damaged key",
            |state| state.device(PHONE).key = [0; 32],
            true,
        ),
    ];
    for (name, spoil, damaged) in spoils {
        // Not even to the device itself, but for the good one, which would be let in.
        for signer in [STRANGE, PHONE] {
            if name == "registered" && signer == PHONE {
                continue;
            }
            let vault = Vault::with_password();
            let [first, second] = ["/auth/login/start", "/auth/login/finish"].map(|path| Proof {
                key: key_of(signer),
                ..vault.proof(None, path, NOW)
            });
            spoil(&mut vault.state());
            let refused = [
                vault.start(&first, &Attempt::new(OLD).ke1, NOW).err(),
                vault.finish(&second, &[7; 64], NOW).err(),
            ];
            for refused in refused.map(Option::unwrap) {
                let heard = (refused.why, refused.nonce.is_some());
                assert_eq!(heard, (Refusal::BadProof, false), "{name}");
                assert_eq!(refused.damaged_key, damaged, "{name}");
            }
            assert_eq!(vault.log(), [Asked::Device; 2], "{name}");
        }
    }
}

#[test]
fn a_damaged_key_is_our_fault_where_a_token_is_known_and_is_told_to_the_caller() {
    let (vault, pair) = Vault::logged_in();
    let with_token = vault.proof(Some(&pair.access_token), "/jmap", NOW);
    vault.state().device(PHONE).key = [0; 32];
    let first = vault.step_1(&pair.access_token, &with_token, Purpose::Any, NOW);
    let refreshed = vault.refresh(&pair.refresh_token, NOW);
    for refused in [first.err(), refreshed.err()].map(Option::unwrap) {
        assert!(refused.damaged_key && refused.nonce.is_none());
        assert_eq!(refused.why, Refusal::OurFault);
    }
}

#[test]
fn a_login_start_waits_and_a_device_that_the_tokens_do_not_know_is_a_bad_proof() {
    let vault = Vault::with_password();
    vault.open(OLD, NOW);
    let start = || {
        let proof = vault.proof(None, "/auth/login/start", NOW);
        refusal(vault.start(&proof, &Attempt::new(OLD).ke1, NOW))
    };
    // The second start since the last login, after that of the password change.
    assert_eq!(start(), Some((Refusal::Wait(2), true)));
    vault.state().forget_tokens(PHONE);
    assert_eq!(start(), Some((Refusal::BadProof, true)));
}

// SCR-065: the age of a nonce is measured with the account's time.
#[test]
fn inv_4_an_old_nonce_is_refused_while_the_clock_is_behind() {
    for (later, fresh) in [(1200, false), (1201, true)] {
        let vault = Vault::with_password();
        let mut proof = vault.proof(None, "/auth/login/start", NOW);
        let account = vault.gate.proofs.account(ALICE);
        assert_eq!(account.time(NOW + later), NOW + later);
        proof.iat = NOW + later;
        let started = refusal(vault.start(&proof, &Attempt::new(OLD).ke1, NOW));
        assert_eq!(started, fresh.then_some((Refusal::FreshNonce, true)));
    }
}
