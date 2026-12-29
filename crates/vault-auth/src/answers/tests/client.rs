//! A member's device: the client's side of OPAQUE, over the socket. The suite is that of the product. [`Cheap`] leaves
//! out the slow password function, which runs on the client alone; one test in `questions` uses the real one.

use inkfold_authsvc::login::password_finish;
use inkfold_authsvc::opaque::CONTEXT;
use opaque_ke::argon2::Argon2;
use opaque_ke::ksf::{Identity, Ksf};
use opaque_ke::rand::{CryptoRng, Error as NoRandom, RngCore};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    Ristretto255, TripleDh,
};
use sha2::Sha512;

use super::*;

/// The random source of the system. The one of `rand` is behind a feature that nothing else here needs.
struct OsRng;

impl CryptoRng for OsRng {}

impl RngCore for OsRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_ne_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_ne_bytes(bytes)
    }

    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        let mut source = fs::File::open("/dev/urandom").unwrap();
        source.read_exact(bytes).unwrap();
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), NoRandom> {
        self.fill_bytes(bytes);
        Ok(())
    }
}

pub struct Suite<K>(std::marker::PhantomData<K>);

impl<K: Ksf + 'static> CipherSuite for Suite<K> {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = K;
}

pub type Cheap = Identity;
pub type Real = Argon2<'static>;

pub const PASSWORD: &[u8] = b"throwaway-1";
pub const NEW_PASSWORD: &[u8] = b"throwaway-2";
pub const WRONG_PASSWORD: &[u8] = b"throwaway-3";

/// The password function, where it is not the default of its type.
pub trait Stretching: Ksf + Sized + 'static {
    fn settings() -> Option<Self>;
}

impl Stretching for Cheap {
    fn settings() -> Option<Self> {
        None
    }
}

impl Stretching for Real {
    fn settings() -> Option<Self> {
        Some(inkfold_authsvc::opaque::key_stretching().unwrap())
    }
}

/// A password change that has begun.
pub struct Change<K: Stretching> {
    state: ClientRegistration<Suite<K>>,
    password: Vec<u8>,
    pub request: [u8; 32],
}

impl<K: Stretching> Change<K> {
    pub fn new(password: &[u8]) -> Self {
        let client = ClientRegistration::<Suite<K>>::start(&mut OsRng, password).unwrap();
        Self {
            state: client.state,
            password: password.to_vec(),
            request: client.message.serialize()[..].try_into().unwrap(),
        }
    }

    pub fn upload(self, response: &[u8; 64]) -> [u8; 192] {
        let response = RegistrationResponse::deserialize(response).unwrap();
        let stretching = K::settings();
        let settings =
            ClientRegistrationFinishParameters::new(Identifiers::default(), stretching.as_ref());
        let finished = self
            .state
            .finish(&mut OsRng, &self.password, response, settings)
            .unwrap();
        finished.message.serialize()[..].try_into().unwrap()
    }
}

/// The record of an account, made without the socket: its first one has no question.
pub fn record<K: Stretching>(
    setup: &ServerSetup,
    account: AccountId,
    password: &[u8],
) -> [u8; 192] {
    let change = Change::<K>::new(password);
    let response = setup
        .registration_start(&account.0, &change.request)
        .unwrap();
    *password_finish(&change.upload(&response))
        .unwrap()
        .as_bytes()
}

/// A login that has begun.
pub struct Login<K: Stretching> {
    state: ClientLogin<Suite<K>>,
    password: Vec<u8>,
    pub ke1: [u8; 96],
}

impl<K: Stretching> Login<K> {
    pub fn new(password: &[u8]) -> Self {
        let client = ClientLogin::<Suite<K>>::start(&mut OsRng, password).unwrap();
        Self {
            state: client.state,
            password: password.to_vec(),
            ke1: client.message.serialize()[..].try_into().unwrap(),
        }
    }

    /// None if the client sees that the password is wrong.
    pub fn ke3(self, ke2: &[u8; 320]) -> Option<[u8; 64]> {
        let ke2 = CredentialResponse::deserialize(ke2).unwrap();
        let stretching = K::settings();
        let settings = ClientLoginFinishParameters::new(
            Some(CONTEXT),
            Identifiers::default(),
            stretching.as_ref(),
        );
        let finished = self.state.finish(&mut OsRng, &self.password, ke2, settings);
        Some(finished.ok()?.message.serialize()[..].try_into().unwrap())
    }
}

fn split<const N: usize>(bytes: &[u8]) -> [[u8; 32]; N] {
    bytes.as_chunks().0.try_into().unwrap()
}

pub fn login_start(device: DeviceId, ke1: &[u8; 96]) -> CoreToAuth {
    CoreToAuth::LoginStart(LoginStart {
        device: Uuid(device.0),
        ke1: split(ke1),
    })
}

pub fn login_finish(device: DeviceId, ke3: &[u8; 64], now: u64) -> CoreToAuth {
    CoreToAuth::LoginFinish(LoginFinish {
        now,
        device: Uuid(device.0),
        ke3: Zeroizing::new(split(ke3)),
    })
}

pub fn password_start(token: &str, request: [u8; 32], now: u64) -> CoreToAuth {
    CoreToAuth::PasswordStart(PasswordStart {
        now,
        token: hash(token),
        request,
    })
}

pub fn password_finish_question(token: &str, upload: &[u8; 192], now: u64) -> CoreToAuth {
    CoreToAuth::PasswordFinish(PasswordFinish {
        now,
        token: hash(token),
        upload: Zeroizing::new(split(upload)),
    })
}

impl Core {
    /// A login start with the right password, as a guess that nobody finishes.
    pub fn guess(&mut self, device: DeviceId) -> Got {
        self.ask(&login_start(device, &Login::<Cheap>::new(PASSWORD).ke1))
    }

    /// Everything of a login but its finish.
    pub fn begin<K: Stretching>(&mut self, device: DeviceId, password: &[u8]) -> [u8; 64] {
        let login = Login::<K>::new(password);
        let answer = self.ask(&login_start(device, &login.ke1));
        let Got::LoginAnswer(ke2) = answer else {
            panic!("no KE2: {answer:?}")
        };
        login.ke3(&ke2).expect("the right password")
    }

    pub fn log_in(&mut self, device: DeviceId, now: u64) -> Tokens {
        self.log_in_with::<Cheap>(device, PASSWORD, now)
    }

    pub fn log_in_with<K: Stretching>(
        &mut self,
        device: DeviceId,
        password: &[u8],
        now: u64,
    ) -> Tokens {
        let ke3 = self.begin::<K>(device, password);
        self.ask(&login_finish(device, &ke3, now)).pair()
    }

    /// Everything of a password change but its finish.
    pub fn begin_change(&mut self, token: &str, password: &[u8], now: u64) -> [u8; 192] {
        let change = Change::<Cheap>::new(password);
        let answer = self.ask(&password_start(token, change.request, now));
        let Got::PasswordAnswer(response) = answer else {
            panic!("no response: {answer:?}")
        };
        change.upload(&response)
    }
}
