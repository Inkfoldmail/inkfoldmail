//! A real OPAQUE client, with cheap settings, and the caller's side of a login and of a password change.

use opaque_ke::ksf::Identity;
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    Ristretto255, TripleDh,
};
use rand_core::OsRng;
use sha2::Sha512;

use super::*;
use crate::login::{Logins, password_finish};
use crate::opaque::{CONTEXT, ServerSetup};

struct Client;

impl CipherSuite for Client {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = Identity;
}

pub const PASSWORD: &[u8] = b"throwaway-1";
pub const NEW_PASSWORD: &[u8] = b"throwaway-2";

/// `vault-auth` without its database.
pub struct Vault {
    pub setup: ServerSetup,
    logins: Logins,
}

impl Vault {
    pub fn new() -> Self {
        Self::with(ServerSetup::generate().unwrap())
    }

    pub fn with(setup: ServerSetup) -> Self {
        Self {
            setup,
            logins: Logins::new(60),
        }
    }

    pub fn record(&self, password: &[u8]) -> Record {
        let client = ClientRegistration::<Client>::start(&mut OsRng, password).unwrap();
        let request: [u8; 32] = client.message.serialize()[..].try_into().unwrap();
        let answer = self.setup.registration_start(&ACCOUNT.0, &request).unwrap();
        let answer = RegistrationResponse::deserialize(&answer).unwrap();
        let settings = ClientRegistrationFinishParameters::default();
        let finished = client
            .state
            .finish(&mut OsRng, password, answer, settings)
            .unwrap();
        let upload = finished.message.serialize()[..].try_into().unwrap();
        password_finish(&upload).unwrap()
    }

    /// The whole of OPAQUE with the record that is stored now. The tokens are still to be made.
    pub fn logged_in(&mut self, db: &AuthDb, device: DeviceId, password: &[u8]) -> LoggedIn {
        let client = ClientLogin::<Client>::start(&mut OsRng, password).unwrap();
        let ke1 = client.message.serialize()[..].try_into().unwrap();
        let record = db.record(ACCOUNT).unwrap();
        let record = record.as_ref().map(|record| record.as_slice());
        let started = self
            .logins
            .login_start(&self.setup, ACCOUNT, device, record, &ke1, 0)
            .unwrap();
        let settings =
            ClientLoginFinishParameters::new(Some(CONTEXT), Identifiers::default(), None);
        let ke2 = CredentialResponse::deserialize(&started.ke2).unwrap();
        let finished = client
            .state
            .finish(&mut OsRng, password, ke2, settings)
            .unwrap();
        let ke3 = finished.message.serialize()[..].try_into().unwrap();
        let Ok(login) = self.logins.login_finish(device, &ke3, 0) else {
            panic!("the login fails")
        };
        // The next start of the device does not wait.
        self.logins = Logins::new(60);
        login
    }

    /// A login up to the client's answer: whether the password opens it, and whether the record that is stored
    /// now counts as damaged. The next start does not wait.
    pub fn attempt(&mut self, db: &AuthDb, device: DeviceId, password: &[u8]) -> (bool, bool) {
        let client = ClientLogin::<Client>::start(&mut OsRng, password).unwrap();
        let ke1 = client.message.serialize()[..].try_into().unwrap();
        let record = db.record(ACCOUNT).unwrap();
        let record = record.as_ref().map(|record| record.as_slice());
        let started = self
            .logins
            .login_start(&self.setup, ACCOUNT, device, record, &ke1, 0)
            .unwrap();
        self.logins = Logins::new(60);
        let settings =
            ClientLoginFinishParameters::new(Some(CONTEXT), Identifiers::default(), None);
        let ke2 = CredentialResponse::deserialize(&started.ke2).unwrap();
        let opens = client
            .state
            .finish(&mut OsRng, password, ke2, settings)
            .is_ok();
        (opens, started.damaged_record)
    }

    pub fn log_in(&mut self, db: &mut AuthDb, device: DeviceId, password: &[u8]) -> Pair {
        let login = self.logged_in(db, device, password);
        let (pair, confirmed) = db.login(login, NOW).unwrap().unwrap();
        self.logins.tokens_stored(confirmed);
        pair
    }
}

/// The first record of the account, which no call of this card stores.
pub fn first_record(db: &AuthDb, vault: &Vault) {
    let record = vault.record(PASSWORD);
    let sql = "INSERT INTO credential(account_uuid, record) VALUES(?1, ?2)";
    let row = params![ACCOUNT.0, record.as_bytes().as_slice()];
    db.conn.execute(sql, row).unwrap();
}
