//! Task card T22d6: the first record of an account, a further device and a recovery, over the socket (SCR-070,
//! decision 11, and SCR-071, decision 6).

mod budget;

use std::path::Path;
use std::process::Command;

use inkfold_evp::{AddDevice, Enrol, Recover, RegisterStart};

use super::client::*;
use super::*;

/// Invited, and in no table.
const NEWCOMER: AccountId = AccountId([0xa3; 16]);
const FIRST: DeviceId = DeviceId([0xe1; 16]);
const SECOND: DeviceId = DeviceId([0xe2; 16]);
const THIRD: DeviceId = DeviceId([0xe3; 16]);
const OTHER_KEY: [u8; 32] = [0x77; 32];
/// The public halves of recovery keys. Nobody here signs.
const WORDS: [u8; 32] = [0x51; 32];
const OTHER_WORDS: [u8; 32] = [0x52; 32];
const BODY: [u8; 32] = [0x61; 32];
const OTHER_BODY: [u8; 32] = [0x62; 32];

fn split(upload: &[u8; 192]) -> Zeroizing<[[u8; 32]; 6]> {
    Zeroizing::new(upload.as_chunks().0.try_into().unwrap())
}

fn start(account: AccountId, first: bool, request: [u8; 32]) -> CoreToAuth {
    CoreToAuth::RegisterStart(RegisterStart {
        account: Uuid(account.0),
        request,
        first,
    })
}

fn enrol(
    account: AccountId,
    device: DeviceId,
    pubkey: [u8; 32],
    upload: &[u8; 192],
    recovery: [u8; 32],
) -> CoreToAuth {
    CoreToAuth::Enrol(Enrol {
        account: Uuid(account.0),
        device: Uuid(device.0),
        pubkey,
        upload: split(upload),
        recovery,
    })
}

fn add_device(account: AccountId, device: DeviceId, pubkey: [u8; 32]) -> CoreToAuth {
    CoreToAuth::AddDevice(AddDevice {
        account: Uuid(account.0),
        device: Uuid(device.0),
        pubkey,
    })
}

fn recover(account: AccountId, device: DeviceId, upload: &[u8; 192], body: [u8; 32]) -> CoreToAuth {
    CoreToAuth::Recover(Recover {
        account: Uuid(account.0),
        device: Uuid(device.0),
        pubkey: KEY,
        upload: split(upload),
        body,
    })
}

fn latest(account: AccountId, device: [u8; 16], body: [u8; 32]) -> Got {
    Got::Recovery {
        account: account.0,
        device,
        body,
    }
}

impl Core {
    /// A guess at a password by the start of a record.
    fn register_guess(&mut self, account: AccountId, first: bool) -> Got {
        self.ask(&start(account, first, Change::<Cheap>::new(b"x").request))
    }

    fn begin_record(&mut self, account: AccountId, first: bool, password: &[u8]) -> [u8; 192] {
        let change = Change::<Cheap>::new(password);
        let answer = self.ask(&start(account, first, change.request));
        let Got::PasswordAnswer(response) = answer else {
            panic!("no response: {answer:?}")
        };
        change.upload(&response)
    }

    /// Exactly this many starts are left to the account. It has none afterwards.
    #[track_caller]
    fn has_left(&mut self, account: AccountId, first: bool, tries: usize) {
        for _ in 0..tries {
            let answer = self.register_guess(account, first);
            assert!(matches!(answer, Got::PasswordAnswer(_)), "{answer:?}");
        }
        assert_eq!(self.register_guess(account, first), Got::Wait(450));
    }

    /// The newcomer has [`FIRST`], [`PASSWORD`] and [`WORDS`] after it.
    fn enrol_newcomer(&mut self) -> [u8; 192] {
        let upload = self.begin_record(NEWCOMER, true, PASSWORD);
        let question = enrol(NEWCOMER, FIRST, KEY, &upload, WORDS);
        assert_eq!(self.ask(&question), Got::Done);
        upload
    }

    #[track_caller]
    fn is_wrong_password(&mut self, device: DeviceId, password: &[u8]) {
        let login = Login::<Cheap>::new(password);
        let answer = self.ask(&login_start(device, &login.ke1));
        let Got::LoginAnswer(ke2) = answer else {
            panic!("no KE2: {answer:?}")
        };
        assert!(login.ke3(&ke2).is_none());
    }
}

impl Place {
    /// Every row of the tables that hold no token.
    fn rows(&self) -> Vec<String> {
        let conn = inkfold_tenancy::open_database(&self.database()).unwrap();
        let sql = "SELECT 'record ' || hex(account_uuid) || ' ' || hex(record) FROM credential \
             UNION ALL SELECT 'device ' || hex(account_uuid) || ' ' || hex(device_id) || ' ' || hex(pubkey) \
             FROM device_key \
             UNION ALL SELECT 'words ' || hex(account_uuid) || ' ' || hex(pubkey) || ' ' || quote(device_id) \
             || ' ' || quote(body_sha256) FROM recovery_key ORDER BY 1";
        let mut statement = conn.prepare(sql).unwrap();
        let rows = statement.query_map([], |row| row.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }
}

#[test]
fn an_invited_member_enrols_and_logs_in() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    assert_eq!(core.ask(&CoreToAuth::FindRecovery(WORDS)), NOT_KNOWN);
    core.enrol_newcomer();
    let found = Got::Device {
        account: NEWCOMER.0,
        pubkey: KEY,
    };
    assert_eq!(core.find_device(FIRST), found);
    // 48 zero bytes: no recovery yet.
    let none = latest(NEWCOMER, [0; 16], [0; 32]);
    assert_eq!(core.ask(&CoreToAuth::FindRecovery(WORDS)), none);
    core.is_wrong_password(FIRST, WRONG_PASSWORD);
    vault.wait(1);
    core.log_in(FIRST, NOW);
}

#[test]
fn an_enrolment_again_is_done_and_one_with_any_other_field_is_refused() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let upload = core.enrol_newcomer();
    // A good upload for the same password. It is random.
    let other = record::<Cheap>(&place.setup(), NEWCOMER, PASSWORD);
    let before = place.rows();
    assert_eq!(
        core.ask(&enrol(NEWCOMER, FIRST, KEY, &upload, WORDS)),
        Got::Done
    );
    for question in [
        enrol(ACCOUNT, FIRST, KEY, &upload, WORDS),
        enrol(NEWCOMER, SECOND, KEY, &upload, WORDS),
        enrol(NEWCOMER, FIRST, OTHER_KEY, &upload, WORDS),
        enrol(NEWCOMER, FIRST, KEY, &other, WORDS),
        enrol(NEWCOMER, FIRST, KEY, &upload, OTHER_WORDS),
        // Of a new account, with the device or the words of another.
        enrol(AccountId([0xa4; 16]), PHONE, KEY, &upload, OTHER_WORDS),
        enrol(AccountId([0xa4; 16]), SECOND, KEY, &upload, WORDS),
    ] {
        assert_eq!(core.ask(&question), ALREADY_STORED);
        assert_eq!(place.rows(), before);
    }
    let malformed = enrol(AccountId([0xa4; 16]), SECOND, KEY, &[1; 192], OTHER_WORDS);
    assert_eq!(core.ask(&malformed), MALFORMED);
    assert_eq!(place.rows(), before);
}

/// Ruled by the CTO on 2026-12-30: other content is code 7 and not a failure.
#[test]
fn a_further_device_is_added_once_and_never_changed() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    for _ in 0..2 {
        assert_eq!(core.ask(&add_device(ACCOUNT, SECOND, KEY)), Got::Done);
    }
    let before = place.rows();
    for question in [
        add_device(ACCOUNT, SECOND, OTHER_KEY),
        add_device(OTHER_ACCOUNT, SECOND, KEY),
    ] {
        assert_eq!(core.ask(&question), ALREADY_STORED);
        assert_eq!(place.rows(), before);
    }
    core.log_in(SECOND, NOW);
}

#[test]
fn a_recovery_gives_a_new_password_and_device_and_ends_every_token() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    core.enrol_newcomer();
    let old = core.log_in(FIRST, NOW);
    let stranger = core.log_in(STRANGER, NOW);

    let upload = core.begin_record(NEWCOMER, false, NEW_PASSWORD);
    let question = recover(NEWCOMER, SECOND, &upload, BODY);
    assert_eq!(core.ask(&question), Got::Done);
    let found = latest(NEWCOMER, SECOND.0, BODY);
    assert_eq!(core.ask(&CoreToAuth::FindRecovery(WORDS)), found);
    assert_eq!(core.find_access(&old.access, NOW), NOT_KNOWN);
    assert_eq!(core.find_refresh(FIRST, &old.refresh, NOW), NOT_KNOWN);
    // Of another account.
    assert_eq!(core.uses(&stranger.access, NOW), Got::Done);
    core.is_wrong_password(SECOND, PASSWORD);
    vault.wait(1);
    core.log_in_with::<Cheap>(SECOND, NEW_PASSWORD, NOW);
}

#[test]
fn an_old_recovery_never_brings_an_old_password_back() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    core.enrol_newcomer();
    let upload = core.begin_record(NEWCOMER, false, WRONG_PASSWORD);
    let first = recover(NEWCOMER, SECOND, &upload, BODY);
    assert_eq!(core.ask(&first), Got::Done);
    let tokens = core.log_in_with::<Cheap>(SECOND, WRONG_PASSWORD, NOW);
    let change = core.begin_change(&tokens.access, NEW_PASSWORD, NOW);
    let change = password_finish_question(&tokens.access, &change, NOW);
    assert_eq!(core.ask(&change), Got::Done);

    // The latest one again.
    let before = place.rows();
    assert_eq!(core.ask(&first), Got::Done);
    assert_eq!(place.rows(), before);
    assert_eq!(core.uses(&tokens.access, NOW), Got::Done);
    // Its device with another body, and a device that an enrolment wrote.
    for (device, body) in [(SECOND, OTHER_BODY), (FIRST, BODY)] {
        let question = recover(NEWCOMER, device, &upload, body);
        assert_eq!(core.ask(&question), ALREADY_STORED);
    }
    assert_eq!(place.rows(), before);

    let upload = core.begin_record(NEWCOMER, false, PASSWORD);
    let second = recover(NEWCOMER, THIRD, &upload, OTHER_BODY);
    assert_eq!(core.ask(&second), Got::Done);
    let before = place.rows();
    assert_eq!(core.ask(&first), ALREADY_STORED);
    assert_eq!(place.rows(), before);
    core.log_in(THIRD, NOW);
}

#[test]
fn a_recovery_without_a_recovery_key_or_with_a_bad_upload_changes_nothing() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let upload = core.enrol_newcomer();
    let before = place.rows();
    // One account has a record and no words, the other has nothing.
    for account in [ACCOUNT, AccountId([0xa4; 16])] {
        let question = recover(account, SECOND, &upload, BODY);
        assert_eq!(core.ask(&question), NOT_KNOWN);
    }
    let question = recover(NEWCOMER, SECOND, &[1; 192], BODY);
    assert_eq!(core.ask(&question), MALFORMED);
    assert_eq!(place.rows(), before);
}

/// SCR-070, test 10, as SCR-103 words it.
#[test]
fn the_start_of_a_record_takes_from_the_budget_of_its_account_and_so_does_a_login() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    core.has_left(ACCOUNT, false, 22);
    // No login has taken anything, and yet it waits.
    assert_eq!(core.guess(PHONE), Got::Wait(450));
    assert_eq!(vault.counted("refused_waits"), 2);
    assert!(matches!(core.guess(STRANGER), Got::LoginAnswer(_)));
    for (account, first) in [(OTHER_ACCOUNT, false), (NEWCOMER, true)] {
        let answer = core.register_guess(account, first);
        assert!(matches!(answer, Got::PasswordAnswer(_)));
    }
    for _ in 0..12 {
        vault.wait(449);
        assert_eq!(core.register_guess(ACCOUNT, false), Got::Wait(1));
        vault.wait(1);
        core.has_left(ACCOUNT, false, 1);
    }
    assert_eq!(vault.counted("refused_waits"), 26);
    assert_eq!(vault.counted("refused_full"), 0);
    // The other way round: the guess of a device counts for its account, which does not wait for that device.
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    core.guess(PHONE);
    let answer = core.register_guess(ACCOUNT, false);
    assert!(matches!(answer, Got::PasswordAnswer(_)));
    assert_eq!(core.guess(PHONE), Got::Wait(1));
    core.has_left(ACCOUNT, false, 20);
}

#[test]
fn an_account_and_a_device_with_the_same_bytes_share_no_wait() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let twin = DeviceId(ACCOUNT.0);
    assert_eq!(core.ask(&add_device(ACCOUNT, twin, KEY)), Got::Done);
    core.register_guess(ACCOUNT, false);
    core.log_in(twin, NOW);
    assert!(matches!(core.guess(twin), Got::LoginAnswer(_)));
    assert_eq!(core.guess(twin), Got::Wait(1));
    core.has_left(ACCOUNT, false, 19);
}

/// The malformed request shows that the password function was not reached: it is code 4 there.
#[test]
fn a_start_that_does_not_fit_the_account_is_refused_before_the_wait_and_the_password_function() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    // With `first` for an account with a record, and without it for one that has none.
    for (account, first, refused) in [(ACCOUNT, true, ALREADY_STORED), (NEWCOMER, false, FAILED)] {
        for _ in 0..2 {
            assert_eq!(core.register_guess(account, first), refused);
            assert_eq!(core.ask(&start(account, first, [1; 32])), refused);
        }
        // Nor does a malformed one of the right kind count.
        assert_eq!(core.ask(&start(account, !first, [1; 32])), MALFORMED);
        // No try is gone.
        core.has_left(account, !first, 22);
        // It is asked before the budget, and has not made the wait longer.
        assert_eq!(core.register_guess(account, first), refused);
        assert_eq!(core.register_guess(account, !first), Got::Wait(450));
    }
}

#[test]
fn an_enrolment_a_recovery_a_repeat_and_a_refusal_give_no_try_back() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    // Three starts of the newcomer and one of another account.
    core.register_guess(NEWCOMER, true);
    let first = core.enrol_newcomer();
    let upload = core.begin_record(NEWCOMER, false, NEW_PASSWORD);
    core.register_guess(ACCOUNT, false);

    let enrolled = enrol(NEWCOMER, FIRST, KEY, &first, WORDS);
    let recovered = recover(NEWCOMER, SECOND, &upload, BODY);
    for (question, answer) in [
        (&enrolled, Got::Done),
        (&recover(NEWCOMER, FIRST, &upload, BODY), ALREADY_STORED),
        (&add_device(NEWCOMER, THIRD, KEY), Got::Done),
        (&recovered, Got::Done),
        (&recovered, Got::Done),
    ] {
        assert_eq!(core.ask(question), answer);
    }
    core.has_left(NEWCOMER, false, 19);
    core.has_left(ACCOUNT, false, 21);
    // Nor to an empty budget.
    assert_eq!(core.ask(&recovered), Got::Done);
    let again = recover(NEWCOMER, DeviceId([0xe4; 16]), &upload, OTHER_BODY);
    assert_eq!(core.ask(&again), Got::Done);
    assert_eq!(core.register_guess(NEWCOMER, false), Got::Wait(450));
}

/// The slow disk holds up neither question that reads.
#[test]
fn a_start_while_the_record_is_stored_is_not_forgotten() {
    let place = Place::new();
    let vault = place.serve();
    let (mut one, mut two) = (vault.connect(), vault.connect());
    let upload = one.begin_record(NEWCOMER, true, PASSWORD);
    let disk = vault.slow_disk();
    one.send(&enrol(NEWCOMER, FIRST, KEY, &upload, WORDS));
    vault.until_waiting(1);
    let answer = two.register_guess(NEWCOMER, true);
    assert!(matches!(answer, Got::PasswordAnswer(_)));
    assert_eq!(two.ask(&CoreToAuth::FindRecovery(WORDS)), NOT_KNOWN);
    drop(disk);
    assert_eq!(one.hear(), Got::Done);
    two.has_left(NEWCOMER, false, 20);
}

/// Nothing reachable from the socket deletes an account.
#[test]
fn no_question_of_the_five_touches_a_row_of_another_account() {
    let place = Place::new();
    let before = place.rows();
    let vault = place.serve();
    let mut core = vault.connect();
    core.enrol_newcomer();
    assert_eq!(core.ask(&add_device(NEWCOMER, THIRD, KEY)), Got::Done);
    let upload = core.begin_record(NEWCOMER, false, NEW_PASSWORD);
    let question = recover(NEWCOMER, SECOND, &upload, BODY);
    assert_eq!(core.ask(&question), Got::Done);
    core.ask(&CoreToAuth::FindRecovery(WORDS));
    let after = place.rows();
    assert!(before.iter().all(|row| after.contains(row)));
    // The record, the words and three devices.
    assert_eq!(after.len(), before.len() + 5);
}

/// Ruled by the CTO on 2026-12-30: that call is for `init --new-owner-invite` on the host alone. This reads the text of
/// the program, so it does not see a call that `inkfold-authsvc` would make under another name.
#[test]
fn the_program_never_names_the_call_that_deletes_accounts() {
    fn read(directory: &Path, files: &mut Vec<(PathBuf, String)>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            // The tests lie in `tests.rs` and `tests/`.
            if path.file_stem().unwrap() == "tests" {
                continue;
            }
            if path.is_dir() {
                read(&path, files);
            } else {
                let text = fs::read_to_string(&path).unwrap();
                files.push((path, text));
            }
        }
    }
    let mut files = Vec::new();
    read(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    // It has read the file that asks the database.
    assert!(files.iter().any(|(_, text)| text.contains("db.recover(")));
    for (path, text) in files {
        assert!(!text.contains("forget_accounts"), "{}", path.display());
    }
}

/// The helper of the tests must not do what the product never does.
#[test]
fn a_record_that_a_test_stores_keeps_the_recovery_key() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    core.enrol_newcomer();
    let record = record::<Cheap>(&place.setup(), NEWCOMER, NEW_PASSWORD);
    place.store_record(NEWCOMER, &record);
    let none = latest(NEWCOMER, [0; 16], [0; 32]);
    assert_eq!(core.ask(&CoreToAuth::FindRecovery(WORDS)), none);
    core.log_in_with::<Cheap>(FIRST, NEW_PASSWORD, NOW);
}

const CRASH: &str = "T22D6_CRASH";
const TEST: &str =
    "answers::tests::enrolment::a_question_whose_answer_was_lost_with_the_process_is_done";

/// The product's own answer, made and never sent.
fn child(place: &Path) {
    let place = std::mem::ManuallyDrop::new(Place(place.to_owned()));
    let bytes = fs::read(place.0.join("question")).unwrap();
    let mut budget = Budget::new(CoreToAuth::LARGEST_FRAME);
    let read = CoreToAuth::read(&bytes, &mut budget);
    let (question, _) = read.ok().flatten().expect("a whole question");
    let vault = place.serve();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let answer = runtime.block_on(vault.answers.answer(question)).unwrap();
    assert_eq!(got(&answer), Got::Done);
    std::process::abort();
}

#[test]
fn a_question_whose_answer_was_lost_with_the_process_is_done() {
    if let Some(place) = std::env::var_os(CRASH) {
        return child(place.as_ref());
    }
    let place = Place::new();
    let setup = place.setup();
    let first = record::<Cheap>(&setup, NEWCOMER, PASSWORD);
    let second = record::<Cheap>(&setup, NEWCOMER, NEW_PASSWORD);
    for question in [
        enrol(NEWCOMER, FIRST, KEY, &first, WORDS),
        add_device(NEWCOMER, THIRD, KEY),
        recover(NEWCOMER, SECOND, &second, BODY),
    ] {
        let before = place.rows();
        fs::write(place.0.join("question"), bytes(&question)).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([TEST, "--exact", "--nocapture"])
            .env(CRASH, &place.0)
            .output()
            .unwrap();
        assert!(!child.status.success());
        // It was stored.
        let stored = place.rows();
        assert_ne!(stored, before);
        assert_eq!(place.serve().connect().ask(&question), Got::Done);
        assert_eq!(place.rows(), stored);
    }
    let vault = place.serve();
    vault
        .connect()
        .log_in_with::<Cheap>(SECOND, NEW_PASSWORD, NOW);
}

// --- A record that a restore has closed (card T30c; SCR-078, R2) ---

/// What `AuthDb::close_all` leaves of a record.
const CLOSE: &str = "UPDATE credential SET record=zeroblob(192)";

#[test]
fn a_closed_record_is_recovered_with_the_words_and_is_not_enrolled_again() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    core.enrol_newcomer();
    place.sql(CLOSE);

    // The row is there, so a first record is still refused.
    assert_eq!(core.register_guess(NEWCOMER, true), ALREADY_STORED);
    let upload = core.begin_record(NEWCOMER, false, NEW_PASSWORD);
    let question = recover(NEWCOMER, SECOND, &upload, BODY);
    assert_eq!(core.ask(&question), Got::Done);
    core.log_in_with::<Cheap>(SECOND, NEW_PASSWORD, NOW);
}

#[test]
fn a_login_against_a_closed_record_is_a_wrong_password_and_counts_nothing() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    core.enrol_newcomer();
    place.sql(CLOSE);

    core.is_wrong_password(FIRST, PASSWORD);
    assert_eq!(core.ask(&login_finish(FIRST, &[7; 64], NOW)), LOGIN_FAILED);
    assert_eq!(vault.counted("damaged_records"), 0);
}
