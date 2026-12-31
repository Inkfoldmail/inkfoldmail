//! Every statement on the tables of `auth.db`. One that wants the index `refresh_live` says `state<>'spent'`,
//! and names the index too: SQLite 3.55 takes the primary key otherwise, and then reads all rows of the device.
//! There can be thousands.

pub const HAS_LOG: &str =
    "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='migration')";
pub const IS_LOGGED: &str = "SELECT EXISTS(SELECT 1 FROM main.migration WHERE db=?1)";

pub const DEVICE: &str = "SELECT account_uuid, pubkey FROM main.device_key WHERE device_id=?1";
/// Never `REPLACE`, which deletes the row first and all its tokens with it.
pub const ADD_DEVICE: &str = "INSERT INTO main.device_key(device_id, account_uuid, pubkey) VALUES(?1, ?2, ?3) \
     ON CONFLICT(device_id) DO NOTHING";

pub const RECORD: &str = "SELECT record FROM main.credential WHERE account_uuid=?1";
/// 192 zero bytes are the mark of a closed record (SCR-078, R2), so neither statement writes them.
pub const ADD_RECORD: &str = "INSERT INTO main.credential(account_uuid, record) \
     SELECT ?1, ?2 WHERE ?2<>zeroblob(192)";
/// Never `REPLACE`, which deletes the row first and the recovery key with it.
pub const REPLACE_RECORD: &str =
    "UPDATE main.credential SET record=?2 WHERE account_uuid=?1 AND ?2<>zeroblob(192)";
/// After a restore. The row stays: `recovery_key` hangs on it.
pub const CLOSE_EVERY_RECORD: &str = "UPDATE main.credential SET record=zeroblob(192)";

/// Refuses a key that another account has too. Never `REPLACE`, which takes it from that account.
pub const ADD_RECOVERY_KEY: &str = "INSERT INTO main.recovery_key(pubkey, account_uuid) VALUES(?1, ?2) \
     ON CONFLICT DO NOTHING";
pub const FIND_RECOVERY: &str =
    "SELECT account_uuid, device_id, body_sha256 FROM main.recovery_key WHERE pubkey=?1";
pub const RECOVERY_OF_ACCOUNT: &str =
    "SELECT account_uuid, device_id, body_sha256 FROM main.recovery_key WHERE account_uuid=?1";
pub const RECOVERED: &str =
    "UPDATE main.recovery_key SET device_id=?2, body_sha256=?3 WHERE account_uuid=?1";

pub const ACCOUNTS: &str =
    "SELECT account_uuid FROM main.credential UNION SELECT account_uuid FROM main.device_key";
/// The recovery key goes with it.
pub const FORGET_RECORD: &str = "DELETE FROM main.credential WHERE account_uuid=?1";
/// The tokens go with them.
pub const FORGET_DEVICES: &str = "DELETE FROM main.device_key WHERE account_uuid=?1";

pub const LIVE_REFRESH: &str = "SELECT sha256, state, expires FROM main.refresh_token INDEXED BY refresh_live \
     WHERE device_id=?1 AND state<>'spent' AND expires>?2";
pub const SPENT: &str = "SELECT spent, expires FROM main.refresh_token \
     WHERE device_id=?1 AND sha256=?2 AND state='spent'";
pub const SPEND: &str = "UPDATE main.refresh_token SET state='spent', spent=?3, expires=?4 \
     WHERE device_id=?1 AND sha256=?2 AND state='replaced'";
pub const REPLACE: &str = "UPDATE main.refresh_token SET state='replaced' \
     WHERE device_id=?1 AND sha256=?2 AND state='newest'";
pub const ADD_REFRESH: &str = "INSERT INTO main.refresh_token(device_id, sha256, state, expires) \
     VALUES(?1, ?2, 'newest', ?3)";
pub const END_REFRESH: &str =
    "DELETE FROM main.refresh_token WHERE device_id=?1 AND sha256=?2 AND state<>'spent'";
pub const FORGET_REFRESH: &str = "DELETE FROM main.refresh_token WHERE device_id=?1";
pub const FORGET_REFRESH_OF_ACCOUNT: &str = "DELETE FROM main.refresh_token \
     WHERE device_id IN (SELECT device_id FROM main.device_key WHERE account_uuid=?1)";
pub const FORGET_EXPIRED_REFRESH: &str =
    "DELETE FROM main.refresh_token WHERE device_id=?1 AND expires<=?2";
pub const FORGET_ALL_EXPIRED_REFRESH: &str = "DELETE FROM main.refresh_token WHERE expires<=?1";

pub const HOLDER: &str = "SELECT device_id FROM main.access_token WHERE sha256=?1";
pub const LIVE_ACCESS: &str = "SELECT sha256, refresh_sha256, jkt, origin, expires FROM main.access_token \
     WHERE device_id=?1 AND expires>?2";
pub const ADD_ACCESS: &str = "INSERT INTO main.access_token(sha256, device_id, refresh_sha256, jkt, origin, expires) \
     VALUES(?1, ?2, ?3, ?4, ?5, ?6)";
pub const END_ACCESS: &str = "DELETE FROM main.access_token WHERE sha256=?1";
pub const END_LOGIN_ORIGIN: &str = "UPDATE main.access_token SET origin='refresh' WHERE origin='login' \
     AND device_id IN (SELECT device_id FROM main.device_key WHERE account_uuid=?1)";
pub const FORGET_ACCESS_OF_ACCOUNT: &str = "DELETE FROM main.access_token \
     WHERE device_id IN (SELECT device_id FROM main.device_key WHERE account_uuid=?1)";
pub const FORGET_EXPIRED_ACCESS: &str =
    "DELETE FROM main.access_token WHERE device_id=?1 AND expires<=?2";
pub const FORGET_ALL_EXPIRED_ACCESS: &str = "DELETE FROM main.access_token WHERE expires<=?1";
