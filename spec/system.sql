-- system.db, version 1: the tables that login needs. The CREATE lines are B5.5, word for word.
CREATE TABLE migration(db TEXT, version INTEGER, applied INTEGER, PRIMARY KEY(db,version)) WITHOUT ROWID;
CREATE TABLE account(uuid BLOB PRIMARY KEY, login TEXT UNIQUE NOT NULL, role TEXT NOT NULL CHECK(role IN('owner','admin','member')), state TEXT NOT NULL CHECK(state IN('invited','active','suspended','offboarding','deleted')), quota_bytes INTEGER NOT NULL, outbound_per_day INTEGER NOT NULL, aik_pub BLOB, updated INTEGER NOT NULL);
CREATE TABLE device_index(device_id BLOB PRIMARY KEY, account_uuid BLOB NOT NULL REFERENCES account, cert_serial BLOB UNIQUE, revoked INTEGER NOT NULL DEFAULT 0);
-- system.db, version 2 (SCR-072). The first four are B5.5, word for word; the fifth is SCR-061, section 6.
CREATE TABLE domain(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, state TEXT NOT NULL CHECK(state IN('pending','active','disabled')), dkim_selectors TEXT NOT NULL);
CREATE TABLE address(hmac_addr BLOB PRIMARY KEY, domain_id INTEGER NOT NULL REFERENCES domain, account_uuid BLOB NOT NULL REFERENCES account, kind TEXT NOT NULL CHECK(kind IN('primary','alias','catchall')), state TEXT NOT NULL CHECK(state IN('active','killed')), allowlist_hmac BLOB);
CREATE TABLE intent(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, account_uuid BLOB NOT NULL, payload BLOB NOT NULL, state TEXT NOT NULL CHECK(state IN('pending','applied','failed')));
CREATE TABLE audit(seq INTEGER PRIMARY KEY, prev_hash BLOB NOT NULL, actor BLOB, action TEXT NOT NULL, target BLOB, entry BLOB NOT NULL, hash BLOB NOT NULL);
CREATE TABLE submission_key(seq INTEGER PRIMARY KEY, signed BLOB NOT NULL);
-- system.db, version 3 (SCR-070, decision 4). `install` is B5.5, word for word; `invite` is SCR-070's.
CREATE TABLE install(id BLOB PRIMARY KEY, name TEXT NOT NULL, identity_pub BLOB NOT NULL, access_mode TEXT NOT NULL CHECK(access_mode IN('tailnet','public')), created INTEGER NOT NULL);
CREATE TABLE invite(account_uuid BLOB PRIMARY KEY CHECK(length(account_uuid)=16) REFERENCES account, pubkey BLOB UNIQUE NOT NULL CHECK(length(pubkey)=32), created_by BLOB REFERENCES account, expires INTEGER NOT NULL, used_at INTEGER, used_sha256 BLOB CHECK(length(used_sha256)=32), CHECK((used_at IS NULL)=(used_sha256 IS NULL))) WITHOUT ROWID, STRICT;
-- system.db, version 4 (SCR-096, change 2). B5.5 as SCR-005 leaves it, and `went_back`, which SCR-096 adds.
CREATE TABLE outbound_store(seq INTEGER PRIMARY KEY, store BLOB NOT NULL CHECK(length(store)=16), accepted INTEGER NOT NULL CHECK(accepted>=0), went_back INTEGER NOT NULL CHECK(went_back IN(0,1)));
-- system.db, version 5 (SCR-003, part a, decision 5; SCR-122).
CREATE TABLE directory(id INTEGER PRIMARY KEY CHECK(id=1), dir_key BLOB NOT NULL CHECK(length(dir_key)=32), last_version INTEGER NOT NULL DEFAULT 0 CHECK(last_version>=0), signer BLOB NOT NULL DEFAULT x'' CHECK(length(signer) IN (0,32))) STRICT;
CREATE UNIQUE INDEX address_primary ON address(account_uuid) WHERE kind='primary';
-- system.db, version 6 (SCR-192).
ALTER TABLE device_index ADD COLUMN recovery_completed INTEGER NOT NULL DEFAULT 0 CHECK(recovery_completed IN (0,1));
