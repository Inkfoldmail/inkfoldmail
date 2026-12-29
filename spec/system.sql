-- system.db, version 1: the tables that login needs. The CREATE lines are B5.5, word for word.
CREATE TABLE migration(db TEXT, version INTEGER, applied INTEGER, PRIMARY KEY(db,version)) WITHOUT ROWID;
CREATE TABLE account(uuid BLOB PRIMARY KEY, login TEXT UNIQUE NOT NULL, role TEXT NOT NULL CHECK(role IN('owner','admin','member')), state TEXT NOT NULL CHECK(state IN('invited','active','suspended','offboarding','deleted')), quota_bytes INTEGER NOT NULL, outbound_per_day INTEGER NOT NULL, aik_pub BLOB, updated INTEGER NOT NULL);
CREATE TABLE device_index(device_id BLOB PRIMARY KEY, account_uuid BLOB NOT NULL REFERENCES account, cert_serial BLOB UNIQUE, revoked INTEGER NOT NULL DEFAULT 0);
