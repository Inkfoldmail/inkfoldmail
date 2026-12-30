-- auth.db, version 1. SQLite 3, one file: /data/auth/auth.db.
-- Every column that ends in sha256 holds the SHA-256 of a token's text. Times are seconds since 1970.
CREATE TABLE migration(db TEXT, version INTEGER, applied INTEGER, PRIMARY KEY(db,version)) WITHOUT ROWID;
CREATE TABLE credential(account_uuid BLOB PRIMARY KEY CHECK(length(account_uuid)=16), record BLOB NOT NULL CHECK(length(record)=192)) WITHOUT ROWID, STRICT;
CREATE TABLE device_key(device_id BLOB PRIMARY KEY CHECK(length(device_id)=16), account_uuid BLOB NOT NULL CHECK(length(account_uuid)=16), pubkey BLOB NOT NULL CHECK(length(pubkey)=32)) WITHOUT ROWID, STRICT;
CREATE TABLE refresh_token(sha256 BLOB NOT NULL CHECK(length(sha256)=32), device_id BLOB NOT NULL REFERENCES device_key ON DELETE CASCADE, state TEXT NOT NULL CHECK(state IN('newest','replaced','spent')), spent INTEGER, expires INTEGER NOT NULL, CHECK((state='spent')=(spent IS NOT NULL)), PRIMARY KEY(device_id,sha256)) WITHOUT ROWID, STRICT;
CREATE UNIQUE INDEX refresh_live ON refresh_token(device_id,state) WHERE state<>'spent';
CREATE TABLE access_token(sha256 BLOB PRIMARY KEY CHECK(length(sha256)=32), device_id BLOB NOT NULL REFERENCES device_key ON DELETE CASCADE, refresh_sha256 BLOB NOT NULL CHECK(length(refresh_sha256)=32), jkt TEXT NOT NULL CHECK(length(jkt)=43), origin TEXT NOT NULL CHECK(origin IN('login','refresh')), expires INTEGER NOT NULL) WITHOUT ROWID, STRICT;
CREATE INDEX access_device ON access_token(device_id);
CREATE TABLE recovery_key(pubkey BLOB PRIMARY KEY CHECK(length(pubkey)=32), account_uuid BLOB UNIQUE NOT NULL REFERENCES credential ON DELETE CASCADE, device_id BLOB CHECK(length(device_id)=16), body_sha256 BLOB CHECK(length(body_sha256)=32), CHECK((device_id IS NULL)=(body_sha256 IS NULL))) WITHOUT ROWID, STRICT;
