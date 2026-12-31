-- system.db, version 5 (SCR-003, part a, decision 5; SCR-122).
CREATE TABLE directory(id INTEGER PRIMARY KEY CHECK(id=1), dir_key BLOB NOT NULL CHECK(length(dir_key)=32), last_version INTEGER NOT NULL DEFAULT 0 CHECK(last_version>=0), signer BLOB NOT NULL DEFAULT x'' CHECK(length(signer) IN (0,32))) STRICT;
CREATE UNIQUE INDEX address_primary ON address(account_uuid) WHERE kind='primary';
