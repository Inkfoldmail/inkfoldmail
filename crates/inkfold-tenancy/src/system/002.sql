-- system.db, version 2 (SCR-072). The first four are B5.5, word for word; the fifth is SCR-061, section 6.
CREATE TABLE domain(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, state TEXT NOT NULL CHECK(state IN('pending','active','disabled')), dkim_selectors TEXT NOT NULL);
CREATE TABLE address(hmac_addr BLOB PRIMARY KEY, domain_id INTEGER NOT NULL REFERENCES domain, account_uuid BLOB NOT NULL REFERENCES account, kind TEXT NOT NULL CHECK(kind IN('primary','alias','catchall')), state TEXT NOT NULL CHECK(state IN('active','killed')), allowlist_hmac BLOB);
CREATE TABLE intent(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, account_uuid BLOB NOT NULL, payload BLOB NOT NULL, state TEXT NOT NULL CHECK(state IN('pending','applied','failed')));
CREATE TABLE audit(seq INTEGER PRIMARY KEY, prev_hash BLOB NOT NULL, actor BLOB, action TEXT NOT NULL, target BLOB, entry BLOB NOT NULL, hash BLOB NOT NULL);
CREATE TABLE submission_key(seq INTEGER PRIMARY KEY, signed BLOB NOT NULL);
