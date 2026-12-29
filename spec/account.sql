-- account.db, version 1: the tables that mail from the edge touches.
-- Lines without a mark are B5.5, word for word. "SCR-038 n" marks what decision n adds.
-- SCR-038 1: PRAGMA user_version is 1 for this file. The code that runs the file sets it in the same transaction.
-- SCR-038 1: type: 1 Mailbox, 2 EncryptedEmail. op: 1 created, 2 updated, 3 destroyed.
-- SCR-038 1: email.received_hour and ingest_dedupe.at: whole hours since 1970-01-01 00:00 UTC.
-- SCR-038 2: email.size_bytes: stored length of body + pkesk + envelope + routing. quota.used_bytes: mail and uploads.
-- SCR-038 3: every changed item takes a change_id of its own. A new item's id is the change_id that created it.
-- SCR-038 2: CHANGED LINE. B5.5 has neither CHECK(limit_bytes>=0) nor CHECK(used_bytes>=0).
CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1), limit_bytes INTEGER NOT NULL CHECK(limit_bytes>=0), used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0), CHECK(used_bytes<=limit_bytes));
CREATE TABLE mailbox(id INTEGER PRIMARY KEY, role TEXT, enc_name BLOB NOT NULL, parent_id INTEGER REFERENCES mailbox, sort INTEGER NOT NULL DEFAULT 0);
CREATE TABLE email(id INTEGER PRIMARY KEY, blob_id BLOB UNIQUE NOT NULL, pkesk BLOB, envelope BLOB NOT NULL, routing BLOB NOT NULL, received_hour INTEGER NOT NULL, size_bucket INTEGER NOT NULL, size_bytes INTEGER NOT NULL, thread_hint BLOB, edge_sig BLOB NOT NULL, seal_epoch INTEGER NOT NULL, created_change INTEGER NOT NULL);
CREATE INDEX email_thread ON email(thread_hint);
CREATE TABLE email_mailbox(email_id INTEGER REFERENCES email ON DELETE CASCADE, mailbox_id INTEGER REFERENCES mailbox, PRIMARY KEY(email_id,mailbox_id)) WITHOUT ROWID;
CREATE INDEX em_mb ON email_mailbox(mailbox_id,email_id);
CREATE TABLE changelog(type INTEGER, change_id INTEGER, item_id INTEGER, op INTEGER, PRIMARY KEY(type,change_id,item_id)) WITHOUT ROWID;
CREATE TABLE state(type INTEGER PRIMARY KEY, last_change INTEGER NOT NULL, min_retained INTEGER NOT NULL);
CREATE TABLE ingest_dedupe(delivery_id BLOB PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID;
-- SCR-038 9: mailbox.role is 'inbox' or 'junk' for the two mailboxes that mail from the edge goes to.
-- SCR-038 3: first rows, in the transaction that makes the tables.
INSERT INTO state(type,last_change,min_retained) VALUES(1,0,0),(2,0,0);
-- SCR-038 2: the same transaction inserts quota row 1, with the limit that the caller of create passes.
