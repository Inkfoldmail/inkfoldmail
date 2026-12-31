-- account.db, version 1: the tables for mail from the edge, for reading, listing and changing mail, and for the keys, devices and alias labels of the member.
-- Lines without a mark are B5.5, word for word. "SCR-038 n" marks what decision n adds, "SCR-061 6" what section 6 adds, "SCR-081 n" what its change n does.
-- SCR-038 1: PRAGMA user_version is 1 for this file. The code that runs the file sets it in the same transaction.
-- SCR-038 1: type: 1 Mailbox, 2 EncryptedEmail. op: 1 created, 2 updated, 3 destroyed.
-- SCR-038 1: email.received_hour and ingest_dedupe.at: whole hours since 1970-01-01 00:00 UTC.
-- SCR-038 2: email.size_bytes: stored length of body + pkesk + envelope + routing. quota.used_bytes: mail and uploads.
-- SCR-038 3: every changed item takes a change_id of its own. A new item's id is the change_id that created it.
-- SCR-038 2: CHANGED LINE. B5.5 has neither CHECK(limit_bytes>=0) nor CHECK(used_bytes>=0).
CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1), limit_bytes INTEGER NOT NULL CHECK(limit_bytes>=0), used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0), CHECK(used_bytes<=limit_bytes));
CREATE TABLE mailbox(id INTEGER PRIMARY KEY, role TEXT, enc_name BLOB NOT NULL, parent_id INTEGER REFERENCES mailbox, sort INTEGER NOT NULL DEFAULT 0);
-- SCR-061 6: NEW INDEX. Each role at most once. Any number of mailboxes without a role.
CREATE UNIQUE INDEX mailbox_role ON mailbox(role);
CREATE TABLE email(id INTEGER PRIMARY KEY, blob_id BLOB UNIQUE NOT NULL, pkesk BLOB, envelope BLOB NOT NULL, routing BLOB NOT NULL, received_hour INTEGER NOT NULL, size_bucket INTEGER NOT NULL, size_bytes INTEGER NOT NULL, thread_hint BLOB, edge_sig BLOB NOT NULL, seal_epoch INTEGER NOT NULL, created_change INTEGER NOT NULL);
CREATE INDEX email_thread ON email(thread_hint);
-- SCR-061 6: NEW INDEX. The order of a list.
CREATE INDEX email_hour ON email(received_hour,id);
CREATE TABLE email_mailbox(email_id INTEGER REFERENCES email ON DELETE CASCADE, mailbox_id INTEGER REFERENCES mailbox, PRIMARY KEY(email_id,mailbox_id)) WITHOUT ROWID;
CREATE INDEX em_mb ON email_mailbox(mailbox_id,email_id);
CREATE TABLE email_keyword(email_id INTEGER REFERENCES email ON DELETE CASCADE, keyword TEXT, PRIMARY KEY(email_id,keyword)) WITHOUT ROWID;
CREATE TABLE changelog(type INTEGER, change_id INTEGER, item_id INTEGER, op INTEGER, PRIMARY KEY(type,change_id,item_id)) WITHOUT ROWID;
CREATE TABLE state(type INTEGER PRIMARY KEY, last_change INTEGER NOT NULL, min_retained INTEGER NOT NULL);
CREATE TABLE ingest_dedupe(delivery_id BLOB PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID;
-- SCR-081 1: CHANGED LINE. B5.5 has the first four columns, signed_device_list without NOT NULL, and no CHECK of a length. The enrolment makes the row; key_bundle is NULL until the first Key/set.
CREATE TABLE keyset(id INTEGER PRIMARY KEY CHECK(id=1), key_bundle BLOB, signed_device_list BLOB NOT NULL, wrapped_arks BLOB NOT NULL CHECK(length(wrapped_arks)=213), wrapped_openpgp BLOB NOT NULL, wrapped_mek BLOB NOT NULL CHECK(length(wrapped_mek)=126), wrapped_thread_hmac BLOB NOT NULL CHECK(length(wrapped_thread_hmac)=132), wrapped_aik BLOB NOT NULL CHECK(length(wrapped_aik)=124), enrolment_binding BLOB NOT NULL CHECK(length(enrolment_binding)=244));
-- SCR-081 2: CHANGED LINE. B5.5 also has revoked INTEGER NOT NULL DEFAULT 0, and no CHECK. Only system.db says whether a device is revoked.
-- SCR-038 1: device.created: whole seconds since 1970-01-01 00:00 UTC.
CREATE TABLE device(id BLOB PRIMARY KEY CHECK(length(id)=16), pubkey BLOB NOT NULL CHECK(length(pubkey)=32), push_pub BLOB, cert_der BLOB, name_enc BLOB, created INTEGER NOT NULL);
-- SCR-077 4: CHANGED LINE above and NEW TABLE. B5.5 has device.push_handle_enc; this table replaces it. form 0 is the plain 32 bytes, and no other form has a meaning yet. Not encrypted at rest until O-31 is answered. created: whole seconds since 1970-01-01 00:00 UTC.
CREATE TABLE push_handle(device_id BLOB PRIMARY KEY CHECK(length(device_id)=16), form INTEGER NOT NULL CHECK(form BETWEEN 0 AND 255), handle BLOB NOT NULL, created INTEGER NOT NULL) WITHOUT ROWID;
-- SCR-081 3: CHANGED LINE. B5.5 has enc_label without NOT NULL. A label of null has no row.
CREATE TABLE alias_meta(hmac_addr BLOB PRIMARY KEY, enc_label BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE upload(blob_id BLOB PRIMARY KEY, size INTEGER NOT NULL, expires INTEGER NOT NULL);
-- CHANGED: B5.5 has "sealed BLOB NOT NULL", and neither size_bytes, key_id, failure nor created
CREATE TABLE submission(id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=16), blob_id BLOB UNIQUE, size_bytes INTEGER NOT NULL CHECK(size_bytes>=0), key_id BLOB NOT NULL CHECK(length(key_id)=32), edge_store INTEGER, rcpt_count INTEGER NOT NULL CHECK(rcpt_count BETWEEN 1 AND 100), hold_until INTEGER, state TEXT NOT NULL CHECK(state IN('held','queued','sending','delivered','failed','canceled','unknown')), failure TEXT CHECK(failure IN('keyExpired','refused','undelivered')), created INTEGER NOT NULL, updated INTEGER NOT NULL, CHECK((state='failed')=(failure IS NOT NULL)), CHECK((blob_id IS NULL)=(size_bytes=0)), CHECK(state NOT IN('held','queued') OR blob_id IS NOT NULL), CHECK(state NOT IN('delivered','failed','canceled','unknown') OR blob_id IS NULL), CHECK(state<>'sending' OR edge_store IS NOT NULL));
-- SCR-038 9: mailbox.role is 'inbox' or 'junk' for the two mailboxes that mail from the edge goes to.
-- SCR-038 3: first rows, in the transaction that makes the tables.
INSERT INTO state(type,last_change,min_retained) VALUES(1,0,0),(2,0,0);
-- SCR-038 2: the same transaction inserts quota row 1, with the limit that the caller of create passes.
