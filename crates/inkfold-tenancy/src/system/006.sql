-- system.db, version 6 (SCR-192).
ALTER TABLE device_index ADD COLUMN recovery_completed INTEGER NOT NULL DEFAULT 0 CHECK(recovery_completed IN (0,1));
