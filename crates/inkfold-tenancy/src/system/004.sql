-- system.db, version 4 (SCR-096, change 2). B5.5 as SCR-005 leaves it, and `went_back`, which SCR-096 adds.
CREATE TABLE outbound_store(seq INTEGER PRIMARY KEY, store BLOB NOT NULL CHECK(length(store)=16), accepted INTEGER NOT NULL CHECK(accepted>=0), went_back INTEGER NOT NULL CHECK(went_back IN(0,1)));
