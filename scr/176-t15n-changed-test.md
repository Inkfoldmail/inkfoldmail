# SCR-176: The merged start test that card T15n changes

- Status: proposed, with the merged test call granted by the CTO on 2027-01-01
- Date: 2027-01-01
- Spec sections changed: none
- Protected parts touched: none
- Source: [T15n](../plan/tasks/T15.md#t15n-a-directory-through-the-real-main-of-edge-spool-2027-01-01)

| File | Merged test | Change |
|---|---|---|
| `crates/edge-spool/tests/start.rs` | `a_started_spool_has_one_thread_at_confine_and_answers` | Passes the updated stand-in vault a receiver with its sender already dropped. The vault continues to answer `Hello` with `Welcome` and reports the first delivery. All assertions still run. |
