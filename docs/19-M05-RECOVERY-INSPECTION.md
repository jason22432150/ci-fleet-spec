# M05-04E — Restart recovery inspection (offline)

Status: implementation pending hosted CI. M05-04D passed CI #144 at e7487451bc9a17c88a3212090634b4402da44a4b, run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47263097714. Windows job 144807144240, Ubuntu job 144807144451, macOS job 144807144589: all success; raw logs confirm 13 TestDurableLedger and 8 TestSQLiteDriver PASS lines on each platform, all modules verified, no Go FAIL/SKIP.

## Inspection contract

InspectRecovery validates the bounded checkpoint, explicit expected generation, non-regressing inspection clock and durable accounting revision invariant (storage revision = 1 + sum of every reservation lifecycle revision, including tombstones). This invariant is necessary for DurableLedger history, not proof of history. Generic SQLite snapshots may not satisfy it and are refused. The report includes a SHA-256 digest of the exact canonical payload, historical entries sorted by ID, and only review dispositions: hold and reconcile, retain quarantine, or retain tombstone and reverify. No residual budget or executable Ledger is returned. AdmissionAllowed is always false, even for empty or exact snapshots.

An optional caller-supplied last acknowledged StoredCheckpoint is independently validated. Relations: unanchored, exact bytes and revision, possible one-ahead unacknowledged commit (valid structural successor), rollback, divergent snapshot, or revision gap. These are observations relative to the supplied anchor, not proof of provenance, authenticity, persistence, or job execution. Missing anchor does not imply a clean restart. A clock mismatch, generation mismatch, corrupt data or impossible durable revision is rejected. A stale but historically valid snapshot can be inspected, never refreshed or admitted.

InspectSQLiteRecovery performs the existing bounded SELECT without invoking schema creation. Missing table/row is an error, not permission to initialize. Caller must open a dedicated read-only connection to enforce physical read-only behavior; this function does not configure SQLite or control filesystem side effects such as WAL shared-memory files. No reset, migration, write, replay, release, restart admission, network call or host action.

## Verification

Unit tests cover all relation classes, invalid generation/clock/revision/anchor, every lifecycle state, stale historical inventory, nonaliasing and exact digest. Disposable actual SQLite test verifies missing schema remains absent, missing row fails, read-only DSN can inspect the committed row, bytes/revision are unchanged, write is denied, cancellation and generation mismatch are rejected. No new dependency or workflow.

## Remaining gates

M05-05: independent reconciliation policy for trusted fresh host/agent/remote observations with explicit ownership and pending-start checks. No automated reclamation or startup until actual evidence sources, secure production DB path/driver, process fencing, durable trusted anchor/anti-rollback strategy, Controller/Agent wiring and P00 approval exist. A digest and relative revision comparison cannot detect coordinated rollback of the snapshot and anchor. Full snapshot costs and power-loss behavior remain unverified. P00 NO-GO; M05 milestone not accepted for live execution.
