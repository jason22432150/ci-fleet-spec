# M05-05C — Lifecycle review binding (offline)

Status: implementation pending hosted CI. M05-05B passed CI #147 at fd5cc9575d1f2c2656563da36a8efa038ba7dd37, run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47273912921. Windows job 144842916608, Ubuntu job 144842916985, macOS job 144842916997: all success; raw logs confirm 50 TestObservationInventory and 9 TestSQLiteDriver PASS lines per platform, modules verified, no Go FAIL/SKIP.

## Contract

BeginLifecycleReview is a read-only DurableLedger operation serialized by the same mutex as accounting mutations. It loads and verifies the exact acknowledged SQLite snapshot, runs the complete observation inventory validator, and accepts only terminal-review or tombstone-review dispositions. A ticket binds the generation, durable revision, exact checkpoint digest, round ID, SHA-256 of the complete serialized round, target reservation ID, lifecycle revision, disposition, issuance time and expiry. Expiry is derived from round start plus inventory MaxAge, not issuance or approval time. The operation rejects expiry at the boundary and clock regression. The round encoding is bounded to 32 MiB after structural validation. The digest is encoding-specific and is not a signature.

CompleteLifecycleReview verifies the issued ticket, reads the exact acknowledged store again, reruns the full round validator and target classification, compares the round digest and lifecycle revision, and checks explicit approval, distinct asserted reviewer versus collector IDs, and approval time between issuance and current time. It consumes the issued ticket once under the same ledger mutex. At most one ticket per round ID per durable revision is issued; consumed or expired IDs remain reserved. The in-memory table is capped at 4096 entries and resets only on a new durable revision when another ticket is issued. Accounting changes invalidate old tickets. Concurrent completion has at most one winner. Store mismatch uses the existing permanent-halt behavior. No database writes, lifecycle transitions, capacity credits or cleanup/start commands occur in either review method.

The resulting receipt is informational only. AdmissionAllowed, ReleaseAllowed and CleanupAllowed are always false. It cannot be passed directly as TerminalEvidence. Existing offline Ledger lifecycle methods remain unchanged and are not a production authorization boundary.

## Tests

Tests cover normal issue/completion, duplicate issue, replay, concurrent completion, changed round contents, changed reservation/revision/expiry, expired and future timestamps, clock regression, store replacement, accounting revision changes, cancellation, busy/pending/unfenced target, unknown target and bounded ticket storage. A tagged actual SQLite integration test checks that a completed review does not change the persisted revision or payload. No new dependency or workflow.

## Remaining gates

This is review binding, not an authenticated or durable review system. Round IDs, collector IDs, reviewer IDs, approval and fence assertions require external authentication, stable identities and ownership. The table is local to one ledger instance; it does not prevent replay across restart or relabeling an observation under another round ID. A durable anti-replay/audit journal, actual collector and pending-operation inventory, fencing at action time, production DB ownership, authenticated terminal evidence, and Controller/Agent service wiring remain required. No live runner, provider calls, automatic release, or admission. P00 remains NO-GO; M05 live multi-host acceptance remains open.
