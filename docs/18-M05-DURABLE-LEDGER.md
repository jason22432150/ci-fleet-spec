# M05-04D — Durable reservation ledger (offline)

Status: implementation pending hosted CI acceptance. M05-04C passed CI #143 at ae0cc6d017d6883bba4e6a76bd87a141c5291375, run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47255397116. macOS ARM64 job 144781259420, Ubuntu amd64 144781259811, Windows amd64 144781259815: all success; raw logs confirm 18 TestCheckpointSuccessor PASS lines, 6 TestSQLiteDriver PASS lines per platform, modules verified and no Go FAIL/SKIP.

## Contract

DurableLedger is an offline accounting component, not Controller service wiring or execution authority. It requires an exclusively owned trusted caller-supplied SQLiteCheckpointStore. Initialization inserts an empty checkpoint via CAS revision 0 to 1; an existing row is denied even for the same generation. No restart restoration, delete/reset, migration or automatic retry.

A mutex serializes candidate construction, accounting mutation, checkpoint validation, persistence and publication. Mutable accounting maps are copied; the immutable inventory and nested SDK maps remain private. Existing in-memory Ledger methods are reused, including terminal evidence gates. Durable SQL updates bind the expected revision, generation and exact previously acknowledged checkpoint bytes. A candidate is published only after the storage call reports the expected next revision and context is not cancelled. Failed/ambiguous persistence permanently halts the instance, retaining its last acknowledged in-memory state. No subsequent replay, mutation or inspection on that instance. Replay verifies the exact persisted checkpoint and does not increment the revision. CommittedCheckpoint returns a separately loaded verified inspection copy; it cannot restore a running Ledger. Clock high-water is retained even on rejected candidates.

## Verification

Fault-injection tests: before-write failure, after-commit response loss, unexpected revision, same-revision payload replacement, read error, cancellation during write, failed release before/after commit, exact replay, shared capacity concurrency, duplicate initialization and clock regression. Real disposable SQLite tests cover complete reservation lifecycle, reopening the DB, restart rejection, same-revision payload replacement, closed DB replay rejection. The existing hosted three-platform matrix runs the offline and pinned SQLite tagged tests.

## Remaining gates

- M05-04E: read-only recovery classification and reconciliation; never automatically reuse released capacity from unverified disk history.
- Production dependency policy, pinned root sums, secure DB opener, filesystem ownership, journal durability and exclusive Controller ownership remain open.
- No authenticated terminal evidence, multi-controller fencing, trusted anti-rollback storage, integration into live Controller/Agent, power-loss proof or actual runner start.
- Full snapshot copying and validation per mutation is intentionally conservative; benchmark and bound workload before production.
- P00 NO-GO remains. No host changes, credentials or live GitHub Job. This milestone is not accepted until CI evidence and later real-world acceptance gates are satisfied.
