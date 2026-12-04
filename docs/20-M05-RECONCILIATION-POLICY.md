# M05-05A — Multi-host reconciliation review policy (offline)

Status: implementation pending hosted CI. M05-04E passed CI #145 at d474d2c333dbbd450af85bd4c939c9089e8b0fc9, run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47271659234. macOS job 144835458613, Ubuntu job 144835458909, Windows job 144835459109: success; raw logs confirm 30 TestRecovery and 9 TestSQLiteDriver PASS lines per platform, modules verified, no Go FAIL/SKIP.

## Policy contract

InspectReconciliation revalidates the StoredCheckpoint and optional acknowledged anchor via InspectRecovery. A batch is bound to the expected generation, durable revision and canonical payload digest; each observation is bound to the exact reservation, host, agent, pool, repository, count and lifecycle revision. Missing observations hold; unknown, duplicate or misbound observations and negative/impossible counts reject the entire batch. The report is sorted by reservation ID, independent of observation order. Batch size is bounded by validated checkpoint entries.

Independent host/agent availability and local/remote runner counts plus pending-start observations must have asserted verification and complete batch scope where applicable. All five observation timestamps must be at or after the checkpoint time, not in the future, and within the original inventory MaxAge. Offline or missing/stale evidence holds. Busy or present instances, local/remote count mismatch, excess instances and pending starts are never interpreted as absence. Released tombstones with presence or pending start indicate conflict.

Even when all observed counts are zero, a verified start fence and an exactly matching acknowledged snapshot are prerequisites for a review-only disposition. Cleaning can be referred for independent terminal review; Quarantined additionally requires an asserted operator review; Released can be referred for tombstone review. Reserved/Provisioning/Ready/Busy cannot become terminal candidates from absence alone. An unanchored, divergent, rollback, gap or possible unacknowledged commit cannot qualify for terminal review.

AdmissionAllowed, ReleaseAllowed and CleanupAllowed are unconditionally false. No TerminalEvidence, executable ledger, provider command, cleanup, resource credit, or side effect is produced. This policy is not wired into a live controller.

## Tests

Unit tests exercise all lifecycle states, busy/present/absent observations, offline host/agent, incomplete trust/scope, stale/future timestamps, pending starts, absent fence, released history conflicts, excess instances, binding mismatches, duplicates, missing observations, two independent synthetic hosts, and exact versus one-ahead/unanchored recovery. No new dependency or workflow.

## Remaining gates

M05-05B: trusted observation collection contract and cross-reservation/host identity consistency, including orphan inventory and paging completeness. Counts alone cannot prove which runner is present or detect duplicate observations across reservations. Verified/Complete/FenceVerified/OperatorReviewed are assertions supplied by a future trusted collector, not authentication performed here. Independent timestamps are freshness checks, not an atomic observation window or durable fence; callers must establish actual fencing, freshness at action time, identity and provenance. No live GitHub queries, host probe, automatic cleanup, capacity reuse or restart admission. P00 remains NO-GO, real multi-host acceptance remains open.
