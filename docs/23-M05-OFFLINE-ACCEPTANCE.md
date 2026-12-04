# M05 — Offline acceptance and outstanding live gates

Recorded at CI #148, commit 8d9ffc169064bc8140bda38d16b139974ba0ef04, https://github.com/jason22432150/ci-fleet-spec/actions/runs/47276202869.

Ubuntu amd64 job 144850437817, macOS ARM64 job 144850438148, Windows amd64 job 144850438155 all succeeded. Raw logs show 309 PASS lines per platform matching the capacity/ledger/lifecycle/checkpoint/SQLite/durable/recovery/reconciliation/observation/estimate test families (including parents and subtests), including 26 lifecycle review and 10 SQLite driver PASS lines. No Go FAIL/SKIP lines; modules verified.

## Offline scope accepted in hosted CI

| Step | Evidence run |
|---|---|
| M05-01 capacity planner | #138 |
| M05-02 reservation ledger | #139 |
| M05-03 lifecycle | #140 |
| M05-04A checkpoint | #141 |
| M05-04B pinned test-only SQLite driver | #142 |
| M05-04C successor integrity | #143 |
| M05-04D durable ledger | #144 |
| M05-04E restart inspection | #145 |
| M05-05A reconciliation policy | #146 |
| M05-05B observation inventory | #147 |
| M05-05C review binding | #148 |

This is hosted offline regression acceptance, not milestone or Alpha acceptance. CI ran hosted macOS ARM64, Ubuntu amd64 and Windows amd64, not user-owned Agent hardware. The root module still has no production SQLite driver. The review path cannot produce terminal evidence or authorize actions; the lower-level ledger APIs remain offline accounting primitives.

## Outstanding live gates

- P00 remains NO-GO; real private-repository Job and approved Native trust/isolation/credential boundary outstanding.
- Production Controller/Agent transport, paired authenticated identities, revocation, durable recovery and secure DB ownership/opener not established here.
- Actual collector scope and paging, process/runner incarnation correlation, pending operation identity, continuous fencing and authenticated terminal evidence remain open.
- In-memory review replay defense is not durable. Trusted anchor, rollback protection, audit history and cross-process ownership remain open.
- Actual same-pool multi-host 0..N, drain, busy protection, cancellation, failure, restart and cleanup on supported native platforms require hardware evidence.
- Full snapshot performance and actual power-loss durability unverified.

Independent M06 read-only presentation work may proceed without enabling any live service, deployment or action. Do not mark M01–M07 accepted merely because an offline subcomponent passes.
