# M02-R1D2 — Actual durable capacity Controller subprocess smoke

CI #213 at 452e401708e7e144c4879979a4300eac9984a464: https://github.com/jason22432150/ci-fleet-spec/actions/runs/47505617989 . Eight of nine jobs passed. Windows 145629097929, Linux 145629097951, macOS 145629097991 each confirm TestControllerFixtureCapacityLifecycle and previous short subprocess smoke. R1D1 accepted as disposable integration. RustSec 145629097918 remains blocking, no waiver.

Reuse the existing actual subprocess harness for --fresh-capacity, in addition to preserving the two previous modes. Verify exact aggregate output and independently inspect the real SQLite checkpoint row, fixed synthetic generation, revision 3, one host/two agents/two pools, two reservations of three and one slots on the shared host, and byte-identical checkpoint across contention, normal stop or forced exit, and denied takeover. Existing independent write-lock/rollback and temporary cleanup checks apply. No production logic, dependency, workflow or host changes. Pending CI.

Next: M02-R2 disposable Agent identity/pairing and heartbeat integration. R1 remains a bounded synthetic foundation, not production recovery, native ACL, authenticated inventory, real runner admission, or crash/power-loss proof. No real GitHub jobs, P00 NO-GO, draft PR #1 unmerged.
