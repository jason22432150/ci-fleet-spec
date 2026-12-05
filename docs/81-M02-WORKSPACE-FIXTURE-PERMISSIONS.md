# M02-R1C2A1 — Normalize disposable SQLite test directory permissions

CI #208 at f019206ccf3556c476f0974201b41a5a2cc7af4d: https://github.com/jason22432150/ci-fleet-spec/actions/runs/47499992189 . Six of nine jobs succeeded. Windows 145611612024 passed workspace tests, tagged SQLite integration and full process smoke. macOS 145611612283 and Ubuntu 145611612509 passed all eight workspace PASS markers, but failed TestControllerFixtureFreshWorkspaceSQLite at the workspace reservation call (generic ErrFixture). RustSec independently failed.

The tagged test omitted the explicit 0700 chmod used by all successful untagged workspace tests. This is the leading explanation, not a proven diagnosis of the original directory mode. Normalize only the test-owned temporary directory and verify the same platform-specific directory predicate before invoking the reservation. No change to reservation implementation, permission policy, existing data, production code, workflow or dependencies. Windows predicate still does not verify DACL. New hosted CI must confirm the fix; no skipped tests or error suppression.

Next R1C2B actual independent process contention after three-platform acceptance. P00 NO-GO; draft PR #1 unmerged; no real host, service, credential or production database operation.
