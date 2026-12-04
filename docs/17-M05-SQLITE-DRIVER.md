# M05-04B — Hosted SQLite driver verification

Status: pinned test-only integration passed hosted CI #142. Root module still has no production SQLite dependency; no new production opener. Local Go proxy DNS lookup failed in implementation environment. Official Go package page and upstream v1.14.53 go.mod checked; pin github.com/mattn/go-sqlite3 v1.14.53 (Go 1.21 module). CGO required; existing hosted race CI uses native toolchains. The existing three-platform workflow creates a disposable alternate module file, explicitly uses proxy.golang.org and sum.golang.org (no private exclusions), downloads pinned module, verifies it, prints generated nonsecret go.sum and tests with -mod=readonly. No root go.mod/go.sum mutations. Actual Go driver tests are build-tagged sqliteintegration && cgo, run explicitly in CI; verify test logs before accepting. Subsequent integration must commit verified sums before normal production builds use driver.

Tests use disposable t.TempDir SQLite file, explicit WAL/FULL and busy_timeout=5000 per connection, one connection per handle; verify actual PRAGMAs and report SQLite engine version. Test initial insert, duplicate, generation conflict, revision update, stale CAS, close/reopen, released tombstone and recomputed accounting, cancelled save, four independent database handles competing for one revision, schema check and invalid row rejection. Not production DB file ACL/ownership, crash durability, authenticated evidence, schema provenance or transactional Reserve/Lifecycle integration. No actual Runner or production deployment. P00 NO-GO.

Original limitation: CAS checked row revision/generation only. M05-04C adds structural successor validation and predecessor-payload binding; new tests pending. Atomic ledger publication, authenticated terminal evidence and restart admission remain open.

## CI #142 evidence

Commit 392dcc3148a726f44b33eff83c9b9d76564509dc, run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47254340429. Windows job 144777720518, macOS job 144777720966, Ubuntu job 144777721002: all success. Raw logs confirm 6 TestSQLiteDriver PASS lines per platform (3 parent tests and 3 subtests), SQLite 3.54.1, WAL/FULL, 5000 ms busy timeout, matching module checksums:

```
github.com/mattn/go-sqlite3 v1.14.53 h1:mnTM0owzUMrKuLo+0w51NUiB0ir2Fo7kFXlPt/l3BGs=
github.com/mattn/go-sqlite3 v1.14.53/go.mod h1:6JTjA44L93a0QCyJef5YvlPoKXntQPjzWv5gtm9sB6w=
```

Production dependency and secure database opener are not introduced. No live Runner, P00 NO-GO.
