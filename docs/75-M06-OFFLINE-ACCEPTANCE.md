# M06-08 — Offline acceptance and recovery of the MVP critical path

Evidence baseline: CI #202, commit 6bdce3993cc7a40b89e95f1197e27b11afe14ce6, https://github.com/jason22432150/ci-fleet-spec/actions/runs/47488546710. Eight of nine jobs succeeded: Go Windows 145575741196, macOS 145575741317, Ubuntu 145575741322 (12 WindowsInstallTransaction PASS markers each, including parent tests); Dashboard 145575741330; Linux desktop 145575741073; Windows desktop 145575741203; macOS ARM64 145575741277 and Intel 145575741310. RustSec 145575741230 failed strict exit 1: exact lock-only maintenance candidate NOT APPROVED, no waiver. Overall CI is failure.

## Scope accepted, not a deployable product

- M06-01–03: historical status, stdin CLI, offline Dashboard, disposable loopback API/client; not persistent Controller or authenticated cross-process IPC (docs 24–29).
- M06-04: linked desktop builds on four targets, actual hosted Linux WebView/CLI import and rejection/close smoke; macOS/Windows native GUI launch and packaging not established (docs 30–46). Strict RustSec blocks merge/release.
- M06-05: macOS offline service/install/lifecycle model and hosted POSIX fixtures; no installed Controller/Agent daemon (docs 47–63; CI #190 confirmed integration).
- M06-06: Linux offline systemd model, native syntax and descriptor fixtures; no installed daemon (docs 64–70; CI #197 passed Go integration).
- M06-07: Windows offline SCM/identity/path/install models, CI #199–202 Go tests passed; no native SCM/token/ACL collector or installation (docs 71–74).
- M06-07D accepted as offline regression only. Formal M06 and M07 remain unaccepted. Do not infer completion percentage from count of synthetic cases.

## Missing executable vertical slice

At the pinned tree, cmd contains diagnostic/PoC commands and cifleet-inspect/service-probe; no production Controller or Agent entrypoint. Root go.mod has no production SQLite driver. Dashboard native bridge returns a constant diagnostic handshake, not a live Controller connection. The capacity ledger and disposable HTTP client are independent offline primitives. The service probe is hosted-only and inert. Thus compiling the desktop is not equivalent to managing a real runner.

## Proposed priority order (not approval)

1. M02-R1: implement a minimal runnable **credential-free local Controller** in a disposable test environment, with bounded lifetime, real local state ownership and persisted nonsecret state; no GitHub dispatch or installation. Review and pin the SQLite driver separately; never use a user production database. Prove stop/reopen and concurrent-writer denial.
2. M02-R2: pair two disposable Agent processes with authenticated identities and revocation, heartbeat expiry and restart recovery; use synthetic workload/status only. No remote listening by default. Keep management and agent trust boundaries separate.
3. M06-R1: connect read-only CLI/Desktop to the Controller via authenticated local IPC; prove no authority from imported files or the constant bridge. Native GUI smoke on all target platforms, then installer/daemon work only under separate approval.
4. P00-R1: operator chooses trusted private Native A or independent disposable environment B per docs/11. Do not interpret previous diagnostic approval as live approval. Resolve credential lifecycle, descendant containment, cleanup, sandbox scope and any Actions Write approval before one controlled private Job. No production launch until all required gates satisfied.
5. M03/M04/M05: integrate actual GitHub listener/provider and routing PR/rollback, macOS local + Linux/Windows hosted, then multi-agent/native platform evidence. Keep original Alpha gates in roadmap unchanged.
6. M07: security S01–S09, release dependency remediation/explicit bounded risk decision, actual installation/removal and end-to-end evidence. No merge or release merely because a subset of CI passes.

The order is a proposed recovery plan: independent credential-free integration may progress while P00 awaits operator trust choice. Do not add more standalone synthetic install policy unless a concrete integration blocker demands it. No new production dependencies or code in this documentation checkpoint; no credentials, host mutation, dispatch, approval or security waiver. P00 NO-GO. Draft PR #1 remains unmerged.
