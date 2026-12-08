# M06-07A — Inert Windows Service Control Manager preview

Scope: a pure-Go, platform-neutral **offline review of two intentionally incomplete Windows SCM service proposals**. This is not an installation or a Windows-native validation.

## Previous CI baseline

- CI #197: https://github.com/jason22432150/ci-fleet-spec/actions/runs/47474005471
- Commit `f8a191c8714cf0e2532d69a37696976c004706fc`: seven jobs successful (Go on macOS/Linux/Windows, Dashboard, Linux desktop compile/smoke and native builds on macOS ARM64/Intel and Windows).
- RustSec advisory job **failed by policy** with `RUSTSEC-2026-0543`: a lock-only `chrono 0.4.45` *unmaintained* maintenance warning, not a reported vulnerability. There is no patched chrono version. Review candidate remains **NOT APPROVED**; no ignore/waiver/lock rewrite. Consequently the workflow as a whole is **failure**.

## Proposed Windows boundary

- Fixed role identities: Controller `CIFleetPreviewController`, Agent `CIFleetPreviewAgent`; separate distinct SCM names and display names.
- Proposed numeric SCM type `SERVICE_WIN32_OWN_PROCESS (0x10)`, start policy `SERVICE_DISABLED (0x4)`, error control `SERVICE_ERROR_NORMAL (0x1)`.
- **Intentionally no binary path or service account**. No dependencies, interactive flag, delayed auto-start, or restart action. This is **not** a usable `CreateService` request. A disabled SCM service can be reconfigured by an authorized principal; it is not a security boundary.
- `ReviewWindowsSCMPreviews` strictly matches the full expected pair (either order), denying all mutations, duplicates, unknown roles and extraneous fields. It returns only `PreviewConsistent=true`; SCM state, identity, install, register, start, and admission authority are all false.
- Unit tests cover both inert roles, order independence, 19 denial variants, no OS-specific calls. Existing three-platform Go race CI executes these tests. No workflow, Cargo, service account, registry, Windows host, or runner changes.

Official Windows references:
- https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfigw
- https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info
- https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights

## Explicitly not verified

No SCM enumeration/namespace absence (including case-insensitive collisions), service SID/account resolution, binary provenance, path ACL and reparse point review, writable parent or registry security descriptor, pending-delete state, service dependencies, configured failure actions, effective privileges, restart/boot behavior, installer idempotence, persistent journal, service status, host processes or real Runner job. These require separate operator-authorized real-host verification before deployment. The preview omits account/executable intentionally: never silently fill defaults (notably LocalSystem).

Next: M06-07B synthetic Windows identity/SID and SCM vacancy consistency; then separate protected executable/state path and installation transaction review. No permission to install, register, start, merge, release or dispatch.

**P00 NO-GO. Draft PR #1 remains unmerged. Strict RustSec acceptance blocker remains.**

New CI run pending; the tests and native compilation are *not accepted* until the hosted run confirms them.
