# P00 Native execution boundary — decision required before live launch

Status: NO-GO. This record does not authorize a job, host changes, permission expansion, cleanup or a change of product trust model.

## Verified facts
- Original PRD R08 and SECURITY specify Native only for explicitly trusted private repositories; Native is not VM isolation.
- Hosted synthetic fixtures demonstrate root-owned pinned payload, scoped ACL, one-shot config deletion, private evidence and one publication reservation. The protected launch wire is now canonical; the installed-root Start gate and both old mutable-tree launch adapters are closed.
- Earlier synthetic group/UID tests demonstrate that direct child exit and absence of the original process group are insufficient. UID snapshots are diagnostics; a zero snapshot is not a fence.
- Earlier update-boundary tests show root payload replacement denied but _work staging and inert script execution allowed. DisableUpdate and direct Listener invocation do not prove that refresh code or arbitrary job processes are contained.
- Actual Intel host has the previously verified mutable package and old installed supervisor, not the new runtime. Strict empty-ACL ancestor policy may reject ordinary macOS ACLs; do not remove system ACLs to obtain a passing result.

## Two paths, neither pre-approved

| Option | Scope | Consequence |
|---|---|---|
| A: Explicitly trusted Native, one controlled P00 job | Keep existing product R08; require an explicit acceptance of residual same-UID/process/update risks, review exact sandbox workflow and dependency/commit, and use an independently verified protected candidate. | No untrusted workloads, no automatic release, no automatic retry or deletion. Any unknown state quarantined. Reuse requires a separately reviewed recovery and containment policy. This would be a narrow revision of the current P00 live gate, not a claim of containment. |
| B: Disposable isolated execution environment | Preserve a strict independent containment requirement, use a dedicated VM/provider whose lifecycle and destruction can be verified from outside the guest. | Additional supported-host, guest OS, license, SDK, network, resource and recovery validation; cannot assume current Intel or Apple Silicon VM compatibility. Native remains diagnostic/offline until independent containment is established. |

Recommendation for discussion: retain the original personal/trusted-private Native positioning, but do not silently relax the current P00 NO-GO. A requires an explicit decision from the operator before any live implementation is enabled; B is appropriate where isolation from untrusted code is required. Public repository local execution remains disabled under either path pending its own review.

## Independent work before that decision
1. Read-only fixed host diagnostic: inspect runtime/evidence ancestor policy, installed executable ACL, empty runtime namespace, absence of publication fence, dedicated account and aggregate UID snapshot. No actual host changes or launch; failure may mean absent or unverified, not permission to repair.
2. Review exact new supervisor build and checksum. Operator must approve any install/update and directory provisioning separately. No replacing old binary/evidence automatically.
3. On an approved disposable Intel fixture, verify official pinned package and effective ACL with actual dedicated identity, and credential-free Listener --version. No JIT or sandbox mutation; use a separate test scope, never consume live publication slot.
4. Resolve A/B and record explicit acceptance before opening the live gate. Actual service JIT schema, update/refresh, exact approval source, sandbox-only Actions Write/dispatch, terminal evidence and cleanup remain independent gates. Never interpret a diagnostic result as consent or as proof of complete isolation.


The fixed standalone diagnostic is now implemented separately from the supervisor; see [diagnostic installation review](09-P00-DIAGNOSTIC-INSTALL.md). CI and operator approval are still required. No live boundary decision has been made.


## CI #119 verified; operator-approved diagnostic-only same-UID policy (2026-12-03)
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47081346638 at 58ec1dc0f6e3e159517ad88693eedfe43d1ff7a7: Windows 144165812283, Ubuntu 144165812746, macOS 15 ARM64 144165813113 success. Raw logs confirm fixed probe scope/host/argument guards and hosted private preflight/publication guard denial; no Go FAIL/SKIP, all modules verified. Operator reported console UID501, cifleet UID502/GID20, zero who login sessions, user/502 reachable, gui/502 unavailable or unverified, nine matching processes (previous eight plus contactsd PID8849); seven executable paths classified system-path and distnoted/cfprefsd unverified-path. Not independent executable authentication, containment or proof of earlier failure. User explicitly chose A for the isolated credential-free Runtime Version Probe only and accepted same-UID interference residual risk; explicitly prohibited live Job. This is NOT consent to live Native boundary revision, production publication, JIT, account/service changes, cleanup or replacement. New fixed diagnostics-v4/p00-runtime-probe-v2 requires exact local --accept-same-uid-diagnostic-risk argument; separately approved install and fresh fixture execution still required. Only v2 after opt-in accepts valid nonzero numeric observations; failed/invalid snapshots, identity, production absence, retained v1 boundary, exclusive fresh scope, pinned tree, ACL and existing checks remain fail-closed. No process-name allowlist, no process signals beyond existing bounded own-child behavior, no reuse or release. Before/last guard/after numeric observations and sticky nonzero flag report actual counts; uid_snapshot_zero_after derived from the actual final snapshot, containment_verified=false and live_launch_enabled=false. Strict v1 and production PublishNativeRuntimeCandidate zero gate unchanged; no live CLI or Job launch changes. Added policy, consent, before/after and command guard regression tests. New CI pending; no local Go tests or Intel execution claimed. If diagnostic succeeds it does not authorize launch/cleanup, nor prove that the same UID cannot interfere with writable fixture files/processes. Retain all fixtures/tools. NO-GO.
