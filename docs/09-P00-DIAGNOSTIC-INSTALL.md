# P00 separate read-only runtime diagnostic v1

Status: implementation pending CI; operator approval required before installing or running with root. This is not a Supervisor upgrade or a live job test.

## Scope

- New standalone command: cmd/p00-runtime-inspect, no arguments; no credential inputs, Runner launch, ACL grants, signals, directory creation, GitHub requests or cleanup.
- Fixed install path: /Library/Application Support/CI-Fleet/p00/diagnostics-v1/p00-runtime-inspect (new directory root:wheel 0700, regular single-link binary root:wheel 0700).
- Existing p00-job-supervisor, evidence, runner-owned stage, official archive and publication reservation remain unchanged. The existing launch/approval trust check still accepts only the original Supervisor path.
- Strict ancestor empty-ACL policy on diagnostic installation. If it rejects ordinary macOS ancestors, stop and review the policy; never remove existing ACLs to force success. This restriction can prevent obtaining the diagnostic JSON on some hosts.
- Native Intel build with trusted local Go, CGO enabled for macOS directory-service user lookup. CI on ARM64 validates code/guards, not actual Intel runtime. No cross-compiled binary is asserted to have working directory-service lookup.

## Operator sequence (not authorized or executed)

1. Verify the exact green commit and local clean source; build only the diagnostic in a fresh private build directory as the normal account, without invoking sudo. Use native Intel Go with CGO_ENABLED=1, -trimpath, -mod=readonly; inspect go version -m and compute SHA-256. Do not build or replace the supervisor. Stop if toolchain/platform does not match.
2. Separately obtain operator approval to install the diagnostic. Verify the new destination does not exist, ancestor ownership and ACL, and source digest. Reserve a fresh root:wheel 0700 directory exclusively, install the checked executable without replacing an existing file, then verify root metadata and SHA-256. No sudoers, service, account, or original Supervisor changes. If any step fails, retain partial state for review; no automatic deletion.
3. Execute only the fixed diagnostic as root with a minimal environment and no args. Return only its nonsecret JSON and exit status, or fixed error. No runtime directory provisioning, real publication or job.
4. Review runtime_exists, ancestor policies, supervisor_acl_verified, runtime_empty_verified, publication_slot_absent_verified, runner_identity_verified and uid_snapshot. False or missing is unverified; a zero count is not a containment proof. live_launch_enabled must be false.
5. Decide the next isolated credential-free package/version test separately. Do not use this inspection as proof of executable integrity, actual effective Runner access, service JIT schema, or process containment. NO-GO unchanged.


## Actual result — 2026-12-03
Operator reported green commit 925ca5846bf98255684e36d5bbcb8eda83c3efa3 (run 47031469829), native Go1.27.4 x64 CGO=1 clean revision, source and installed SHA256 e53940c6ef42131da2947ce621c6aa0672a34bb030977baeefcdeb4b12a223af. Explicit local approval completed separate root-only install; all existing ancestor checks passed, diagnostic exit0, evidence/supervisor ACL and identity verified, publication slot absent, UID counts zero, runtime absent, live false. This is operator-reported evidence, not independent containment verification.

Next separate probe: cmd/p00-runtime-probe, fixed new diagnostics-v2/p00-runtime-probe, root-only; accepts only pinned official archive bytes on stdin, no args/credentials. Creates exclusive separate runtime-probe-v1 with its own runtime/evidence, publishes only fixture ACL and runs fixed nonroot effective-access checks and --version. Retains fixture even on failure; production runtime and publication remain untouched. Requires new explicit approval after CI and native build/digest review; prior approval covers diagnostics-v1 only. No real job. Do not reuse or remove partial fixture.
