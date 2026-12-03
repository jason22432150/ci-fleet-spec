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


## Intel runtime probe stopped before publication (2026-12-03)
Run 47041445525 at 46296a635588d43301d3e20b08cb463d7f5c4719: macOS 15 ARM64 144030497917, Ubuntu 144030497680, Windows 144030498103 success, host guard/hosted fixture and module verification observed in raw logs. Operator reported clean native Go1.27.4 darwin/amd64 CGO=1 build and separately approved diagnostics-v2 installation, matching binary SHA256 41fde333bc326aa8871a6ec29ef88edb702f96f1ef56b8136705784c86ac241d. Actual probe exit1 at fixture_acl, archive verified, manifest 11547, Listener SHA pin matched, private_runtime_verified=true; fixture_acl/effective_access/version/post_version/UID-after all false, live false. Read-only follow-up: root-owned base/namespace 0755, evidence/stage/root 0700, three empty cifleet:staff 0600 config placeholders, work/diag 0700, sampled payload sealed; no publication slot or named ACL on inspected entries. UID502/GID20 matched eight processes at follow-up. This is not proof of the earlier failure cause; pre-reservation tree/ACL scan and guard remain candidates. Retain fixture and installed diagnostic; no rerun, ACL repair, termination, cleanup or gate relaxation. New fixed ACL failure phases and guard reason fields distinguish pre-reservation/ACL/identity/UID refusal without raw subprocess output. Hosted synthetic denied-guard test verifies no reservation/ACL change before normal positive path; CI pending. No new install or actual Runner execution. NO-GO.


## Separate retained fixture review (diagnostics-v3)
CI #116 at 3cea837ec1d609925ab8eaae407f7a8cdfe8004a verified guard denial before any ACL/reservation change. New command cmd/p00-runtime-review is a separately approved, root-only, no-argument, read-only diagnostic installed at /Library/Application Support/CI-Fleet/p00/diagnostics-v3/p00-runtime-review. It consumes only the pinned official archive from stdin, checks the existing runtime-probe-v1 fixture without recreating it, reports independent UID counts and reservation/namespace absence plus exact shared private preflight. A complete review is not a launch permit or proof of the original failure. Do not use diagnostics-v2 or overwrite the old supervisor. Preserve all prior fixtures and tools. Build a fixed green commit separately, inspect native build metadata and SHA256, then obtain new explicit approval before a fresh diagnostics-v3 installation; do not delete or repair existing directories to satisfy guards. New CI pending. No actual host operation yet.
