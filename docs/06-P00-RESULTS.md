# P00 evidence register — incomplete

Scope: credential-free models and hosted checks first; real GitHub App and Native Runner validation remain mandatory before P00 acceptance.

## Documentation findings
- Official actions/scaleset v0.5.0 is the selected Public Preview baseline. Its tagged go.mod requires Go 1.27.3; use the pinned SDK in a separate P00 module. Source: https://github.com/actions/scaleset/tree/v0.5.0
- The SDK exposes repository scope, GitHub App authentication, JIT and scale-set listing. Listener uses the latest TotalAssignedJobs, reports max capacity, and requires explicit acquisition of JobAvailable messages. Initial session statistics and nil polling messages must be handled. These are documented contracts, not live API results.
- Runscaler current README identifies SUL 1.0; use architectural concepts only, no copied code. Source: https://github.com/ysya/runscaler
- This development repository is public; no Native or self-hosted jobs may run here.

## Evidence matrix
| Check | Evidence | Status |
|---|---|---|
| SDK compile, auth input rejection, capacity validation | Linux job 142275668522 | passed (hosted/offline) |
| Static route and deny-by-default policy | all three hosted jobs | passed (offline) |
| Snapshot scaling and unknown/busy reservation | all three hosted jobs | passed (offline) |
| Hosted platform identity | three hosted platform artifacts | passed (hosted only) |
| Real repo scope, App installation, session/acquisition, JIT, maxCapacity | private sandbox | not tested |
| Native macOS ARM64 / Linux x64 / Windows x64, isolation, cancellation | actual hosts | not tested |
| Variables, matrix/needs migration, rollback, live job evidence | private sandbox | not tested |
| Real restart, idempotent leases and ownership cleanup | actual hosts | not tested |

The models are not a production scheduler or a workflow parser. Candidate idle counts are not permission to delete runners. No actual provisioning, token handling, or workflow mutation exists yet.

## Private smoke preparation
The inactive template at poc/private-hybrid.yml.example is for an explicitly authorized private repository only. Do not run it until a dedicated runner account, scoped GitHub App, approved repository and verified runner binaries are configured. It deliberately has no hosted fallback for the local job, no secrets, no deployment and no checkout of arbitrary repository code. Confirm GitHub runner registration and job logs match the expected local machine; the artifact alone does not establish provenance.

## Decision
GO for credential-free experimentation; NO-GO for real Native execution and P00 acceptance until actual evidence is captured. No change to existing repositories and no billing settings change. Next: capture and commit resolved SDK go.mod/go.sum; verify readonly builds, scoped preflight tests, then authorized private sandbox and physical hosts.

## CI #1 — verified
Commit: 6233016b98e37ce07f948dbb9eb412672467bd30
Run: https://github.com/jason22432150/ci-fleet-spec/actions/runs/46539936815
Conclusion: success. All three jobs succeeded, including architecture assertions, race-enabled policy tests, go vet and artifact upload. Linux additionally passed TestSDKContracts; other platforms skipped that SDK step.
| Job | ID | Artifact ID |
|---|---|---|
| macos-15 / arm64 | 142275668470 | 15436730680 |
| ubuntu-latest / amd64 | 142275668522 | 15435542800 |
| windows-latest / amd64 | 142275667989 | 15436136589 |

Evidence is GitHub job/step metadata and Linux job logs; artifact contents were not independently downloaded. SDK dependency downloads included actions/scaleset v0.5.0, google/uuid v1.6.0, golang-jwt/jwt/v5 v5.3.1. The first run used -mod=mod; no committed checksum lock yet. The next run emits the generated module files and verifies the module cache, so they can be committed and readonly CI enabled. No live Scale Set calls were performed.

## Scoped sandbox preflight (mock tests passed)
The read-only command checks an installation token's repository list and the specified repository metadata; it denies public, internal, fork, archived, disabled, mismatched or multi-repository scope. This is a conservative P00 gate, not proof of runner API permissions or protection against future repository setting changes. It does not create a repository, App, runner, scale set, workflow or variable. Do not reuse this check as the sole production authorization boundary. Credentials remain local; no token or response body is printed. See poc/SANDBOX.md.

## CI #2 — verified
Commit 11eabd0fdb5b19ba8ac71f60fe4aea37865f5387; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46540928792. All three hosted jobs succeeded (Windows 142279075844, Linux 142279076266, macOS 142279076440). Linux logs confirm sandbox mock tests and module verification passed. Resolved go.mod and go.sum extracted from the Linux log and committed; readonly verification on all three platforms pending. No live API or Native execution yet.

## Offline listener flow extension (CI passed)
Additional scripted SDK listener tests exercise initial statistics, nil long-poll responses, stable repeated demand snapshots, zero demand, message cursor advancement, maxCapacity propagation and acknowledgement only after successful processing. The callback is a test double, not a production scaler; real acquisition, JIT, persistence and server redelivery remain untested. No credentials or private repositories are used.

## CI #3 and #4 — verified
- #3: https://github.com/jason22432150/ci-fleet-spec/actions/runs/46541218807 (31374ed250fb6753391b5b929fe418c5ad67e70e), jobs Windows 142280089031, Linux 142280089237, macOS 142280089307.
- #4: https://github.com/jason22432150/ci-fleet-spec/actions/runs/46541437219 (18c0fed32defd1693a17d5748a38ec1fa11df3d1), jobs Linux 142280865413, Windows 142280865715, macOS 142280865761.
All six jobs and their SDK readonly, offline policy, architecture and static check steps succeeded. Evidence here is GitHub run/job/step metadata; not a live runner test.

## Acquisition and JIT adapter proofs (CI passed)
The scoped acquisition helper filters mock manual dispatch messages by owner/repository and request ID, deduplicates within the batch, limits the batch to a caller-supplied free budget, handles partial results, and stops with sanitized errors on ambiguity. The JIT proof validates a response against the intended name/set, consumes the opaque secret once and blocks concurrent/repeated issuance per attempt. Both are offline only; no live SDK calls are wired. Cross-message and restart idempotency, remote reconciliation, durable reservations and SDK-internal retries remain unverified. Manual dispatch event filtering alone is not a trust boundary. No claim of memory zeroization or actual runner launch.

Next: run race-enabled SDK tests, prepare explicit scoped live API smoke and native runner cleanup; do not create a private sandbox or run any write API before authorization.

## CI #5 — verified
Commit 97049327352b32a27d4e6f81e2ee40f33f69e3b2; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46549917689. Linux 142310259724, macOS 142310259743, Windows 142310261055: all jobs succeeded. Actual logs on each platform show PASS for TestAcquireAvailable, TestJITSingleAttempt, TestJITInvalidAndAmbiguousResponses and TestJITConsumerFailure, plus all modules verified. SDK tests ran with -mod=readonly -race. This is offline evidence only.

## Read-only permissions and cleanup review (CI passed)
Optional sandbox diagnostics probe read-only runner, variables and PR endpoints after private installation scope checks. No response content is printed; success establishes endpoint readability only. Cleanup model rejects unknown, stale, busy, online, mismatched and nonterminal resources; an offline candidate is only for review, not deletion. Durable ownership, process fencing, atomic operations and real GitHub/host reconciliation remain unimplemented. No real credentials, repositories, runner registration or deletion used. Next: verify CI, then prepare the minimal scoped live SDK smoke and operator checklist.

## CI #6 — verified
Commit e7f0498162b9e44652ab261cb544df2dbbe71cc1; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46552350665. macOS 142318665116, Linux 142318665326, Windows 142318665458 all concluded success. Evidence checked this round: GitHub run/job metadata. Prior report recorded permission and cleanup test success; no live API calls or actual deletion.

## Scoped SDK list smoke (offline CI passed)
Added poc/sdk/cmd/p00-sdk-smoke. Reuses the exact installation token verified by CheckSandbox and a restricted HTTP transport. The pinned SDK's list call performs two authentication POSTs, requiring explicit opt-in; no resource mutation methods are allowed. The PAT-named constructor passes the token unchanged as Bearer in v0.5.0; actual installation-token compatibility, repository runner group ID and service host remain unverified. This is a diagnostic, not full App authentication automation. Offline transport tests do not prove live authorization. Source: https://github.com/actions/scaleset/blob/v0.5.0/client.go. Next: verify CI, then request authorization for private sandbox and operator live validation as needed.

## CI #7 — verified
Commit 13bad39e56e373f34eda16fd5850d23f78f1723d; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46555626381. macOS ARM64 job 142329821941, Linux amd64 job 142329822293, Windows amd64 job 142329822352 all succeeded. Actual logs on all three show `go test -mod=readonly -race -v ./...`, PASS for TestExchangeTransport and TestSmokeRequiresExplicitExchange, and all modules verified. No live credential exchange, service discovery, or native runner was tested. GO for authorized scope preflight; live SDK compatibility and P00 acceptance remain unverified. Operator must designate a dedicated private repository and configure local credentials before live tests.

## CI #8 and sandbox creation
Commit 4fae8baf53c2b575e4982f6ca7821041f0dd657e; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46556634436; macOS 142333254204, Linux 142333254515, Windows 142333254557 succeeded (job metadata). The operator explicitly authorized and created jason22432150/ci-fleet-sandbox. Verified private, non-fork, not archived/disabled, repository ID 1478892166, main and write permission. Sandbox commit 47690620146a8e277357cf60566626a8f7fecb14 adds inactive fixture, README and ignore file; no workflow activated or dispatched. Development repository is now private per GitHub metadata; it remains hosted-only.
 
## App scope helper (CI pending)
Added a local-only P00 CLI to sign a short-lived App JWT using a local RSA PEM, discover the sandbox installation, require selected-repository mode, request an installation token narrowed to sandbox ID and administration read, verify token permissions and existing repository scope, and output only evidence booleans. Fake key and mock HTTP tests are offline. No actual App creation, credential exchange, runner or JIT operation has occurred. Private key protection and OS account isolation remain operator responsibilities; memory zeroization is not guaranteed. Next: verify CI and configure dedicated GitHub App on the operator's own machine.

## CI #9 — verified (2026-12-01)
Commit 7903d56174c73edf23bfab0ff835640bd6f07317; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46589754606. Actual logs on Windows amd64 142444397459, Linux amd64 142444397466 and macOS arm64 142444397789 show PASS for TestAppJWTSignature and TestAppScopeExchange (scoped, all_repos, overprivileged), with go test -v -race ./..., go vet ./..., pinned SDK readonly race tests and module verification successful. This establishes offline signature and mock exchange behavior only. No real App installation, JWT acceptance by GitHub, installation token exchange, Scale Set or native runner execution has been verified. GO for operator local read-only scope preflight; P00 remains incomplete. No sandbox workflow activation or dispatch.

## Operator live App preflight — passed (operator-reported, 2026-12-01)
Operator ran the local p00-app-scope CLI using the dedicated App ID 6003992 and locally held PEM. Returned {"single_repository":true,"private_non_fork":true,"metadata_matches":true}. This is operator-supplied live evidence of JWT acceptance, token exchange, selected-repository installation mode, restricted token permission and matching sandbox identity, not an independently repeated test. It establishes scope of the issued token, not the complete App installation's repository list. No credentials collected. Real registration token exchange, scale-set list, session, acquisition, JIT and native execution remain unverified.

## SDK local App exchange mode (offline CI passed)
Reuse the local App signing and scope verification helper, request Administration write only for explicit SDK exchange approval, pass scoped token directly in process to the restricted list-only SDK path, no token output. Default runner group ID 1 follows the pinned SDK example (examples/dockerscaleset/main.go); actual repository group and service behavior still need live verification. No actual runners or scale sets created. GitHub documents Administration write for repository registration token: https://docs.github.com/en/rest/actions/self-hosted-runners. Operator must approve the permission change before live execution; no automated workflow dispatch.

## CI #10 — verified
Commit b85680ce8561d0e0573eef8c430f5539cf2a5603; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46594598236. macOS ARM64 142460476356, Windows amd64 142460476774, Linux amd64 142460476794 all succeeded. Actual logs on each platform show go test -v -race ./..., PASS TestAppJWTSignature, TestAppScopeExchange (scoped, all_repos, overprivileged, write_exchange, write_downgraded), TestAppWriteRequiresApproval, SDK go test -mod=readonly -race -v ./..., PASS TestExchangeTransport and TestSmokeRequiresExplicitExchange, and all modules verified. Static checks succeeded. GO for operator-approved local SDK list smoke only. The repository registration-token endpoint requires Administration write and accepts GitHub App installation tokens (official REST docs). Default runner group ID 1 follows the pinned SDK example; live service endpoint, token exchange, group compatibility and SDK list remain unverified. No resource writes, Runner starts, Sandbox workflow activation or dispatch performed. P00 remains incomplete.

## Operator SDK attempt — blocked at installation token exchange
Operator reported local CLI reached "installation token exchange rejected", before any SDK registration token or Scale Set call. Existing live read-only evidence remains valid. Actual HTTP status was not recorded; missing approval of Administration write is a hypothesis, not confirmed. Added installed-permission precheck and numeric HTTP-only rejection diagnostics with mock tests (CI pending). No permission expansion or remote mutations performed by the agent.

## CI #11 — verified
Commit 09fa804255eaf9c5d2fd44ae6555dcb54aadbc01; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46595399280. Linux 142463132546, macOS 142463132882, Windows 142463132962 all succeeded. All three logs show PASS for TestAppScopeExchange/write_not_approved, TestAppScopeExchange/write_unknown and TestAppExchangeRejectionStatus, plus module verification. Operator repeated the old generic error without an HTTP status, suggesting local checkout predates the diagnostic patch; exact live failure remains unknown. Update checkout and verify diagnostic source before retrying. No sandbox changes or live resource creation.

## Operator live SDK list — passed (operator-reported)
After resolving installation Administration write approval, operator ran p00-sdk-smoke with dedicated App 6003992, group 1 and local PEM. Output: {"scope":{"single_repository":true,"private_non_fork":true,"metadata_matches":true},"scale_set_list_read":true}. This is actual operator-reported evidence of scoped installation-token acceptance, SDK credential exchange and list success for the designated repo/group. No resource creation, session, JIT or native execution established.

## Empty scale-set lifecycle probe (CI pending)
Opt-in local mode prepares a unique random name, refuses collisions, rechecks private repo scope, allows one create, checks returned identity and fresh zero statistics, allows one delete of that ID only and verifies absence. No workflow, runner, session or job launch. Ambiguous create/delete, missing stats, mismatch or interruption require manual review; no blind cleanup or retry. A local operator must approve creation/deletion before running. This is a single-operator diagnostic for the inactive sandbox, not race-proof production cleanup, not durable restart recovery. SDK v0.5.0 source: https://github.com/actions/scaleset/blob/v0.5.0/client.go.

## CI #12 — verified (2026-12-01)
Commit 9f19d6bc5d91c9fa115922ffd286d183ffc2cf66; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46598797785. Windows 142474514560, macOS 142474514988, Linux 142474515020 all succeeded. Actual logs on each show PASS TestEmptyLifecycle (success, collision, busy, unknown, ambiguous_create, ambiguous_delete), TestLifecycleTransport and module verification. Source review confirms explicit opt-in, scoped App token, unique name, one create, identity and zero-statistics check before deletion, one delete and absence check; session/JIT endpoints denied. This is not atomic cleanup or durable recovery. Sandbox workflow-list endpoint was unavailable through the connector; operator must confirm inactive sandbox and exclusive access before approving and executing. Conditional GO for local empty-set lifecycle only; no live mutations or dispatch performed.

## Operator lifecycle attempt — stopped before verified creation
Operator reported planned name ci-fleet-p00-empty-cab3917b6c29694f9f944306 and generic create-result failure. Source review found a concrete incompatibility: pinned SDK v0.5.0 client.go actionsServiceAdminToken.requestURL always adds api-version=6.0-preview, while lifecycle transport rejected any query for create/get/delete. The prior mock test used unrealistic URLs without query. This explains the expected local transport denial, but remote absence is not independently verified. Fixed allowlist to require exactly the pinned API version (no extra or duplicate parameters), updated tests and added exact-name inspection using only the existing scoped list path. Do not repeat creation until inspection reports absence; if found retain for review. No resource deletion or workflow dispatch performed.

## CI #13 — verified (2026-12-01)
Commit 5cc9a2ffb933aac7269e54ba00c8b71d0e56f10d; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46600211503. macOS ARM64 job 142479274375, Windows amd64 142479274641, Linux amd64 142479274745 all succeeded. Actual logs on all three show PASS TestLifecycleTransport, TestInspectListed (absent, other, found, unknown_statistics, duplicate), TestEmptyLifecycle (six cases), TestExchangeTransport, TestSmokeRequiresExplicitExchange, SDK contracts, simulated JIT/listener, App scope, routing, reconcile, cleanup review and module verification. GO for operator local exact-name list inspection only. No live create/delete, session, JIT or runner operation verified by this CI. Prior ambiguous set absence remains unverified; do not retry lifecycle or delete before reviewing inspection evidence.

## Operator live empty Scale Set lifecycle — passed (operator-reported, 2026-12-01)
Operator reported name ci-fleet-p00-empty-6f82fadbe02b299f1c01cfca, ID 1, created=true, empty_verified=true, deleted=true, absent_after_delete=true. This demonstrates actual create, fresh zero SDK statistics, delete and list absence for that set only. The earlier ambiguous name ci-fleet-p00-empty-cab3917b6c29694f9f944306 still lacks a reported exact-name inspection; do not infer its absence from the successful new test. CI #13 success confirmed. No session or runner execution yet.

## Empty session lifecycle probe (CI pending)
New explicit flag uses a new empty set, first requires absence of the prior ambiguous name, verifies session identity and zero statistics, closes one exact session, rechecks scope and empty state, deletes the new set and verifies absence. No message polling, acquisition, JIT, runner or workflow dispatch. Any failed or ambiguous step retains the set for manual review; no automatic deletion on uncertain session close. Not durable or atomic recovery. SDK source: https://github.com/actions/scaleset/blob/v0.5.0/session_client.go.

## CI #14 — verified (2026-12-01)
Commit 382cff0acf9cd7406f3b7d76a79f25f4ae1bf7f5; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46606280995. macOS ARM64 job 142499766521, Linux amd64 142499766776, Windows amd64 142499767126 all succeeded. Actual logs on each show PASS TestEmptySession (success, identity, busy, unknown, close_ambiguous), TestSessionHookFailureRetainsSet, TestSessionTransport and all modules verified. Conditional GO for operator local empty session lifecycle only, with exclusive inactive sandbox and explicit approval of new set/session creation and cleanup. Prior ambiguous name absence must be checked by the probe before any creation. No live session, polling, acquisition, JIT, runner or workflow dispatch verified by this CI. No sandbox mutation performed during review.

## Operator live empty session lifecycle — passed (operator-reported, 2026-12-01)
Name ci-fleet-p00-empty-8143c714cd9e012da47cdb9a, ID 2. All four lifecycle flags and prior_absent, session_created, session_empty, session_closed true. The earlier ambiguous name was absent in the scoped group-1 list. Actual session create/close and new empty-set cleanup are evidenced by operator output, not independently repeated. No queue polling, acquisition, JIT or native runner yet.

## Zero-capacity poll probe (CI pending)
Opt-in mode requires empty sandbox set list, uses the verified empty session lifecycle, permits only one GET to the exact HTTPS Actions queue URL returned by the matching session with the matching bearer and capacity header 0, cursor 0. SDK v0.5.0 GetMessage returns nil on HTTP 202 or parsed message on 200; accept only nil or zero statistics with no recognized job events. No acknowledgment, acquisition, refresh, JIT, runner or workflow dispatch. Four-minute overall context allows pinned two-minute poll budget; failure or unexpected response retains the set/session for review, never blindly retries or deletes. Queue host suffix deliberately restricted; actual queue hostname and behavior need live verification. Decoded statistics are not atomic or proof of complete payload. Source https://github.com/actions/scaleset/blob/v0.5.0/session_client.go and http_client.go.

## CI #15 — verified (2026-12-01)
Commit d9a2667d450f4062f0a3bdd0a819a674880bfc17; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46608065326. Windows amd64 job 142505837266, Linux amd64 142505837706, macOS ARM64 142505837817 all succeeded. Actual logs on each show PASS TestZeroPoll (no_message, zero, unknown, busy, job_event, failure), TestZeroPollTransport, TestPollURLRejected, TestPollFailureRetainsSession, TestEmptySession, TestLifecycleTransport, TestExchangeTransport, TestAppScopeExchange and module verification. Conditional GO for one local zero-capacity poll in the exclusive inactive sandbox with explicit operator approval. Live queue URL compatibility, response semantics, and cleanup remain unverified. No actual job acquisition, acknowledgment, JIT, runner or workflow dispatch. If polling fails, preserve the resource name/ID and stop, not blindly retry.

## Operator live zero-capacity poll — passed (operator-reported, 2026-12-01)
Name ci-fleet-p00-empty-4114feb8aebeae534a296ec4, ID 3. All ten booleans true, poll_outcome=no_message. This is live evidence of a single empty poll using cursor/capacity zero, SDK no-message response, session close and set absence. No work acquisition, message acknowledgment, native runner or reconnect tested.

## Unstarted JIT lifecycle probe (CI pending)
Chosen prerequisite before job acquisition to avoid stranding a job without a validated runner path. Explicit opt-in requires empty sandbox set list, creates one unique empty set, checks runner name absent, requests one JIT config, discards opaque credential in memory without launching or printing it, verifies matching runner ID/name/set via SDK, rechecks scope and no jobs, requires repository REST GET to report exact ID/name offline and explicit busy=false before SDK removal of the owned ID. Verify runner name absent, then recheck empty set and remove it. Any ambiguous step retains resources; REST visibility/ID compatibility for scale-set runners not yet established. No session, job, workflow, or local runner process. Not production recovery. SDK source https://github.com/actions/scaleset/blob/v0.5.0/client.go ; REST https://docs.github.com/en/rest/actions/self-hosted-runners.

## CI #16 — verified (2026-12-01)
Commit 54adfc684ad68da803c9f5b4724bd23fe3a25cbb; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46609359804. Windows amd64 job 142510289030, macOS ARM64 142510289613, Linux amd64 142510289643 all succeeded. Actual logs on each show PASS TestUnstartedJIT (success, collision, generate_ambiguous, identity_mismatch, online, busy, unknown_busy, remove_ambiguous), TestJITTransport, TestJITSetStats, TestZeroPoll, TestEmptySession, TestLifecycleTransport, TestExchangeTransport, TestAppScopeExchange and module verification. Conditional GO for operator-approved unstarted JIT lifecycle in the exclusive inactive sandbox. No live JIT generation/removal, REST runner visibility or native process execution verified by this CI. REST 404 or uncertain identity/state requires retaining resources and stopping; never infer absence or blindly retry. No workflow dispatch or job acquisition.

## Operator live unstarted JIT lifecycle — passed (operator-reported, 2026-12-01)
Set ci-fleet-p00-empty-ad7de5f7f911780388802d84 ID 4; runner fleet-p00-jit-ad7de5f7f911780388802d84 ID 2. All four lifecycle flags and jit_generated, runner_identity_verified, offline_nonbusy_verified, runner_removed, runner_absent true. This is actual operator evidence of JIT generation, SDK identity matching, repository REST offline/nonbusy compatibility for this runner, SDK remove, runner-name absence and set cleanup. The credential was discarded and no process started; no acquisition, ack or real job result verified.

## Native package preflight (CI pending)
Pinned official runner v2.338.2 asset SHA-256 and sizes from official release API and notes, macOS ARM64/x64, Linux x64, Windows x64. Added credential-free local package metadata and archive verification with tests. No download, extraction, execution, installation or remote mutation. macOS x64 is optional diagnostic, not equivalent to the ARM64 gate. See poc/native/README.md for the dedicated account and JIT handoff gate. Actual archive, native runner startup and ACL/secret isolation remain unverified. Chosen next step before claiming acquisition because an acquired job must have a working native path.

## CI #17 — verified (2026-12-01)
Commit 20742762c7ab60b1786e9fb8b6c1105446bc5526; run https://github.com/jason22432150/ci-fleet-spec/actions/runs/46610456798. Linux amd64 job 142514057392, Windows amd64 142514057857, macOS ARM64 142514057900 all succeeded. Actual logs on each show PASS TestPinnedRunnerPackage, TestRunnerArchiveBytes (valid, corrupt, short, oversize), TestRunnerArchiveFile, TestZeroPoll, TestEmptySession, TestUnstartedJIT and module verification. Conditional GO for credential-free platform identification and local official archive verification. No official archive was actually downloaded or executed by these tests; the fixture bytes are synthetic. Symlink test is conditional on the OS permitting creation. No Native startup, account/ACL isolation, acquisition or workflow dispatch verified. The operator's current host architecture must be checked; x64 macOS cannot satisfy ARM64 acceptance.

## Operator macOS x64 platform identification — passed (operator-reported, 2026-12-01)
Operator reported uname -m=x86_64, hw.optional.arm64 and sysctl.proc_translated unavailable, Go darwin/amd64. The local CLI selected actions-runner-osx-x64-2.338.2.tar.gz, size 132966038, SHA-256 109fff505a34014a7e8d1acb850c33d404811102f572b8fb9788e2fff013cc49, matching the pinned manifest. archive_verified=false and native_execution_verified=false are expected for describe mode. Continue x64 diagnostic on the available host before ARM64 acceptance; no claim of physical CPU identity beyond reported environment, no substitution for ARM64 gate. Next local download to a new private directory and verify actual archive bytes; no extraction, execution, account creation, credential use or remote resource mutation.

## Operator macOS x64 official archive verification — passed (operator-reported, 2026-12-01)
The operator reported archive_verified=true and native_execution_verified=false for the pinned v2.338.2 macOS x64 archive, size 132966038, SHA-256 109fff505a34014a7e8d1acb850c33d404811102f572b8fb9788e2fff013cc49. This is actual local archive integrity evidence, not an independently repeated test. Operator explicitly requests notification when ARM hardware is necessary. Continue x64 first; ARM64 native acceptance remains required later. Next gate: separate non-admin standard OS account, real access-denial checks on the management PEM and other sensitive paths, verified archive staged privately, credential-free runner version smoke. No live runner registration, JIT handoff, job, or workflow enabled. Do not modify sudoers or expose the PEM to the runner account.

## Operator macOS x64 dedicated account — passed (operator-reported, 2026-12-01)
Operator reports cifleet UID 502, staff primary group, no admin membership, sudo -u cifleet id returns same UID/groups, home /Users/cifleet owned by cifleet with drwxr-x---+ (ACL present, not yet inspected). This proves separate account identity, not actual management data denial, sudo policy, ACL isolation, or job execution. Next: check the existing management PEM's readability and SSH/keychain directory read/search permissions using the actual cifleet identity, review sudo privileges, stop on access or uncertainty. Absent paths must be identified as absent, not proven protected. If checks pass, copy only the official archive to a unique private Runner-owned directory, verify the staged digest, extract as cifleet, run bin/Runner.Listener --version with a minimal environment and no JIT or management credential. Pinned upstream Runner.cs version branch returns before job listening (https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Runner.cs). Version smoke is not online or job execution evidence. No sandbox workflow mutation or runner registration performed. ARM64 gate deferred until required.

## Operator macOS x64 account access checks — passed for tested paths (operator-reported, 2026-12-01)
Under cifleet UID 502, the reported test -r of the existing management PEM returned false, read/search tests of the management SSH and Keychains paths returned false, and sudo -l -U cifleet reported no allowed commands. The directory existence checks were not included in that output; absent directories are not evidence of isolation. These are limited path/identity and sudo-policy checks, not a full S04 or IPC/keychain/ACL security audit. No secrets were supplied. Proceed with credential-free binary version smoke only: use the already downloaded pinned archive, reverify it, stream only archive bytes as the cifleet identity into a new private directory, verify staged length and SHA-256, extract as cifleet, execute bin/Runner.Listener --version in a clean environment. Do not use a root extraction, JIT, registration, workflow dispatch, or sudoers change. Native online/start-stop and S04 remain unverified. Continue x64 before ARM64 hardware gate.
