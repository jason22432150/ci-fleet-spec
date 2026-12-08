# M02-R2F4H — Remote Witness SQLite CAS core

狀態：本機 SQLite 核心與 sqliteintegration 測試；不是正式 Pi 4B 服務或遠端 API。

## 實作內容
- versioned Witness metadata 與 per-deployment anchor table。
- Witness ID 綁定資料庫，開啟時驗證既有 ID。
- Provision 僅接受 revision 1，重複初始化拒絕；Read 不會自動建立遺失 anchor。
- Stage 驗證 Controller Ed25519 簽章、predecessor、successor revision 與 commitment，使用單一條件式 UPDATE 作為 CAS 線性化點。
- Finalize 只允許精確 Pending predecessor/candidate/operation ID，成功後讀回確認 Stable。
- 並行 Stage 競爭只有一個 CAS 勝出。

## 安全邊界
這是 database/sql SQLite 核心，不是 mTLS server。呼叫端仍須配置獨立 OS 帳號、資料目錄權限、WAL/FULL、備份信任域及服務生命週期。SQLite CAS 無法抵抗 Pi 整機磁碟映像回復。交易提交後 ACK 遺失時，呼叫端必須 Read；不得自動重送或清除 Pending。

## 測試與未完成
sqliteintegration+cgo 測試使用 t.TempDir，涵蓋一次性 Provision、缺失 anchor 拒絕、非 genesis Provision 拒絕、12 個並行 Stage、Pending 重新開啟讀回、Finalize 與重複 Finalize 拒絕。不連接真實 Pi、不接觸正式資料。

mTLS、遠端 RPC、operation receipt 簽章、systemd、Pi 4B 部署、斷電故障注入與 Controller 整合尚未完成。不得宣稱 RemoteWitness 已正式可用。

## R02 — CI coverage correction

CI #240 (2a2761815ac806028bf0037b921a7ce832df0e64) had eight successful jobs and one failed strict RustSec advisory job. The Ubuntu job log showed that the integration command selects ^TestSQLiteIdentity, which did not match the two original TestSQLiteRemoteWitness names. R01 therefore had no actual Witness SQLite integration execution evidence. Rename both tests to TestSQLiteIdentityRemoteWitness*, preserving the existing CI selector and all checks. Add invalid-signature and wrong-operation rejection assertions, and close/reopen the actual SQLite connection pool before reading both Pending and Stable. Reject out-of-range revisions before conversion to signed SQLite INTEGER and invalid zero commitments / zero pending operation IDs on read. Await matching new CI logs; no claim of test success yet. RustSec is unchanged; no waiver.

Remaining storage hardening: durable operation-ID history (last_operation_id alone does not prevent reuse across older completed operations), persistent trusted controller-key binding, explicit schema provisioning versus restart, signed finalize/readback proof, malformed SQLite row and crash/power-loss tests. The current core is not authorized for production or network exposure. A close/reopen fixture is not a process crash or power-loss test.

## R03 — Persistent pinning and replay history

CI #241 at 45653a3a244028cae07c1d79b6abecfe22a73921 verified both Witness SQLite integration tests on Windows (145992702119), Ubuntu (145992702313), and macOS (145992702327). Overall CI failed only at strict RustSec (145992702331), no waiver.

R03 introduces disposable schema version 2 without migration or production data changes. Separate explicit Init (empty database only) from read-only Open (existing schema and exact Witness ID + Controller public key). Open never creates tables or inserts trust metadata. This is a single pinned Controller signing key for the current local fixture, not yet per-deployment mTLS authorization. A caller must not automatically invoke Init after Open fails.

Stage records every accepted operation ID, revision and candidate commitment in the same transaction as the pending CAS; replay/duplicate revision rolls back the CAS. Finalize also requires the exact history row. History is retained, not pruned. No automatic replay success, receipt replay or network retry is implemented. Tests cover reuse of a current and older completed operation ID, fresh successor after rejection, empty-open rejection without schema creation, repeated initialization, key/Witness ID mismatch after reopen, and missing history table rejection. New tests await matching CI.

Remaining: full schema integrity and history consistency validation, secure file open/provisioning on Pi, per-deployment authorization, signed finalize/readback proof, signed receipts, bounded history resource policy, actual crash/power-loss testing, and network/API integration. No new production capability or security waiver.

## R04 — Fail-closed schema and history consistency

CI #242 at bcf4d7439430e48f013058060e3814b84592327b: three Witness integration tests passed on Linux (146020385225), macOS (146020385260), and Windows (146020385285). Overall CI failed solely at strict RustSec (146020385356); no waiver.

R04 retains schema version 2 and binds restart to the exact DDL used at explicit initialization. Open executes SQLite integrity_check, rejects unexpected schema objects/DDL and orphan operation rows, and checks every deployment's history count, revision bounds, nonzero operation IDs/commitments, current tip and pending tip against the anchor. Read and guarded Stage/Finalize use the same consistency predicate; Provision refuses an orphaned history for that deployment. This is structural/logical consistency checking, not cryptographic authentication of a coherent malicious database rewrite. It assumes the caller exclusively controls the separately protected database and schema. The full-history count/check has linear cost in per-deployment history; bounded resource policy and performance validation remain required before production.

New disposable integration tests inject missing old and pending history, wrong current history commitment, wrong last operation, orphan history, and a same-column schema with missing constraints. They assert rejection and no anchor advancement. The schema remains an offline fixture; no production migration, repair, deletion or network exposure. Actual tests await matching CI. Signed finalize proof, per-deployment authorization, receipts, secure file opening and physical Pi power-loss tests remain required.

## R05 — Controller-signed Finalize assertion

CI #243 at 1ee8c3f5948d708713d3a881363bdb0a360c7d2e verified all five Witness integration tests and all history-corruption subtests on Linux (146023483001), macOS (146023482927) and Windows (146023482914); overall CI failed only at strict RustSec (146023482924), no waiver.

R05 removes the unsigned Finalize storage path. A domain-separated Ed25519 assertion binds the exact Witness ID, deployment ID, operation ID, predecessor and candidate revisions/commitments, and manifest readback digests and size. The pinned Controller key must verify both the manifest and the assertion before SQL mutation; the existing guarded CAS remains mandatory. The Controller signing helper verifies supplied readback bytes/state against the manifest, but cannot itself prove filesystem provenance or fsync. Witness verifies an authenticated assertion, not remote attestation of the Controller database. Production capture/readback and independent local authorization gates are still required. No private keys are stored in SQLite.

Tests cover wrong readback bytes/state, missing proof, wrong signing key, modified signature/manifest, wrong Witness/operation, valid finalize and duplicate finalize rejection; existing corruption and contention tests use valid signed assertions so their original CAS checks are retained. Await matching CI. No schema migration or deployment, no mTLS/network exposure. Fresh challenge-bound Witness receipts, per-deployment authorization, resource limits, secure filesystem opening, crash/power-loss testing and integration remain incomplete.

Upstream recheck: the public serde_with master manifest still declares optional chrono_0_4; Tauri dev tauri-utils 2.11.0 still depends on serde_with 3, and the RustSec advisory still lists patched=[] for chrono. No verified upstream removal in these checked sources; keep the existing strict unfiltered lock audit and pinned dependency graph. No waiver requested or applied.

## R06 — Challenge-bound signed Read receipt

CI #244 at c4cfe6c364ca6201452353b5c95110943776bf88: all six Witness integration tests including Finalize assertion and its rejection subtests passed on Linux (146025867990), macOS (146025868002) and Windows (146025868041). Overall CI failed solely at strict RustSec (146025868054); no waiver.

R06 adds an offline signed Read primitive, not a network service. The anchor and relevant operation ID are selected together in one guarded SQLite statement: genesis stable has zero operation ID, later stable returns last completed operation ID, and pending returns pending operation ID. The domain-separated fixed-width Ed25519 receipt binds Witness ID, 256-bit cryptographically random challenge, deployment, state, both anchor revisions/commitments and operation ID. The fixture rejects use of the Controller signing key as the Witness signing key. The Controller-side verifier copies the independently pinned Witness public key and consumes a per-request challenge exactly once, including on verification failure/cancellation; concurrent consumers cannot both succeed. The receipt is a snapshot, not a lease or admission permit. The challenge must be scoped to a live request with a caller-enforced deadline. Neither signing key provisioning nor secure transport is implemented; pending evidence does not authorize use.

Integration tests exercise real SQLite genesis/pending/finalized snapshots, stale and consumed challenges, wrong pinned key, zero challenge, missing anchor, key separation, all signed-field mutations, cancellation and concurrent consumption. New tests await matching CI. No schema migration, network exposure, physical Pi deployment, or production admission. Prepare/Finalize response binding, request authentication, mTLS, per-deployment authorization, protected file/key provisioning, capacity limits, real crash testing and Controller integration remain required. No RustSec changes or exception.

## R07 — Signed Prepare/Finalize request and response binding

CI #245 at 007747c35830be58ab4a7c05a3e7c73c8300a311 verified the SignedRead test and its mutation subtests on macOS (146035000226), Windows (146035000249) and Ubuntu (146035000269). Overall CI failed only at strict RustSec (146035000184), no waiver.

R07 adds an offline transition boundary, not a network endpoint. Each Prepare or Finalize request is signed by the pinned Controller key and binds its distinct kind, Witness ID, deployment, fresh challenge, operation ID, predecessor and candidate commitments/revisions. The manifest is bound by the candidate commitment; Finalize still requires the R05 assertion and guarded CAS. The Witness signs a readback snapshot and a separate domain-separated response containing the digest of the exact signed request. The Controller verifier requires the expected transition state and operation, independent pinned Witness key, original bounded request context and one-shot consumption. Invalid or ambiguous response does not authorize retry. CAS and permanent operation history remain authoritative; a receipt is not an admission permit or a promise of continued availability. The deadline is a local context contract, not authenticated remote time or an enforceable network request expiry. Existing storage methods remain internal building blocks and are not exposed via a network API.

Tests cover tampered signed requests, no deadline, key separation, Prepare/Finalize, missing finalize assertion, repeated writes/receipts, cross-kind receipt, mutated nested/outer receipts and cancelled verification. Await matching CI. mTLS, actual network framing, per-deployment authorization, secure key storage, explicit wire-level request freshness, independent Controller readback, resource bounds and Pi crash tests remain required. No dependencies, schema migration, production exposure or RustSec changes.

## R08 — Per-deployment Controller ACL persistence (schema v3)

R01 implementation adds a fresh-only schema v3 ACL store. Provision creates the deployment anchor and an ACL revision-zero sentinel in the same SQLite transaction. A missing sentinel is a hard failure: Open and authorization never recreate it, and a second Provision cannot repair an existing deployment. There is no schema v2 migration; v2 remains a disposable prior fixture and must not be treated as production data.

Three exact-DDL tables persist per-deployment Controller ID, SHA-256 of the exact TLS leaf certificate DER, independent transaction-signing public key, permission bits, ACTIVE/REVOKED tombstone, ACL revision, and permanent operation history. The pinned metadata key signs canonical domain-separated registration/revocation requests. Requests bind Witness ID, deployment, controller, certificate fingerprint, transaction key, permissions, expected ACL revision and unique operation ID. Register/revoke are committed with revision CAS and append-only operation history in one SQLite transaction. Revocation retains the controller row; re-enrollment under the same Controller ID, certificate or signing key is rejected. The revision-zero sentinel distinguishes never-enrolled from missing/corrupt ACL state.

Open validates exact schema, anchor linkage, ACL revision continuity, operation history, controller-state/history correspondence and nonzero digests. The local signed-file prototype from the previous investigation is disposable only and is not the production persistence design.

Integration tests cover register/revoke/reopen, retained tombstones, independent admin and online keys, invalid signatures, wrong Witness, duplicate/replayed operations, cross-deployment lookup, 8-way ACL revision CAS, missing ACL sentinel and history corruption. New CI awaits exact Commit SHA and platform logs.

Important boundary: R01 persists the authorization records but does not yet bind them to a verified TLS connection or enforce the per-deployment key inside Stage/Finalize. Those operations still use the existing pinned-key fixture path until R02 wires the TLS principal and ACL check into the same SQLite transition transaction. No network listener or production admission is authorized. The exact certificate fingerprint is stored as supplied by the operator-signed registration request; R02 must derive it from the server-side verified TLS peer certificate, never from request payload.

SQLite ACL revision/history is durable within the Pi database but is not a hardware monotonic counter. A complete rollback of the Pi's own storage image can roll back ACL tombstones and history. This is within the explicitly documented RemoteWitness trust boundary; deployment backup/management must remain separately protected. No claim of anti-rollback against Pi root/physical storage rollback.

No new dependencies, production migration, Pi deployment, TLS listener, key provisioning, or RustSec waiver.


## R09 — Verified mTLS principal and transaction-bound ACL (schema v4)

The R02 implementation supersedes the disposable v3 ACL fixture with fresh-only schema v4. Each Controller ACL row now stores the exact operator-approved canonical URI SAN in addition to the exact leaf DER SHA-256, independent transaction public key, permission bits and ACTIVE/REVOKED tombstone. The ACL v2 signed request binds the URI SAN as a length-prefixed canonical field.

The Witness accepts a server-side TLS connection only after a completed, non-resumed TLS 1.3 handshake with a verified client certificate. The leaf must be clientAuth-only, non-CA, digital-signature capable, currently within its validity window, and contain exactly one URI SAN and no DNS/IP/email SANs. The URI binds deployment and Controller IDs; its exact string and the leaf DER fingerprint must both match the persisted ACL row. If the leaf key is Ed25519, it must differ from the operator, independent transaction and Witness signing public keys.

The per-deployment transaction key verifies transition requests, manifests and Finalize assertions. Prepare and Finalize permissions are enforced separately. ACL lookup, permission check, anchor CAS and signed transaction-snapshot readback occur within one SQLite write transaction. REGISTER/REVOKE use the same ACL-row writer reservation, making revocation linearizable against Stage/Finalize. A revoked peer on an already-established TLS connection is rejected on its next operation.

Tests added: real TLS 1.3 mTLS handshake over an in-memory pipe; successful Prepare/Finalize; established-connection revocation; transaction-key mismatch; TLS/transaction key reuse rejection; Prepare-only permission denial for Finalize; exact certificate fingerprint mismatch; URI SAN mismatch; and concurrent Stage/REVOKE serialization.

Offline fixture Stage/Finalize/signed-Read helpers are compiled only in the SQLite integration-test build. Authenticated standalone Read and the production network listener remain future work. This is not a deployed service.

R03 note: CI #248 identified a truncated readWitnessRecordQuery helper in the R02 store file. R03 restores the complete helper and adds explicit tests preventing TLS certificate key reuse across operator, Controller transaction and Witness signing roles.